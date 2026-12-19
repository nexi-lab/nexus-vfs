//! Bind storage reader preparation to the membership change the leader admits.
use super::{
    ConfChange, ConfChangeType, ConfState, EntryType, Message, Ordering, ProposalReply, RaftError,
    Result, StateMachine, StorageActivationView, ZoneConsensus, ZoneConsensusDriver,
};
use tokio::sync::oneshot;

#[cfg(all(feature = "grpc", has_protos))]
use super::MemberReader;

/// How long a group that could not take up a newer format is left unasked.
#[cfg(all(feature = "grpc", has_protos))]
const UPGRADE_ASK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a create waits for every member to answer for its store.
#[cfg(all(feature = "grpc", has_protos))]
const UPGRADE_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The original membership proposal and its optional authenticated observation travel together.
pub struct MembershipSubmission {
    change: ConfChange,
    configuration: Option<Box<StorageActivationView>>,
    /// The driver's count of applied membership changes under which the
    /// change was decided, for a change bound to one membership.
    decided_at: Option<u64>,
}

impl MembershipSubmission {
    /// Bind the change to the membership in effect at `epoch`: the leader
    /// admits it only while that membership still is. A change its caller
    /// decided from an earlier read keeps that binding.
    pub(super) fn decide_at(&mut self, epoch: Option<u64>) {
        self.decided_at = self.decided_at.or(epoch);
    }
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Whether this replica's store may hold what the previous release cannot
    /// read: it has left the released format already, or its node was allowed
    /// to take it out. While this is false, every operation keeps to the
    /// commands and records of that release.
    pub fn storage_upgradable(&self) -> bool {
        self.storage_upgrade.is_allowed() || self.member_reader_mask.load(Ordering::Acquire) != 0
    }

    /// Whether a create goes to this group as the create-only command. It
    /// does once every member's store may leave the released format.
    ///
    /// The released command is valid in either format, so a create does not
    /// depend on the answer: a member that does not answer within
    /// [`UPGRADE_ANSWER_WAIT`] counts as one that may not, and a group that
    /// could not take the command up is asked again only after
    /// [`UPGRADE_ASK_INTERVAL`].
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn takes_up_create_only(&self) -> bool {
        if !self.storage_upgradable() {
            return false;
        }
        if self.create_only_selected() {
            return true;
        }
        let declined = *self.upgrade_declined.lock();
        if declined.is_some_and(|at| at.elapsed() < UPGRADE_ASK_INTERVAL) {
            return false;
        }
        let asked = tokio::time::timeout(UPGRADE_ANSWER_WAIT, self.group_storage_upgradable());
        let may = matches!(asked.await, Ok(Ok(true)));
        *self.upgrade_declined.lock() = (!may).then(std::time::Instant::now);
        may
    }

    /// Without a transport the group is this replica.
    #[cfg(not(all(feature = "grpc", has_protos)))]
    pub(crate) async fn takes_up_create_only(&self) -> bool {
        self.storage_upgradable()
    }

    /// Whether the group has committed to the create-only command.
    fn create_only_selected(&self) -> bool {
        let selected = match self.config.membership_policy {
            crate::raft::MembershipPolicy::FixedLocal => &self.member_reader_mask,
            crate::raft::MembershipPolicy::Managed => &self.required_member_readers,
        };
        crate::raft::MemberReader::MetadataPresence.included(selected.load(Ordering::Acquire))
    }

    /// The group refused a create-only command before it entered the log.
    /// Whether the released command is still the group's: it is until the
    /// group commits to the create-only one. The refusal is remembered, so the
    /// next creates do not try again at once.
    pub(crate) fn keeps_released_creates(&self) -> bool {
        if self.create_only_selected() {
            return false;
        }
        #[cfg(all(feature = "grpc", has_protos))]
        {
            *self.upgrade_declined.lock() = Some(std::time::Instant::now());
        }
        true
    }

    /// Whether this replica's store holds the records of an owned mount
    /// namespace.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn parent_mount_reader_prepared(&self) -> bool {
        MemberReader::ParentMounts.included(self.member_reader_mask.load(Ordering::Acquire))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn file_reader_prepared(&self) -> bool {
        MemberReader::Files.included(self.member_reader_mask.load(Ordering::Acquire))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn prepared_member_readers(&self) -> impl Iterator<Item = MemberReader> {
        MemberReader::in_mask(self.member_reader_mask.load(Ordering::Acquire))
    }

    pub(super) async fn prepare_member(&self, change: ConfChange) -> Result<MembershipSubmission> {
        let configuration = if change.get_change_type() == ConfChangeType::RemoveNode
            || self.required_member_readers.load(Ordering::Acquire) == 0
        {
            None
        } else {
            #[cfg(all(feature = "grpc", has_protos))]
            {
                let observed = self.confirmed_preparation_view().await?;
                self.prepare_joining_readers(
                    &observed,
                    change.node_id,
                    &change.context,
                    change.get_change_type() == ConfChangeType::AddLearnerNode,
                )
                .await?;
                Some(Box::new(observed))
            }
            #[cfg(not(all(feature = "grpc", has_protos)))]
            return Err(RaftError::UnsupportedOperation(
                "storage member preparation requires authenticated transport",
            ));
        };
        Ok(MembershipSubmission {
            change,
            configuration,
            decided_at: None,
        })
    }

    #[cfg(all(feature = "grpc", has_protos))]
    async fn prepare_joining_readers(
        &self,
        configuration: &StorageActivationView,
        member: u64,
        address: &[u8],
        learner: bool,
    ) -> Result<()> {
        if configuration.member_readers == 0 {
            return Ok(());
        }
        let context = self.forward_ctx.as_ref().ok_or_else(|| {
            RaftError::Config("storage member preparation requires the zone transport".into())
        })?;
        let use_tls = context.client_pool.config().tls.snapshot().uses_tls();
        // Only an authenticated leader may prepare a member's store, and a
        // member prepares nothing but metadata presence for itself.
        let unprepared = MemberReader::in_mask(configuration.member_readers)
            .find(|reader| *reader != MemberReader::MetadataPresence);
        if let Some(reader) = unprepared.filter(|_| !use_tls) {
            return Err(RaftError::Config(format!(
                "zone '{}' uses the {reader:?} storage reader, and a member can be prepared \
                 for it only over TLS; this cluster runs without TLS",
                context.zone_id
            )));
        }
        let target = std::str::from_utf8(address)
            .ok()
            .and_then(crate::raft::member_address::canonical)
            .and_then(|address| crate::raft::member_address::endpoint(member, &address, use_tls))
            .ok_or_else(|| {
                RaftError::Config("member preparation requires its dial address".into())
            })?;
        let remote_error =
            |error| RaftError::Config(format!("prepare storage member {}: {error}", target.id));
        let data_learner = configuration.data_learner(&context.zone_id, member, Some(learner));
        for reader in MemberReader::in_mask(configuration.member_readers) {
            context
                .client_pool
                .qualify_log_reader(
                    &target,
                    &context.zone_id,
                    reader,
                    data_learner,
                    Some(crate::transport::proto::JoiningStorageMember {
                        member_id: member,
                        learner,
                    }),
                )
                .await
                .map_err(remote_error)?;
        }
        Ok(())
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn confirm_rejoin(
        &self,
        member: u64,
        address: &[u8],
        as_learner: bool,
    ) -> Result<super::MemberAddressView> {
        let observed = self.confirmed_preparation_view().await?;
        self.prepare_joining_readers(&observed, member, address, as_learner)
            .await?;
        // Return the applied roles and addresses sampled inside the confirmed
        // configuration. A change during the remote preparation invalidates the read.
        super::bounded_replica_read(async {
            let members = self.applied_member_addresses().await?;
            self.storage_activation_view()
                .await?
                .confirm_rejoin(&observed, member, as_learner)?;
            Ok(members)
        })
        .await
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn reader_selection_pending(&self) -> bool {
        self.pending_reader_selection.is_some_and(|(term, index)| {
            term == self.raw_node.raft.term && index > self.raw_node.raft.raft_log.applied
        })
    }

    pub(super) fn admit_member(&self, submission: MembershipSubmission) -> Result<ConfChange> {
        // raft-rs can turn overlapping configuration proposals into no-ops.
        let adding = submission.change.get_change_type() != ConfChangeType::RemoveNode;
        if self.raw_node.raft.has_pending_conf() || (adding && self.reader_selection_pending()) {
            return Err(RaftError::ProposalRejected(
                "membership waits for the pending Raft configuration or reader selection".into(),
            ));
        }
        if submission
            .decided_at
            .is_some_and(|epoch| self.membership_epoch != Some(epoch))
        {
            return Err(RaftError::ProposalRejected(
                "the membership changed after this change was decided; decide it again".into(),
            ));
        }
        let required = self.required_member_readers.load(Ordering::Acquire);
        if adding && required != 0 {
            let view = submission
                .configuration
                .as_deref()
                .filter(|v| v.member_readers == required)
                .ok_or_else(|| {
                    RaftError::Config("required member readers changed before admission".into())
                })?;
            self.storage_activation_view()?.confirm(view)?;
        }
        Ok(submission.change)
    }

    /// Admit `submission` and propose its change. `reply` is answered with
    /// the refusal, or with the membership once the change is applied.
    pub(super) fn propose_membership(
        &mut self,
        submission: MembershipSubmission,
        reply: oneshot::Sender<Result<ConfState>>,
    ) {
        if let Err(error) = self.config.membership_policy.require_managed() {
            let _ = reply.send(Err(error));
            return;
        }
        if !self.is_leader() {
            let _ = reply.send(Err(RaftError::NotLeader { leader_hint: None }));
            return;
        }
        let change = match self.admit_member(submission) {
            Ok(change) => change,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        tracing::debug!(
            peer_node_id = change.node_id,
            "raft.driver.propose_conf_change"
        );
        match self.raw_node.propose_conf_change(vec![], change) {
            Ok(()) => self.await_proposed_entry(ProposalReply::Membership(reply)),
            Err(e) => {
                let _ = reply.send(Err(RaftError::Raft(e.to_string())));
            }
        }
    }

    pub(super) fn check_forwarded_membership(&self, msg: &Message) -> Result<()> {
        if (self.required_member_readers.load(Ordering::Acquire) != 0
            || self.reader_selection_pending()
            || (self.is_leader() && self.raw_node.raft.has_pending_conf()))
            && msg.get_msg_type() == raft::eraftpb::MessageType::MsgPropose
            && msg.entries.iter().any(|entry| {
                matches!(
                    entry.get_entry_type(),
                    EntryType::EntryConfChange | EntryType::EntryConfChangeV2
                )
            })
        {
            return Err(RaftError::UnsupportedOperation(
                "storage membership proposals must be admitted by the zone leader",
            ));
        }
        Ok(())
    }
}
