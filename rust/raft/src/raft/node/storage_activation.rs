//! Driver-owned configuration observations for storage protocol activation.

use super::{RaftError, Result, StateMachine, ZoneConsensusDriver};
use crate::raft::storage_protocol::StorageProtocol;
use crate::raft::{Command, MemberReader, MembershipPolicy};
use raft::eraftpb::ConfState;
use std::sync::{atomic::Ordering, Arc};

/// An in-process observation of one leader's complete Raft configuration.
///
/// The transport inspects member IDs for authenticated capability probes. The
/// owning driver rechecks the original observation at submission. An observation
/// grants no storage or membership authority and is never persisted.
#[derive(Clone, Debug)]
pub struct StorageActivationView {
    incarnation: Arc<()>,
    epoch: u64,
    term: u64,
    configuration: ConfState,
    pub(super) member_readers: u16,
    protocol: RaftMessageProtocol,
}

impl StorageActivationView {
    fn confirm_incarnation(&self, incarnation: &Arc<()>) -> Result<()> {
        if !Arc::ptr_eq(&self.incarnation, incarnation) {
            return Err(RaftError::Config(
                "storage activation belongs to a different driver incarnation".into(),
            ));
        }
        Ok(())
    }

    fn confirm_configuration(&self, observed: &Self) -> Result<()> {
        if self.term != observed.term
            || self.epoch != observed.epoch
            || self.configuration != observed.configuration
        {
            return Err(RaftError::Config(
                "storage activation configuration changed during qualification".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn confirm(&self, observed: &Self) -> Result<()> {
        if self.protocol != observed.protocol {
            return Err(RaftError::Config(
                "member transport changed during reader preparation".into(),
            ));
        }
        observed.confirm_incarnation(&self.incarnation)?;
        self.confirm_configuration(observed)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn confirm_rejoin(&self, observed: &Self, id: u64, as_learner: bool) -> Result<()> {
        self.confirm(observed)?;
        let already_joined = self.configuration.voters.contains(&id)
            || (as_learner && self.configuration.learners.contains(&id));
        if self.member_readers != observed.member_readers || !already_joined {
            return Err(RaftError::Config(
                "member or required readers changed during rejoin".into(),
            ));
        }
        Ok(())
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn data_learner(&self, zone: &str, id: u64, join_as_learner: Option<bool>) -> bool {
        self.protocol == RaftMessageProtocol::Legacy
            && !self.configuration.voters.contains(&id)
            && join_as_learner.unwrap_or_else(|| self.configuration.learners.contains(&id))
            && contracts::validate_zone_id_for(contracts::ZoneIdUse::TenantCreate, zone).is_ok()
    }

    /// Include every configured member, including learners and witnesses.
    pub fn member_ids(&self) -> Vec<u64> {
        let mut ids = self.configuration.voters.clone();
        ids.extend(&self.configuration.learners);
        ids.extend(&self.configuration.voters_outgoing);
        ids.extend(&self.configuration.learners_next);
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

/// The transport dialect attached to one inbound Raft exchange.
/// The owning driver checks it against its durable local reader requirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaftMessageProtocol {
    Legacy,
    ReplicaControlV1,
}

/// A typed proposal constructed by its native storage authority.
/// Admission metadata remains separate from the durable command encoding.
pub struct StorageSubmission {
    pub(super) command: Command,
    pub(super) protocol: StorageProtocol,
    pub(super) configuration: Option<StorageActivationView>,
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn prepare_replica_control_reader(&mut self) -> Result<()> {
        self.config.membership_policy.require_managed()?;
        if self.failed {
            return Err(RaftError::InvalidState("Raft driver has failed".into()));
        }
        if !self.replica_control_reader_prepared {
            self.raw_node.store().prepare_replica_control_reader()?;
            self.replica_control_reader_prepared = true;
        }
        Ok(())
    }

    pub(super) fn prepare_reader_store(
        &mut self,
        reader: MemberReader,
        local_only: bool,
    ) -> Result<()> {
        if !(local_only && reader == MemberReader::MetadataPresence) {
            self.config.membership_policy.require_managed()?;
        }
        if matches!(
            reader,
            MemberReader::ParentMounts
                | MemberReader::MountReceipts
                | MemberReader::MountDeclarations
                | MemberReader::MountWithdrawals
                | MemberReader::MountUnlink
                | MemberReader::MountReplacement
        ) && !cfg!(all(feature = "grpc", has_protos))
        {
            return Err(RaftError::UnsupportedOperation(
                "parent mount codec unavailable",
            ));
        }
        if reader == MemberReader::Files {
            crate::raft::state_machine::file_format::require_file_codec()?;
        }
        if self.config.is_witness && reader != MemberReader::MetadataPresence {
            return Err(RaftError::UnsupportedOperation(
                "storage reader requires full members",
            ));
        }
        if self.failed {
            return Err(RaftError::InvalidState("Raft driver has failed".into()));
        }
        if local_only {
            self.raw_node.store().prepare_local_reader(reader)?;
        } else if !reader.included(self.raw_node.store().membership_reader_baseline()?) {
            self.raw_node.store().prepare_member_reader(reader)?;
            self.required_member_readers
                .fetch_or(reader as u16, Ordering::Release);
        }
        self.member_reader_mask
            .fetch_or(reader as u16, Ordering::Release);
        Ok(())
    }

    pub(crate) fn mount_reader_prepared(&self) -> bool {
        MemberReader::MountReferences.included(
            self.member_reader_mask
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn requires_checked_append(&self) -> bool {
        let readers = self.member_reader_mask.load(Ordering::Acquire);
        MemberReader::MountReferences.included(readers)
            || MemberReader::ParentMounts.included(readers)
            || MemberReader::MountReceipts.included(readers)
            || MemberReader::MountDeclarations.included(readers)
            || MemberReader::MountWithdrawals.included(readers)
            || MemberReader::MountUnlink.included(readers)
            || MemberReader::MountReplacement.included(readers)
            || MemberReader::PrivateMounts.included(readers)
            || MemberReader::OriginalMountTarget.included(readers)
            || MemberReader::OriginalMountAdoption.included(readers)
            || MemberReader::FoundingMountGrants.included(readers)
            || MemberReader::OriginalMountReconciliation.included(readers)
            || MemberReader::MetadataPresence.included(readers)
    }

    /// The outbound dialect follows the original durable reader floor.
    /// This derived driver cache is initialized from storage on every boot.
    pub fn raft_message_protocol(&self) -> RaftMessageProtocol {
        if self.replica_control_reader_prepared {
            RaftMessageProtocol::ReplicaControlV1
        } else {
            RaftMessageProtocol::Legacy
        }
    }

    pub(super) fn admit_raft_protocol(&mut self, protocol: RaftMessageProtocol) -> Result<()> {
        self.config.membership_policy.require_managed()?;
        if self.failed {
            return Err(RaftError::InvalidState("Raft driver has failed".into()));
        }
        match protocol {
            RaftMessageProtocol::ReplicaControlV1 => self.prepare_replica_control_reader(),
            RaftMessageProtocol::Legacy if self.replica_control_reader_prepared => {
                Err(RaftError::UnsupportedOperation(
                    "prepared reader requires replica-control transport",
                ))
            }
            RaftMessageProtocol::Legacy => Ok(()),
        }
    }

    pub(super) fn storage_activation_view(&self) -> Result<StorageActivationView> {
        self.config.membership_policy.require_managed()?;
        if self.failed {
            return Err(RaftError::InvalidState("Raft driver has failed".into()));
        }
        if !self.is_leader() || self.config.is_witness {
            return Err(RaftError::NotLeader { leader_hint: None });
        }
        if self.raw_node.raft.has_pending_conf() {
            return Err(RaftError::Config(
                "storage activation waits for the pending configuration".into(),
            ));
        }
        if self.reader_selection_pending() {
            return Err(RaftError::ProposalRejected(
                "storage qualification waits for the pending reader selection".into(),
            ));
        }
        let configuration = self.raw_node.raft.prs().conf().to_conf_state();
        if !configuration.voters_outgoing.is_empty()
            || !configuration.learners_next.is_empty()
            || configuration.auto_leave
        {
            return Err(RaftError::Config(
                "storage activation waits for stable membership".into(),
            ));
        }
        let epoch = self.membership_epoch.ok_or_else(|| {
            RaftError::Config("storage configuration observation space exhausted".into())
        })?;
        Ok(StorageActivationView {
            incarnation: Arc::clone(&self.incarnation),
            protocol: self.raft_message_protocol(),
            member_readers: self
                .required_member_readers
                .load(std::sync::atomic::Ordering::Acquire),
            epoch,
            term: self.raw_node.raft.term,
            configuration,
        })
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn validate_storage_activation_view(
        &self,
        observed: &StorageActivationView,
    ) -> Result<()> {
        observed.confirm_incarnation(&self.incarnation)?;
        self.storage_activation_view()?
            .confirm_configuration(observed)
    }

    /// A fixed root has no group to select a reader for, so a namespace or
    /// reference command would reach its log with the store still in the
    /// format the previous release reads. Raise the floor first: that release
    /// then refuses the store instead of meeting an entry it cannot decode.
    pub(super) fn fence_fixed_root(&mut self, submission: &StorageSubmission) -> Result<()> {
        if self.config.membership_policy == MembershipPolicy::FixedLocal
            && matches!(
                submission.protocol,
                StorageProtocol::ParentMounts | StorageProtocol::MountReferences
            )
        {
            self.prepare_reader_store(MemberReader::MetadataPresence, true)?;
        }
        Ok(())
    }

    pub(super) fn validate_storage_submission(&self, submission: &StorageSubmission) -> Result<()> {
        if submission.command.requires_activation_qualification() {
            return Err(RaftError::UnsupportedOperation(
                "protocol activation requires qualified member observation",
            ));
        }
        if submission.command.storage_protocol() != Some(submission.protocol) {
            return Err(RaftError::InvalidState(
                "command belongs to a different storage protocol".into(),
            ));
        }
        if let Some(observed) = &submission.configuration {
            self.storage_activation_view()?.confirm(observed)?;
        }
        if let Command::RequireMemberReader(reader) = submission.command {
            if !matches!(
                reader,
                MemberReader::OriginalMountTarget | MemberReader::FoundingMountGrants
            ) && self.config.membership_policy == MembershipPolicy::Managed
                && submission.configuration.is_some()
                && reader.included(self.member_reader_mask.load(Ordering::Acquire))
            {
                return Ok(());
            }
            return Err(RaftError::UnsupportedOperation(
                "member format selection requires a qualified configuration",
            ));
        }
        if submission.protocol == StorageProtocol::MetadataPresence {
            if !self.is_leader() {
                return Err(RaftError::NotLeader { leader_hint: None });
            }
            let reader = MemberReader::MetadataPresence;
            if reader.included(self.member_reader_mask.load(Ordering::Acquire))
                && (self.config.membership_policy == MembershipPolicy::FixedLocal
                    || reader.included(self.required_member_readers.load(Ordering::Acquire)))
            {
                return Ok(());
            }
            return Err(RaftError::UnsupportedOperation(
                "metadata presence reader has not been selected",
            ));
        }
        if submission.protocol == StorageProtocol::Files {
            return if matches!(submission.command, Command::EnableFileFormat)
                && submission.configuration.is_some()
                && MemberReader::Files.included(
                    self.member_reader_mask
                        .load(std::sync::atomic::Ordering::Acquire),
                ) {
                Ok(())
            } else {
                Err(RaftError::UnsupportedOperation(
                    "file format requires a prepared member configuration",
                ))
            };
        }
        if self.config.membership_policy == MembershipPolicy::Managed
            && submission.protocol == StorageProtocol::ParentMounts
        {
            let Command::ParentMount(op) = &submission.command else {
                return Err(RaftError::InvalidState(
                    "unexpected namespace command".into(),
                ));
            };
            // A failed member probe can leave this disk prepared while the
            // group still contains an incompatible reader.
            use super::super::mount_parent::Operation as ParentOp;
            let active = match op.as_ref() {
                ParentOp::Found(_) | ParentOp::AdoptOriginal(_) => None,
                ParentOp::Unlink { .. } => Some(MemberReader::MountWithdrawals),
                ParentOp::ReconcileDeclaration(_) => Some(MemberReader::MountDeclarations),
                ParentOp::EnableWithdrawals { .. }
                | ParentOp::EnableDeclarations { .. }
                | ParentOp::EnableReceipts { .. } => Some(MemberReader::ParentMounts),
                op => Some(op.reader()),
            };
            if let Some(required) = active {
                let state = self.state_machine.try_read().map_err(|_| {
                    RaftError::ProposalRejected("parent namespace is applying a change".into())
                })?;
                if !state.parent_reader_active(required)? {
                    return Err(RaftError::UnsupportedOperation(
                        "parent namespace reader has not been activated",
                    ));
                }
            }
            let readers = self.member_reader_mask.load(Ordering::Acquire);
            if !MemberReader::ParentMounts.included(readers)
                || !op.reader().included(readers)
                || (matches!(op.as_ref(), ParentOp::AdoptOriginal(_))
                    && !MemberReader::MountReceipts.included(readers))
                || (submission.configuration.is_none()
                    && op.activates_reader()
                    && op.requires_qualification(&*self.state_machine.try_read().map_err(
                        |_| {
                            RaftError::ProposalRejected(
                                "parent namespace is applying a change".into(),
                            )
                        },
                    )?)?)
            {
                return Err(RaftError::UnsupportedOperation(
                    "parent mounts require qualified namespace members",
                ));
            }
            return Ok(());
        }
        if matches!(&submission.command, Command::MountReference(op) if op.adopts_original()) {
            self.config.membership_policy.require_managed()?;
            let state = self
                .state_machine
                .try_read()
                .map_err(|_| RaftError::ProposalRejected("target is applying a change".into()))?;
            let required = state.required_member_readers()?;
            if !MemberReader::OriginalMountTarget.included(required)
                || !MemberReader::OriginalMountAdoption.included(required)
            {
                return Err(RaftError::UnsupportedOperation(
                    "original transfer requires an enrolled target and qualified members",
                ));
            }
        }
        if matches!(
            submission.command,
            Command::MountReference(
                crate::raft::mount_references::Operation::PrivateTransfer { .. }
            )
        ) {
            self.config.membership_policy.require_managed()?;
            let sm = self
                .state_machine
                .try_read()
                .map_err(|_| RaftError::ProposalRejected("target is applying a change".into()))?;
            if !MemberReader::PrivateMounts.included(sm.required_member_readers()?) {
                return Err(RaftError::UnsupportedOperation(
                    "private mount reader has not been selected",
                ));
            }
        }
        if let Command::MountReference(op) = &submission.command {
            if let Some(reader) = op.enrollment_reader() {
                self.config.membership_policy.require_managed()?;
                if submission.configuration.is_none()
                    || !reader.included(self.member_reader_mask.load(Ordering::Acquire))
                {
                    return Err(RaftError::UnsupportedOperation(
                        "mount enrollment requires qualified membership",
                    ));
                }
            }
        }
        if self.config.membership_policy == MembershipPolicy::Managed
            && submission.protocol == StorageProtocol::MountReferences
        {
            let founding = matches!(&submission.command, Command::MountReference(op) if op.initializes_ledger())
                && submission.configuration.is_some();
            if !self.mount_reader_prepared() || !(self.mount_target_active || founding) {
                return Err(RaftError::UnsupportedOperation(
                    "mount target requires qualified founding",
                ));
            }
            return Ok(());
        }
        match (self.config.membership_policy, submission.protocol) {
            (MembershipPolicy::FixedLocal, _) if submission.configuration.is_none() => Ok(()),
            (MembershipPolicy::Managed, StorageProtocol::ReplicaControl)
                if self.replica_control_reader_prepared && self.replica_control_active =>
            {
                Ok(())
            }
            (MembershipPolicy::Managed, StorageProtocol::ReplicaControl) => Err(
                RaftError::UnsupportedOperation("replica binding protocol is not activated"),
            ),
            _ => Err(RaftError::UnsupportedOperation(
                "conditional metadata requires fixed local membership",
            )),
        }
    }
}

/// Shared SC completion semantics for storage proposals and activation.
#[cfg(all(feature = "grpc", has_protos))]
pub(super) async fn await_storage_commit(
    receiver: super::oneshot::Receiver<Result<super::CommandResult>>,
) -> Result<super::CommandResult> {
    // Once enqueued, a refusal proven before submission and a replacement
    // committed at the entry's index are the answers that leave no uncertainty.
    match crate::raft::proposal::wait_for_commit(
        receiver,
        tokio::time::Instant::now() + std::time::Duration::from_secs(super::PROPOSAL_TIMEOUT_SECS),
    )
    .await
    {
        Err(
            error @ (RaftError::NotLeader { .. }
            | RaftError::ProposalRejected(_)
            | RaftError::ProposalSuperseded { .. }),
        ) => Err(error),
        Err(error) => Err(RaftError::ProposalOutcomeUnknown(error.to_string())),
        result => result,
    }
}
