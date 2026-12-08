//! Bind storage reader preparation to the membership change the leader admits.
use super::{
    ConfChange, ConfChangeType, EntryType, Message, Ordering, RaftError, Result, StateMachine,
    StorageActivationView, ZoneConsensus, ZoneConsensusDriver,
};

#[cfg(all(feature = "grpc", has_protos))]
use super::MemberReader;

/// The original membership proposal and its optional authenticated observation travel together.
pub struct MembershipSubmission {
    change: ConfChange,
    configuration: Option<Box<StorageActivationView>>,
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn file_reader_prepared(&self) -> bool {
        MemberReader::Files.included(self.member_reader_mask.load(Ordering::Acquire))
    }

    pub(super) async fn prepare_member(&self, change: ConfChange) -> Result<MembershipSubmission> {
        let configuration = if change.get_change_type() == ConfChangeType::RemoveNode {
            None
        } else {
            self.prepare_joining_readers(
                change.node_id,
                &change.context,
                change.get_change_type() == ConfChangeType::AddLearnerNode,
            )
            .await?
        };
        Ok(MembershipSubmission {
            change,
            configuration,
        })
    }

    async fn prepare_joining_readers(
        &self,
        member: u64,
        address: &[u8],
        learner: bool,
    ) -> Result<Option<Box<StorageActivationView>>> {
        if self.member_reader_mask.load(Ordering::Acquire) == 0 {
            return Ok(None);
        }
        #[cfg(all(feature = "grpc", has_protos))]
        {
            let configuration = self.storage_activation_view().await?;
            let context = self.forward_ctx.as_ref().ok_or_else(|| {
                RaftError::Config("storage member preparation requires the zone transport".into())
            })?;
            let target = std::str::from_utf8(address)
                .ok()
                .and_then(crate::raft::member_address::canonical)
                .and_then(|address| crate::raft::member_address::endpoint(member, &address, true))
                .ok_or_else(|| {
                    RaftError::Config("member preparation requires its dial address".into())
                })?;
            let remote_error =
                |error| RaftError::Config(format!("prepare storage member {}: {error}", target.id));
            let mut client = context
                .client_pool
                .get_node(&target)
                .await
                .map_err(remote_error)?;
            for reader in [
                MemberReader::Files,
                MemberReader::MountReferences,
                MemberReader::ParentMounts,
                MemberReader::MountReceipts,
                MemberReader::MountDeclarations,
                MemberReader::MountWithdrawals,
            ] {
                if reader.included(configuration.member_readers) {
                    client
                        .prepare_reader_for(
                            &context.zone_id,
                            reader,
                            Some(crate::transport::proto::JoiningStorageMember {
                                member_id: member,
                                learner,
                            }),
                        )
                        .await
                        .map_err(remote_error)?;
                }
            }
            Ok(Some(Box::new(configuration)))
        }
        #[cfg(not(all(feature = "grpc", has_protos)))]
        {
            let _ = (member, address, learner);
            Err(RaftError::UnsupportedOperation(
                "storage member preparation requires authenticated transport",
            ))
        }
    }
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn confirm_joined_readers(
        &self,
        member: u64,
        address: &[u8],
        as_learner: bool,
    ) -> Result<()> {
        let Some(observed) = self
            .prepare_joining_readers(member, address, as_learner)
            .await?
        else {
            return Ok(());
        };
        self.storage_activation_view()
            .await?
            .confirm_rejoin(&observed, member, as_learner)
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn admit_member(&self, submission: MembershipSubmission) -> Result<ConfChange> {
        let required = self.member_reader_mask.load(Ordering::Acquire);
        if submission.change.get_change_type() != ConfChangeType::RemoveNode && required != 0 {
            let view = submission
                .configuration
                .as_deref()
                .filter(|v| v.member_readers == required)
                .ok_or_else(|| {
                    RaftError::Config("required member readers changed before admission".into())
                })?;
            self.validate_storage_activation_view(view)?;
        }
        Ok(submission.change)
    }

    pub(super) fn check_forwarded_membership(&self, msg: &Message) -> Result<()> {
        if self.member_reader_mask.load(Ordering::Acquire) != 0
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
