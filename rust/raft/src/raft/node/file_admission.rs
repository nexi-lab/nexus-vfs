//! Bind file-reader preparation to the membership change the leader admits.
use super::{
    ConfChange, ConfChangeType, EntryType, Message, Ordering, RaftError, Result, StateMachine,
    StorageActivationView, ZoneConsensus, ZoneConsensusDriver,
};

/// The original membership proposal and its optional authenticated observation travel together.
pub struct MembershipSubmission {
    change: ConfChange,
    configuration: Option<Box<StorageActivationView>>,
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn file_reader_prepared(&self) -> bool {
        self.file_reader_prepared.load(Ordering::Acquire)
    }

    pub(super) async fn prepare_file_member(
        &self,
        change: ConfChange,
    ) -> Result<MembershipSubmission> {
        if change.get_change_type() == ConfChangeType::RemoveNode
            || !self.file_reader_prepared.load(Ordering::Acquire)
        {
            return Ok(MembershipSubmission {
                change,
                configuration: None,
            });
        }
        #[cfg(all(feature = "grpc", has_protos))]
        {
            let configuration = self.storage_activation_view().await?;
            let context = self.forward_ctx.as_ref().ok_or_else(|| {
                RaftError::Config("file member preparation requires the zone transport".into())
            })?;
            let target = std::str::from_utf8(&change.context)
                .ok()
                .and_then(crate::raft::member_address::canonical)
                .and_then(|address| {
                    crate::raft::member_address::endpoint(change.node_id, &address, true)
                })
                .ok_or_else(|| RaftError::Config("file member requires its dial address".into()))?;
            let remote_error =
                |error| RaftError::Config(format!("prepare file member {}: {error}", target.id));
            let mut client = context
                .client_pool
                .get_node(&target)
                .await
                .map_err(remote_error)?;
            client
                .prepare_file_reader(&context.zone_id)
                .await
                .map_err(remote_error)?;
            Ok(MembershipSubmission {
                change,
                configuration: Some(Box::new(configuration)),
            })
        }
        #[cfg(not(all(feature = "grpc", has_protos)))]
        Err(RaftError::UnsupportedOperation(
            "file member preparation requires authenticated transport",
        ))
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn admit_file_member(&self, submission: MembershipSubmission) -> Result<ConfChange> {
        if submission.change.get_change_type() != ConfChangeType::RemoveNode
            && self.file_reader_prepared.load(Ordering::Acquire)
        {
            let view = submission.configuration.as_deref().ok_or_else(|| {
                RaftError::Config(
                    "file member lacks preparation for this configuration change".into(),
                )
            })?;
            self.validate_storage_activation_view(view)?;
        }
        Ok(submission.change)
    }

    pub(super) fn check_forwarded_membership(&self, msg: &Message) -> Result<()> {
        if self.file_reader_prepared.load(Ordering::Acquire)
            && msg.get_msg_type() == raft::eraftpb::MessageType::MsgPropose
            && msg.entries.iter().any(|entry| {
                matches!(
                    entry.get_entry_type(),
                    EntryType::EntryConfChange | EntryType::EntryConfChangeV2
                )
            })
        {
            return Err(RaftError::UnsupportedOperation(
                "file membership proposals must be admitted by the zone leader",
            ));
        }
        Ok(())
    }
}
