//! Commit a parent namespace operation under the configured reader policy.
use super::{Command, CommandResult, RaftError, Result, StorageProtocol, ZoneConsensus};
use crate::raft::{
    mount_parent::{Operation, Outcome},
    FullStateMachine,
};

impl ZoneConsensus<FullStateMachine> {
    pub(crate) async fn commit_parent_mount(&self, operation: Operation) -> Result<Outcome> {
        let configuration = if self.config.membership_policy
            == crate::raft::MembershipPolicy::Managed
            && matches!(
                operation,
                Operation::Found(_) | Operation::EnableReceipts { .. }
            ) {
            Some(
                self.prepare_full_member_readers(if operation.requires_receipt_reader() {
                    crate::raft::MemberReader::MountReceipts
                } else {
                    crate::raft::MemberReader::ParentMounts
                })
                .await?,
            )
        } else {
            None
        };
        match self
            .enqueue_storage(super::StorageSubmission {
                command: Command::ParentMount(Box::new(operation)),
                protocol: StorageProtocol::ParentMounts,
                configuration,
            })
            .await?
        {
            CommandResult::ParentMount(result) => Ok(result),
            _ => Err(RaftError::ProposalOutcomeUnknown(
                "unexpected parent mount response".into(),
            )),
        }
    }
}
