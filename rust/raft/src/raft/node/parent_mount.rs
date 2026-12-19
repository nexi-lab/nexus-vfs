//! Commit a parent namespace operation under the configured reader policy.
use super::{Command, CommandResult, RaftError, Result, StorageProtocol, ZoneConsensus};
use crate::raft::{
    mount_parent::{Operation, Outcome},
    FullStateMachine,
};

impl ZoneConsensus<FullStateMachine> {
    pub(crate) async fn commit_parent_mount(&self, operation: Operation) -> Result<Outcome> {
        self.commit_parent_mount_in(operation, None).await
    }

    pub(crate) async fn commit_parent_mount_in(
        &self,
        operation: Operation,
        authority: Option<&super::StorageActivationView>,
    ) -> Result<Outcome> {
        let configuration = if self.config.membership_policy
            == crate::raft::MembershipPolicy::Managed
            && operation.requires_qualification(&*self.state_machine.read().await)?
        {
            let prepared = self.prepare_full_member_readers(operation.reader()).await?;
            if matches!(operation, Operation::AdoptOriginal(_)) {
                for reader in [
                    crate::raft::MemberReader::ParentMounts,
                    crate::raft::MemberReader::MountReceipts,
                ] {
                    prepared.confirm(&self.prepare_full_member_readers(reader).await?)?;
                }
            }
            if let Some(view) = authority {
                view.confirm(&prepared)?;
            }
            Some(prepared)
        } else {
            authority.cloned()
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
