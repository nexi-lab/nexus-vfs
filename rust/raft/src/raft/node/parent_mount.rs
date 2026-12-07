//! Drive an ordered change between its two Raft owners.
use super::{Command, CommandResult, RaftError, Result, StorageProtocol, ZoneConsensus};
use crate::raft::{
    mount_parent::{Id, Intent, Operation, Outcome, Parent},
    FullStateMachine,
};

impl ZoneConsensus<FullStateMachine> {
    async fn commit_parent_mount(&self, operation: Operation) -> Result<Outcome> {
        let configuration = if self.config.membership_policy
            == crate::raft::MembershipPolicy::Managed
            && matches!(operation, Operation::Found(_))
        {
            Some(
                self.prepare_full_member_readers(crate::raft::MemberReader::ParentMounts)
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

    /// Bind a namespace to one physical history. Concurrent founders and cold
    /// retries use the committed identity of that history.
    pub async fn ensure_mount_parent(&self, zone: &str) -> Result<Parent> {
        if self
            .forward_ctx
            .as_ref()
            .is_some_and(|context| context.zone_id != zone)
        {
            return Err(RaftError::InvalidState("wrong parent zone".into()));
        }
        let existing = self.confirmed_read(|sm| sm.mount_parent_identity()).await?;
        if let Some(parent) = existing {
            if parent.zone == zone {
                return Ok(parent);
            }
            return Err(RaftError::InvalidState("wrong parent zone".into()));
        }
        let proposed = Parent {
            id: *uuid::Uuid::now_v7().as_bytes(),
            zone: zone.into(),
        };
        let status = self
            .commit_parent_mount(Operation::Found(proposed.clone()))
            .await?
            .status;
        match status {
            crate::raft::mount_parent::Status::Founded => Ok(proposed),
            crate::raft::mount_parent::Status::WrongParent => self
                .confirmed_read(|sm| sm.mount_parent_identity())
                .await?
                .filter(|parent| parent.zone == zone)
                .ok_or_else(|| RaftError::InvalidState("conflicting mount parent identity".into())),
            _ => Err(RaftError::ProposalRejected(format!(
                "cannot found parent namespace: {status:?}"
            ))),
        }
    }

    pub async fn accept_parent_mount(
        &self,
        parent: Id,
        operation_id: String,
        intent: Intent,
    ) -> Result<Outcome> {
        self.commit_parent_mount(Operation::Accept {
            parent,
            operation_id,
            intent,
        })
        .await
    }

    /// Retry from the oldest unsettled change, including after losing either
    /// response. The target's committed decision is the only input to settlement.
    pub async fn settle_next_mount(
        &self,
        target: Id,
        target_group: &ZoneConsensus<FullStateMachine>,
    ) -> Result<Option<Outcome>> {
        let Some(operation) = self
            .confirmed_read(|sm| sm.pending_mount_transfer(target))
            .await?
        else {
            return Ok(None);
        };
        let receipt = target_group.commit_mount_reference(operation).await?;
        self.commit_parent_mount(Operation::Settle(receipt))
            .await
            .map(Some)
    }
}
