//! Bind a namespace to its zone and drive the next change against its selected target.
use super::ZoneHandle;
use crate::raft::{
    mount_parent::{Id, Intent, Operation, Outcome, Parent, Status},
    RaftError, Result,
};

impl ZoneHandle {
    /// Bind a namespace to one physical history. Concurrent founders and cold
    /// retries use the committed identity of that history.
    pub async fn ensure_mount_parent(&self) -> Result<Parent> {
        let zone = self.zone_id();
        let existing = self
            .node
            .confirmed_read(|sm| sm.mount_parent_identity())
            .await?;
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
            .node
            .commit_parent_mount(Operation::Found(proposed.clone()))
            .await?
            .status;
        match status {
            Status::Founded => Ok(proposed),
            Status::WrongParent => self
                .node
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
        self.node
            .commit_parent_mount(Operation::Accept {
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
        target_group: &ZoneHandle,
    ) -> Result<Option<Outcome>> {
        let Some(operation) = self
            .node
            .confirmed_read(|sm| sm.pending_mount_transfer(target, target_group.zone_id()))
            .await?
        else {
            return Ok(None);
        };
        let receipt = target_group.node.commit_mount_reference(operation).await?;
        self.node
            .commit_parent_mount(Operation::Settle(receipt))
            .await
            .map(Some)
    }
}
