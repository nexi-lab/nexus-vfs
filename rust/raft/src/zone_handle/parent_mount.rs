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

    pub(crate) async fn public_mount_parent(&self) -> Result<Parent> {
        let parent = self.ensure_mount_parent().await?;
        if !self.node.confirmed_read(|sm| sm.reports_mounts()).await? {
            let activation = self
                .node
                .commit_parent_mount(Operation::EnableReceipts { parent: parent.id })
                .await?;
            if activation.status != Status::Founded {
                return Err(RaftError::InvalidState(
                    "original mount parent changed during qualification".into(),
                ));
            }
        }
        Ok(parent)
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
        let (operation, reported) = self
            .node
            .confirmed_read(|sm| {
                Ok((
                    sm.pending_mount_transfer(target, target_group.zone_id())?,
                    sm.reports_mounts()?,
                ))
            })
            .await?;
        let Some(operation) = operation else {
            return Ok(None);
        };
        let receipt = target_group.node.commit_mount_reference(operation).await?;
        let settlement = if reported {
            let (observed, links) = target_group
                .node
                .confirmed_read(|sm| sm.mount_receipt_with_links(operation))
                .await?
                .ok_or_else(|| {
                    RaftError::ProposalOutcomeUnknown(
                        "target transfer no longer has its retained receipt".into(),
                    )
                })?;
            if observed != receipt {
                return Err(RaftError::InvalidState(
                    "target receipt disagrees with committed decision".into(),
                ));
            }
            Operation::SettleObserved { receipt, links }
        } else {
            Operation::Settle(receipt)
        };
        self.node.commit_parent_mount(settlement).await.map(Some)
    }
}
