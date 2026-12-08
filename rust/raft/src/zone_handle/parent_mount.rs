//! Bind a namespace to its zone and drive the next change against its selected target.
use super::ZoneHandle;
use crate::raft::{
    mount_parent::{DeclaredSlot, Id, Intent, Operation, Outcome, Parent, Selection, Status},
    mount_references::{Decision, Operation as Transfer, Receipt},
    FullStateMachine, RaftError, Result, StorageActivationView,
};

impl ZoneHandle {
    /// Bind a namespace to one physical history. Concurrent founders and cold
    /// retries use the committed identity of that history.
    pub async fn ensure_mount_parent(&self) -> Result<Parent> {
        self.found_mount_parent(None, None).await
    }

    async fn found_mount_parent(
        &self,
        expected: Option<Id>,
        authority: Option<&StorageActivationView>,
    ) -> Result<Parent> {
        let zone = self.zone_id();
        let (existing, physical) = self
            .node
            .confirmed_read(|sm| {
                let parent = sm.mount_parent_identity()?;
                let target = if parent.is_none() {
                    sm.mount_reference_target()?
                } else {
                    None
                };
                Ok((parent, target))
            })
            .await?;
        if let Some(parent) = existing {
            if parent.zone == zone && expected.is_none_or(|id| id == parent.id) {
                return Ok(parent);
            }
            return Err(RaftError::InvalidState(
                "original mount parent changed".into(),
            ));
        }
        if expected.is_some() && expected != physical {
            return Err(RaftError::InvalidState(
                "original mount parent changed".into(),
            ));
        }
        let proposed = Parent {
            id: physical.unwrap_or_else(|| *uuid::Uuid::now_v7().as_bytes()),
            zone: zone.into(),
        };
        let status = self
            .node
            .commit_parent_mount_in(Operation::Found(proposed.clone()), authority)
            .await?
            .status;
        match status {
            Status::Founded => Ok(proposed),
            Status::WrongParent => self
                .node
                .confirmed_read(|sm| sm.mount_parent_identity())
                .await?
                .filter(|parent| parent.zone == zone && expected.is_none_or(|id| parent.id == id))
                .ok_or_else(|| RaftError::InvalidState("conflicting mount parent identity".into())),
            _ => Err(RaftError::ProposalRejected(format!(
                "cannot found parent namespace: {status:?}"
            ))),
        }
    }

    /// Capture the original physical history and, for unmount, its path generation
    /// at one applied read point. A new managed data zone already has a committed
    /// identity even when it has never published a mount.
    pub(crate) async fn select_mount_parent(
        &self,
        unmount_path: Option<&str>,
    ) -> Result<(Id, Option<u64>)> {
        let selected = self
            .node
            .confirmed_read(|sm| {
                if let Some(parent) = sm.mount_parent_identity()? {
                    if parent.zone != self.zone_id() {
                        return Err(RaftError::InvalidState("wrong parent zone".into()));
                    }
                    let generation = unmount_path
                        .map(|path| sm.mount_generation_at(parent.id, path))
                        .transpose()?
                        .flatten();
                    return Ok(Some((parent.id, generation)));
                }
                if let Some(id) = sm.mount_reference_target()? {
                    if let Some(path) = unmount_path {
                        if let Some(bytes) = sm.get_metadata(path)? {
                            let row = crate::zone_manager::decode_file_metadata(&bytes)
                                .map_err(|e| RaftError::Storage(e.to_string()))?;
                            if row.entry_type == crate::zone_manager::DT_MOUNT {
                                return Err(RaftError::InvalidState(
                                    "original mount has no enrolled generation".into(),
                                ));
                            }
                        }
                    }
                    return Ok(Some((id, None)));
                }
                Ok(None)
            })
            .await?;
        if let Some(selected) = selected {
            return Ok(selected);
        }
        // A private root or older history can have neither physical identifier.
        // Commit one before its journal can bind an operation to this history.
        let parent = self.ensure_mount_parent().await?;
        let generation = match unmount_path {
            Some(path) => {
                self.node
                    .confirmed_read(|sm| sm.mount_generation_at(parent.id, path))
                    .await?
            }
            None => None,
        };
        Ok((parent.id, generation))
    }

    pub(crate) async fn qualify_mount_parent(
        &self,
        expected: Id,
        authority: Option<&StorageActivationView>,
    ) -> Result<()> {
        if self
            .node
            .confirmed_read(|sm| {
                Ok(sm.reports_mounts()?
                    && sm
                        .mount_parent_identity()?
                        .is_some_and(|p| p.zone == self.zone_id() && p.id == expected))
            })
            .await?
        {
            return Ok(());
        }
        self.found_mount_parent(Some(expected), authority).await?;
        let activation = self
            .node
            .commit_parent_mount_in(Operation::EnableReceipts { parent: expected }, authority)
            .await?;
        if activation.status != Status::Founded {
            return Err(RaftError::InvalidState(
                "original mount parent changed during qualification".into(),
            ));
        }
        Ok(())
    }

    /// Publish a desired physical slot using the target's committed identity.
    /// A target without a grant ledger returns `None` for scalar accounting.
    pub(crate) async fn publish_mount(
        &self,
        path: &str,
        target: &ZoneHandle,
        subtree: &str,
    ) -> Result<Option<Status>> {
        let Some((id, target_open)) = target
            .node
            .confirmed_read(FullStateMachine::mount_target_for_declaration)
            .await?
        else {
            return Ok(None);
        };
        let selection = Selection {
            target: id,
            zone: target.zone_id().into(),
            subtree: subtree.into(),
            publication: None,
        };
        let observe = || {
            self.node
                .confirmed_read(|sm| sm.declared_slot(self.zone_id(), path, &selection))
        };
        let (parent, slot) = match observe().await? {
            DeclaredSlot::Owned(parent, slot) => (parent, slot),
            DeclaredSlot::Unenrolled(_) if !target_open => {
                return Ok(Some(Status::TargetRefused(Decision::Closed)))
            }
            DeclaredSlot::Unenrolled(inventory) => {
                let occupied = tokio::task::spawn_blocking(move || inventory.contains_mount())
                    .await
                    .map_err(|error| RaftError::Storage(error.to_string()))??;
                if occupied {
                    return Err(RaftError::InvalidState(
                        "existing mounts require parent enrollment".into(),
                    ));
                }
                (self.ensure_mount_parent().await?.id, None)
            }
        };
        let status = match slot {
            Some(status) => status,
            None if !target_open => return Ok(Some(Status::TargetRefused(Decision::Closed))),
            None => {
                if !self
                    .node
                    .confirmed_read(|sm| sm.accepts_mount_declarations())
                    .await?
                {
                    let activation = self
                        .node
                        .commit_parent_mount(Operation::EnableDeclarations { parent })
                        .await?;
                    if activation.status != Status::Founded {
                        return Ok(Some(activation.status));
                    }
                }
                self.node
                    .commit_parent_mount(Operation::Declare {
                        parent,
                        path: path.to_owned(),
                        selection: selection.clone(),
                    })
                    .await?
                    .status
            }
        };
        if status != Status::Pending {
            return Ok(Some(status));
        }
        self.settle_next_mount(selection.target, target).await?;
        Ok(Some(match observe().await? {
            DeclaredSlot::Owned(id, status) if id == parent => status.unwrap_or(Status::Missing),
            _ => Status::WrongParent,
        }))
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
        self.settle_mount_with(
            target,
            target_group.zone_id(),
            None,
            |transfer, reported| {
                target_group.node.commit_queued_mount(
                    self.zone_id(),
                    target_group.zone_id(),
                    transfer,
                    reported,
                )
            },
        )
        .await
    }

    pub(crate) async fn settle_mount_with<F, Fut>(
        &self,
        target: Id,
        zone: &str,
        authority: Option<&StorageActivationView>,
        resolve: F,
    ) -> Result<Option<Outcome>>
    where
        F: FnOnce(Transfer, bool) -> Fut,
        Fut: std::future::Future<Output = Result<(Receipt, Option<i64>)>>,
    {
        let (operation, reported) = self
            .node
            .confirmed_read(|sm| {
                Ok((
                    sm.pending_mount_transfer(target, zone)?,
                    sm.reports_mounts()?,
                ))
            })
            .await?;
        let Some(operation) = operation else {
            return Ok(None);
        };
        let (receipt, count) = resolve(operation, reported).await?;
        if receipt.operation != operation
            || count.is_some() != reported
            || count.is_some_and(|n| n < 0)
        {
            return Err(RaftError::InvalidState(
                "invalid target mount observation".into(),
            ));
        }
        let settlement = match count {
            Some(links) => Operation::SettleObserved { receipt, links },
            None => Operation::Settle(receipt),
        };
        self.node
            .commit_parent_mount_in(settlement, authority)
            .await
            .map(Some)
    }
}
