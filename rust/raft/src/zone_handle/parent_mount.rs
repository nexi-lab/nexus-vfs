//! Bind a namespace to its zone and drive the next change against its selected target.
use super::ZoneHandle;
use crate::raft::{
    mount_parent::{
        DeclaredSlot, FounderDeclaration, Id, Intent, MountNamespace, Operation, Outcome, Parent,
        SelectedMount, Selection, Status,
    },
    mount_references::{Decision, Operation as Transfer, Receipt},
    RaftError, Result, StorageActivationView,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetGrants {
    Unenrolled,
    Open,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeclarationMode {
    Create,
    Reconcile,
}

/// Why a mount of `target` in `parent` is refused on a node that keeps its
/// store of `zone` in the released format.
pub(crate) fn mount_needs_store_upgrade(parent: &str, target: &str, zone: &str) -> String {
    format!(
        "mounting '{target}' in '{parent}' needs this node's store of '{zone}' out of the \
         released format; pass --allow-storage-upgrade to permit it"
    )
}

impl ZoneHandle {
    /// Bind a namespace to one physical history. Concurrent founders and cold
    /// retries use the committed identity of that history.
    pub async fn ensure_mount_parent(&self) -> Result<Parent> {
        let Some(leader) = self.node.leader_id().filter(|id| *id != self.node.id()) else {
            return self.found_mount_parent(None, None).await;
        };
        let namespace = self
            .node
            .confirmed_read(|sm| sm.mount_namespace(self.zone_id()))
            .await?;
        if let MountNamespace::Established(parent) = namespace {
            return Ok(parent);
        }
        let id = self
            .node
            .establish_parent_at_leader(leader, self.zone_id())
            .await?;
        self.committed_mount_parent(Some(id)).await
    }

    pub(crate) async fn found_mount_parent(
        &self,
        expected: Option<Id>,
        authority: Option<&StorageActivationView>,
    ) -> Result<Parent> {
        let zone = self.zone_id();
        let namespace = self
            .node
            .confirmed_read(|sm| sm.mount_namespace(zone))
            .await?;
        if expected.is_some() && expected != namespace.id() {
            return Err(RaftError::InvalidState(
                "original mount parent changed".into(),
            ));
        }
        let physical = match namespace {
            MountNamespace::Established(parent) => return Ok(parent),
            MountNamespace::Unfounded(physical) => physical,
        };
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
            Status::WrongParent => self.committed_mount_parent(expected).await,
            _ => Err(RaftError::ProposalRejected(format!(
                "cannot found parent namespace: {status:?}"
            ))),
        }
    }

    async fn committed_mount_parent(&self, expected: Option<Id>) -> Result<Parent> {
        self.node
            .confirmed_read(|sm| sm.mount_parent_identity())
            .await?
            .filter(|parent| {
                parent.zone == self.zone_id() && expected.is_none_or(|id| parent.id == id)
            })
            .ok_or_else(|| RaftError::InvalidState("conflicting mount parent identity".into()))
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
    /// An established namespace can acquire the first grant on an identified volume.
    pub(crate) async fn publish_mount(
        &self,
        path: &str,
        target: &ZoneHandle,
        subtree: &str,
        mode: DeclarationMode,
    ) -> Result<Option<Status>> {
        let Some((id, grants)) = target
            .node
            .confirmed_unless_released(|sm| {
                if mode == DeclarationMode::Reconcile && subtree != contracts::VFS_ROOT {
                    sm.namespace_view()?.directory_exists(subtree)?;
                }
                match sm.grant_target_state()? {
                    Some((id, true)) => Ok(Some((id, TargetGrants::Open))),
                    Some((id, false)) => Ok(Some((id, TargetGrants::Closed))),
                    None => Ok(sm
                        .physical_volume_id()?
                        .map(|id| (id, TargetGrants::Unenrolled))),
                }
            })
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
        self.declare_mount(path, target, &selection, grants, mode)
            .await
    }

    /// Retain the physical target and file publication named by the source grant.
    pub(crate) async fn publish_copied_mount(
        &self,
        path: &str,
        target: &ZoneHandle,
        source_zone: &str,
        selected: Option<&SelectedMount>,
    ) -> Result<Option<Status>> {
        if !target
            .node
            .confirms_mount_source(source_zone, target.zone_id(), selected)
            .await?
        {
            return Err(RaftError::InvalidState(format!(
                "cannot confirm the original target of mount '{}:{path}'",
                self.zone_id()
            )));
        }
        let Some(slot) = selected else {
            return Ok(None);
        };
        self.declare_mount(
            path,
            target,
            &slot.target,
            TargetGrants::Open,
            DeclarationMode::Create,
        )
        .await
    }

    async fn confirm_declared_mount(
        &self,
        path: &str,
        target: &ZoneHandle,
        selected: &SelectedMount,
    ) -> Result<Status> {
        target
            .node
            .read_published_mount(
                self.zone_id(),
                path,
                target.zone_id(),
                Some(selected),
                |_| Ok(Status::Mounted),
            )
            .await
    }

    async fn declare_mount(
        &self,
        path: &str,
        target: &ZoneHandle,
        selection: &Selection,
        grants: TargetGrants,
        mode: DeclarationMode,
    ) -> Result<Option<Status>> {
        let observe = || {
            self.node
                .confirmed_unless_released(|sm| sm.declared_slot(self.zone_id(), path, selection))
        };
        let prepare_directory = || async {
            if mode == DeclarationMode::Reconcile
                && selection.subtree != contracts::VFS_ROOT
                && !target.ensure_directory(&selection.subtree).await?
            {
                return Err(RaftError::ProposalRejected(
                    "declared directory changed during creation".into(),
                ));
            }
            Ok(())
        };
        let (parent, slot) = match observe().await? {
            DeclaredSlot::Published(slot) => {
                prepare_directory().await?;
                return self
                    .confirm_declared_mount(path, target, &slot)
                    .await
                    .map(Some);
            }
            DeclaredSlot::DifferentSubtree { parent, generation }
                if mode == DeclarationMode::Reconcile =>
            {
                prepare_directory().await?;
                let out = self
                    .node
                    .commit_parent_mount(Operation::ReconcileDeclaration(FounderDeclaration {
                        parent,
                        path: path.to_owned(),
                        previous: Some(generation),
                        selection: selection.clone(),
                    }))
                    .await?;
                if out.status != Status::Pending {
                    return Ok(Some(out.status));
                }
                let successor = out.generation.ok_or_else(|| {
                    RaftError::InvalidState("accepted mount replacement has no generation".into())
                })?;
                return self
                    .finish_declared_replacement(path, target, selection, parent, successor)
                    .await
                    .map(Some);
            }
            DeclaredSlot::Replacing { parent, successor } if mode == DeclarationMode::Reconcile => {
                prepare_directory().await?;
                return self
                    .finish_declared_replacement(path, target, selection, parent, successor)
                    .await
                    .map(Some);
            }
            DeclaredSlot::DifferentSubtree { .. } | DeclaredSlot::Replacing { .. } => {
                return Ok(Some(Status::Occupied))
            }
            DeclaredSlot::Owned(parent, slot) => (parent, slot),
            DeclaredSlot::Unenrolled(_) if grants == TargetGrants::Closed => {
                return Ok(Some(Status::TargetRefused(Decision::Closed)))
            }
            DeclaredSlot::Unenrolled(inventory) => {
                if grants == TargetGrants::Unenrolled && inventory.is_mount_at(path)? {
                    return Ok(None);
                }
                // An owned mount takes this node's stores of both zones out of
                // the format the previous release reads. A node that may not
                // do that mounts an unenrolled target as that release does.
                // A node that may asks for the owned mount, and its groups
                // decide: the mount waits while one of their members cannot
                // follow.
                let ownable = self.node.storage_upgradable();
                if grants == TargetGrants::Unenrolled
                    && !(ownable && target.node.storage_upgradable())
                {
                    return Ok(None);
                }
                // An enrolled target grants only to an owned namespace.
                if !ownable {
                    return Err(RaftError::ProposalRejected(mount_needs_store_upgrade(
                        self.zone_id(),
                        target.zone_id(),
                        self.zone_id(),
                    )));
                }
                let occupied = tokio::task::spawn_blocking(move || inventory.first_mount_path())
                    .await
                    .map_err(|error| RaftError::Storage(error.to_string()))??;
                if let Some(path) = occupied {
                    return Err(RaftError::InvalidState(format!(
                        "existing mount {path} requires parent enrollment"
                    )));
                }
                (self.ensure_mount_parent().await?.id, None)
            }
        };
        let status = match slot {
            Some(Status::Pending) => {
                prepare_directory().await?;
                Status::Pending
            }
            Some(status) => status,
            None if grants == TargetGrants::Closed => {
                return Ok(Some(Status::TargetRefused(Decision::Closed)))
            }
            None => {
                // This node may not enroll the target, so the declaration
                // could not settle here. Refuse before it commits.
                if grants == TargetGrants::Unenrolled && !target.node.storage_upgradable() {
                    return Err(RaftError::ProposalRejected(mount_needs_store_upgrade(
                        self.zone_id(),
                        target.zone_id(),
                        target.zone_id(),
                    )));
                }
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
                prepare_directory().await?;
                let operation = match mode {
                    DeclarationMode::Reconcile => {
                        Operation::ReconcileDeclaration(FounderDeclaration {
                            parent,
                            path: path.to_owned(),
                            previous: None,
                            selection: selection.clone(),
                        })
                    }
                    DeclarationMode::Create => Operation::Declare {
                        parent,
                        path: path.to_owned(),
                        selection: selection.clone(),
                    },
                };
                self.node.commit_parent_mount(operation).await?.status
            }
        };
        match status {
            Status::Pending => {
                self.settle_next_mount(selection.target, target).await?;
            }
            // Another caller may have settled the same declaration before our proposal.
            Status::Mounted => {}
            other => return Ok(Some(other)),
        }
        match observe().await? {
            DeclaredSlot::Published(slot) if slot.parent == parent => self
                .confirm_declared_mount(path, target, &slot)
                .await
                .map(Some),
            DeclaredSlot::Owned(id, status) if id == parent => {
                Ok(Some(status.unwrap_or(Status::Missing)))
            }
            _ => Ok(Some(Status::WrongParent)),
        }
    }

    async fn finish_declared_replacement(
        &self,
        path: &str,
        target: &ZoneHandle,
        selection: &Selection,
        parent: Id,
        successor: u64,
    ) -> Result<Status> {
        let mut advanced = true;
        // The queue head this call last tried to settle. The release worker
        // settles the same queue: a head that it settled first has moved on,
        // and that is progress as much as a settlement made here.
        let mut tried = None;
        loop {
            let (slot, head) = self
                .node
                .confirmed_read(|sm| {
                    Ok((
                        sm.declared_slot(self.zone_id(), path, selection)?,
                        sm.pending_mount_transfer(selection.target, target.zone_id())?,
                    ))
                })
                .await?;
            match slot {
                DeclaredSlot::Published(slot)
                    if slot.parent == parent && slot.generation == successor =>
                {
                    return self.confirm_declared_mount(path, target, &slot).await;
                }
                DeclaredSlot::Replacing {
                    parent: id,
                    successor: active,
                } if id == parent && active == successor => {
                    if !advanced && head == tried {
                        return Ok(Status::Pending);
                    }
                    tried = head;
                    let settled = self.settle_next_mount(selection.target, target).await?;
                    if let Some(out) = &settled {
                        if out.generation == Some(successor)
                            && matches!(out.status, Status::TargetRefused(_))
                        {
                            return Ok(out.status);
                        }
                    }
                    advanced = settled.is_some_and(|out| out.status.settled_transfer());
                }
                _ => return Ok(Status::Occupied),
            }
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
