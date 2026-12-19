//! Resolve one journaled transfer when the parent and target have independent placements.
use super::mount_transfer::{require_target, unavailable};
use super::{get_zone_node, ZoneRaftRegistry};
use crate::raft::{
    mount_parent::{Id, Intent, Status as MountStatus},
    mount_references::{Change, Operation},
    RaftError,
};
use crate::transport::{
    proto::{MountTargetObservation, QueuedMountTransfer},
    MountAuthority,
};
use crate::zone_op_journal::{NamespaceMount, ZoneOpJournal, STATUS_PENDING};
use tonic::Status;
use uuid::Uuid;

async fn pending_binding(
    registry: &ZoneRaftRegistry,
    id: &str,
    work: &QueuedMountTransfer,
    target: Id,
    change: Change,
) -> Result<NamespaceMount, Status> {
    contracts::validate_operation_id(id)
        .map_err(|_| Status::invalid_argument("invalid operation ID"))?;
    let control = get_zone_node(registry, contracts::CONTROL_ZONE_ID)?;
    let binding = control
        .confirmed_read(|sm| {
            let record = ZoneOpJournal::read_record(sm, id).map_err(RaftError::Storage)?;
            Ok(record
                .filter(|r| r.status == STATUS_PENDING && r.operation_id == id)
                .and_then(|r| {
                    let binding = r.namespace_mount?;
                    let matches = match &binding.intent {
                        Intent::Mount { selection, .. } => {
                            r.kind == "mount"
                                && r.zone_id == work.target_zone
                                && selection.target == target
                                && selection.zone == work.target_zone
                        }
                        Intent::UnmountAt { .. } | Intent::Unmount { .. } => {
                            r.kind == "unmount" && r.zone_id == work.parent_zone
                        }
                    };
                    (matches && binding.zone == work.parent_zone && binding.parent == change.parent)
                        .then_some(*binding)
                }))
        })
        .await
        .map_err(unavailable)?;
    binding.ok_or_else(|| Status::failed_precondition("no matching pending namespace operation"))
}

pub(super) async fn confirm(
    registry: &ZoneRaftRegistry,
    peer: u64,
    id: &str,
    work: &QueuedMountTransfer,
    target: Id,
    change: Change,
) -> Result<bool, Status> {
    MountAuthority::Target
        .require_peer_leader(registry, peer, &work.target_zone, Uuid::from_bytes(target))
        .await?;
    let binding = pending_binding(registry, id, work, target, change).await?;
    let parent = get_zone_node(registry, &work.parent_zone)?;
    let term = parent.term();
    if !parent.is_leader() {
        return Err(unavailable("parent leadership changed"));
    }
    let pending = parent
        .confirmed_read(|sm| {
            if !sm
                .mount_parent_identity()?
                .is_some_and(|p| p.id == binding.parent && p.zone == binding.zone)
            {
                return Ok(false);
            }
            // A publisher can help an earlier head on this same target. Both the
            // original request and that head must still be live in this parent.
            let fact = sm.recorded_mount(binding.parent, id, &binding.intent)?;
            Ok(fact.is_some_and(|r| {
                r.status == MountStatus::Pending
                    && r.selection
                        .is_some_and(|s| s.target == target && s.zone == work.target_zone)
            }) && super::mount_transfer::queue_head_matches(sm, work, target, change)?)
        })
        .await
        .map_err(unavailable)?;
    if !parent.is_leader() || parent.term() != term {
        return Err(unavailable("parent leadership changed"));
    }
    Ok(pending)
}

pub(super) async fn resolve(
    registry: &ZoneRaftRegistry,
    peer: u64,
    id: &str,
    work: &QueuedMountTransfer,
    target: Id,
    change: Change,
) -> Result<MountTargetObservation, Status> {
    let group = get_zone_node(registry, &work.target_zone)?;
    let view = group.storage_activation_view().await.map_err(unavailable)?;
    require_target(&group, target).await?;
    MountAuthority::Parent
        .require_peer_leader(
            registry,
            peer,
            &work.parent_zone,
            Uuid::from_bytes(change.parent),
        )
        .await?;
    pending_binding(registry, id, work, target, change).await?;
    let control = get_zone_node(registry, contracts::CONTROL_ZONE_ID)?;
    let mut parent = control.mount_peer(peer).await.map_err(unavailable)?;
    if !parent
        .confirm_queued_mount(work.clone())
        .await
        .map_err(unavailable)?
    {
        return Err(Status::failed_precondition(
            "original parent has no matching pending transfer",
        ));
    }
    let operation = Operation::Transfer { target, change };
    let applied = group
        .commit_queued_transfer(operation, Some(view))
        .await
        .map_err(unavailable)?;
    let (receipt, count) = group
        .retained_mount_with_links(operation)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("target has no retained transfer"))?;
    if receipt != applied {
        return Err(Status::failed_precondition(
            "target transfer receipt changed",
        ));
    }
    Ok(MountTargetObservation {
        receipt: bincode::serialize(&receipt).map_err(|e| Status::internal(e.to_string()))?,
        links: Some(count),
    })
}
