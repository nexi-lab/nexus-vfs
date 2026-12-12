//! Parent leaders resolve an original control-journal request against the target's retained receipt.
use super::mount_transfer::{parent_queue_matches, unavailable};
use super::{get_zone_node, ZoneRaftRegistry};
use crate::raft::{
    mount_parent::{Id, Status as MountStatus},
    mount_references::Operation,
    RaftError,
};
use crate::transport::proto::{queued_mount_confirmation::Decision, QueuedMountConfirmation};
use crate::transport::proto::{JournaledMountRequest, MountTargetObservation, QueuedMountTransfer};
use crate::zone_op_journal::{ZoneOpJournal, STATUS_PENDING};
use contracts::{validate_zone_id_for, ZoneIdUse};
use prost::Message;
use tonic::Status;

pub(super) async fn advance_journaled_mount(
    registry: &ZoneRaftRegistry,
    peer: u64,
    request: JournaledMountRequest,
) -> Result<QueuedMountConfirmation, Status> {
    validate_zone_id_for(ZoneIdUse::ExistingRef, &request.parent_zone)
        .map_err(|_| Status::invalid_argument("invalid parent zone"))?;
    contracts::validate_operation_id(&request.operation_id)
        .map_err(|_| Status::invalid_argument("invalid operation ID"))?;
    let expected: Id = request
        .parent_id
        .as_slice()
        .try_into()
        .map_err(|_| Status::invalid_argument("invalid parent identity"))?;
    let group = get_zone_node(registry, &request.parent_zone)?;
    let view = group.storage_activation_view().await.map_err(unavailable)?;
    if !view.member_ids().contains(&peer) {
        if !registry.hosts(contracts::CONTROL_ZONE_ID) {
            return Err(Status::permission_denied(
                "requester is not an admitted mount coordinator",
            ));
        }
        super::super::mount_authority::control_members(registry, peer).await?;
    }
    let control = get_zone_node(registry, contracts::CONTROL_ZONE_ID)?;
    let record = control
        .confirmed_read(|sm| {
            ZoneOpJournal::read_record(sm, &request.operation_id).map_err(RaftError::Storage)
        })
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            Status::failed_precondition("operation is absent from the parent leader's journal")
        })?;
    let binding = record
        .namespace_mount
        .as_ref()
        .filter(|b| {
            b.parent == expected
                && b.zone == request.parent_zone
                && record.operation_id == request.operation_id
                && matches!(record.kind.as_str(), "mount" | "unmount")
        })
        .ok_or_else(|| {
            Status::failed_precondition("operation has a different namespace binding")
        })?;
    if record.status != STATUS_PENDING {
        return Ok(QueuedMountConfirmation::default());
    }
    let handle = crate::ZoneHandle::new(
        group.clone(),
        tokio::runtime::Handle::current(),
        binding.zone.clone(),
    );
    let id = request.operation_id.as_str();
    let result = handle
        .advance_journaled_mount(id, binding, Some(&view), |zone, transfer| async move {
            // A locally elected target can confirm its receipt directly.
            if let Some(local) = registry
                .try_get_node(&zone)
                .map_err(|e| RaftError::Transport(e.to_string()))?
            {
                if local.is_leader() {
                    return local
                        .resolve_public_mount(&binding.zone, &zone, transfer)
                        .await;
                }
            } else {
                return registry
                    .resolve_remote_mount(id, &binding.zone, &zone, transfer)
                    .await;
            }
            group
                .resolve_mount_on_peer(peer, &binding.zone, &zone, transfer)
                .await
        })
        .await
        .map_err(unavailable)?;
    if result.status == MountStatus::Pending {
        return Ok(QueuedMountConfirmation::default());
    }
    let decision = match crate::zone_runtime::mount_decision(
        id,
        &record.kind,
        &record.zone_id,
        binding,
        result,
    ) {
        Ok(receipt) => Decision::ZoneReceipt(receipt.encode_to_vec()),
        Err(crate::ZoneRuntimeError::Conflict(reason)) => Decision::Rejection(reason),
        Err(error) => return Err(unavailable(error)),
    };
    Ok(QueuedMountConfirmation {
        confirmed: true,
        decision: Some(decision),
    })
}

pub(super) async fn resolve_mount_target(
    registry: &ZoneRaftRegistry,
    peer: u64,
    work: QueuedMountTransfer,
) -> Result<MountTargetObservation, Status> {
    let (target, change) = work.transfer()?;
    if let Some(id) = &work.journal_operation_id {
        return super::journaled_transfer::resolve(registry, peer, id, &work, target, change).await;
    }
    let parent = get_zone_node(registry, &work.parent_zone)?;
    if !parent
        .membership()
        .await
        .map_err(unavailable)?
        .voters
        .contains(&peer)
    {
        return Err(Status::permission_denied(
            "target resolution requires a voting parent member",
        ));
    }
    if parent.leader_id() != Some(peer)
        || !parent_queue_matches(&parent, &work, target, change).await?
        || parent.leader_id() != Some(peer)
    {
        return Err(Status::failed_precondition(
            "parent leader or pending mount transfer changed",
        ));
    }
    let group = get_zone_node(registry, &work.target_zone)?;
    let members = group.membership().await.map_err(unavailable)?;
    if !members.voters.contains(&group.id()) && !members.learners.contains(&group.id()) {
        return Err(Status::failed_precondition(
            "resolver is not a current target member",
        ));
    }
    let (receipt, links) = group
        .resolve_public_mount(
            &work.parent_zone,
            &work.target_zone,
            Operation::Transfer { target, change },
        )
        .await
        .map_err(unavailable)?;
    Ok(MountTargetObservation {
        receipt: bincode::serialize(&receipt).map_err(|e| Status::internal(e.to_string()))?,
        links: Some(links),
    })
}

pub(super) async fn inspect_slot(
    registry: &ZoneRaftRegistry,
    peer: u64,
    zone: &str,
    slot: &crate::transport::proto::InspectMountSlot,
) -> Result<crate::transport::proto::MountSlotResult, Status> {
    use crate::zone_runtime::{select_mount_parent, ParentSlot};
    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
        .map_err(|_| Status::invalid_argument("invalid parent zone"))?;
    let expected = uuid::Uuid::from_slice(&slot.parent_id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(|| Status::invalid_argument("expected a physical parent UUID"))?;
    if let Some(path) = slot.release_path.as_deref() {
        contracts::validate_zone_wire_path(path)
            .map_err(|_| Status::invalid_argument("invalid release path"))?;
    }
    super::super::mount_authority::control_members(registry, peer).await?;
    let node = get_zone_node(registry, zone)?;
    let term = node.term();
    if !node.is_leader() {
        return Err(unavailable("parent leadership changed"));
    }
    let handle =
        crate::ZoneHandle::new(node.clone(), tokio::runtime::Handle::current(), zone.into());
    let observed = select_mount_parent(&handle, slot.release_path.as_deref(), Some(expected))
        .await
        .map_err(|e| match e {
            crate::ZoneRuntimeError::RecoveryRequired(_) | crate::ZoneRuntimeError::Conflict(_) => {
                Status::failed_precondition(e.to_string())
            }
            _ => unavailable(e),
        })?;
    if !node.is_leader() || node.term() != term {
        return Err(unavailable("parent leadership changed"));
    }
    let (missing, generation) = match observed {
        ParentSlot::Selected(_, generation) => (false, generation),
        ParentSlot::Missing => (true, None),
    };
    Ok(crate::transport::proto::MountSlotResult {
        parent_id: expected.as_bytes().to_vec(),
        missing,
        generation,
    })
}
