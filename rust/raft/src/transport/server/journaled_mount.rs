//! Parent leaders resolve an original control-journal request against the target's retained receipt.
use super::mount_transfer::{parent_queue_matches, unavailable};
use super::{get_zone_node, ZoneRaftRegistry};
use crate::raft::{
    mount_parent::{Id, Status as MountStatus},
    mount_references::Operation,
    RaftError,
};
use crate::transport::proto::{JournaledMountRequest, MountTargetObservation, QueuedMountTransfer};
use crate::zone_op_journal::{ZoneOpJournal, STATUS_PENDING};
use contracts::{validate_zone_id_for, ZoneIdUse};
use tonic::Status;

pub(super) async fn advance_journaled_mount(
    registry: &ZoneRaftRegistry,
    peer: u64,
    request: JournaledMountRequest,
) -> Result<bool, Status> {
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
        return Err(Status::permission_denied(
            "requester is not a current parent member",
        ));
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
        return Ok(false);
    }
    let handle = crate::ZoneHandle::new(
        group.clone(),
        tokio::runtime::Handle::current(),
        binding.zone.clone(),
    );
    let result = handle
        .advance_journaled_mount(
            &request.operation_id,
            binding,
            Some(&view),
            |zone, transfer| async move {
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
                }
                let Operation::Transfer { target, change } = transfer else {
                    return Err(RaftError::InvalidState(
                        "expected a queued mount transfer".into(),
                    ));
                };
                let work = QueuedMountTransfer::from_change(&binding.zone, &zone, target, change);
                let observation = group
                    .mount_peer(peer)
                    .await?
                    .resolve_mount_target(work)
                    .await
                    .map_err(|e| RaftError::Transport(e.to_string()))?;
                let links = observation
                    .links
                    .ok_or_else(|| RaftError::InvalidState("target count absent".into()))?;
                let receipt = bincode::deserialize(&observation.receipt)?;
                Ok((receipt, links))
            },
        )
        .await
        .map_err(unavailable)?;
    Ok(result.status != MountStatus::Pending)
}

pub(super) async fn resolve_mount_target(
    registry: &ZoneRaftRegistry,
    peer: u64,
    work: QueuedMountTransfer,
) -> Result<MountTargetObservation, Status> {
    let (target, change) = work.transfer()?;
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
