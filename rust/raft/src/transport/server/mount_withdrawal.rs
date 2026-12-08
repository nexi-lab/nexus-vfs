//! The parent leader obtains a live, authorized physical selection from the ingress Node.
use super::mount_transfer::unavailable;
use super::{get_zone_node, ZoneRaftRegistry};
use crate::transport::proto::{MountWithdrawalCall, MountWithdrawalSelection};
use crate::zone_handle::withdrawal::WithdrawalCalls;
use contracts::{validate_zone_id_for, ZoneIdUse};
use std::sync::Arc;
use tonic::Status;
use uuid::Uuid;

fn validate(call: &MountWithdrawalCall) -> Result<Uuid, Status> {
    validate_zone_id_for(ZoneIdUse::ExistingRef, &call.parent_zone)
        .map_err(|_| Status::invalid_argument("invalid parent zone"))?;
    Uuid::from_slice(&call.call_id).map_err(|_| Status::invalid_argument("invalid withdrawal call"))
}

pub(super) async fn get_mount_withdrawal(
    registry: &ZoneRaftRegistry,
    peer: u64,
    call: MountWithdrawalCall,
) -> Result<MountWithdrawalSelection, Status> {
    let id = validate(&call)?;
    let parent = get_zone_node(registry, &call.parent_zone)?;
    if parent.leader_id() != Some(peer)
        || !parent
            .membership()
            .await
            .map_err(unavailable)?
            .voters
            .contains(&peer)
        || parent.leader_id() != Some(peer)
    {
        return Err(Status::permission_denied(
            "withdrawal selection requires the elected parent",
        ));
    }
    WithdrawalCalls::for_parent(registry, &call.parent_zone, &parent)
        .map_err(unavailable)?
        .selection(&id)
        .ok_or_else(|| Status::failed_precondition("withdrawal call is no longer active"))
}

pub(super) async fn withdraw_mount(
    registry: &Arc<ZoneRaftRegistry>,
    peer: u64,
    call: MountWithdrawalCall,
) -> Result<bool, Status> {
    validate(&call)?;
    let zone = call.parent_zone.clone();
    let node = get_zone_node(registry, &zone)?;
    let view = node.storage_activation_view().await.map_err(unavailable)?;
    if !view.member_ids().contains(&peer) {
        return Err(Status::permission_denied(
            "withdrawal requires a current parent member",
        ));
    }
    let selection = node
        .mount_peer(peer)
        .await
        .map_err(unavailable)?
        .get_mount_withdrawal(call)
        .await
        .map_err(unavailable)?;
    let original: [u8; 16] = selection
        .parent_id
        .as_slice()
        .try_into()
        .map_err(|_| Status::failed_precondition("invalid parent identity"))?;
    let path = selection.path;
    let selected = node
        .confirmed_read(|sm| sm.select_withdrawal(&zone, &path, None))
        .await
        .map_err(unavailable)?
        .filter(|s| s.parent == original && s.generation == selection.generation)
        .ok_or_else(|| Status::failed_precondition("original physical mount changed"))?;
    let parent = crate::ZoneHandle::new(node, tokio::runtime::Handle::current(), zone);
    parent
        .finish_withdrawal(registry, &path, &selected, Some(&view), Some(peer))
        .await
        .map_err(unavailable)?;
    Ok(true)
}
