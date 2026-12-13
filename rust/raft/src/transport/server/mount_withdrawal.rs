//! The parent leader obtains a live, authorized physical selection from the ingress Node.
use super::mount_transfer::unavailable;
use super::{get_zone_node, ZoneRaftRegistry};
use crate::raft::mount_parent::Disposition;
use crate::transport::proto::{
    mount_withdrawal_selection::Action, MountWithdrawalCall, MountWithdrawalSelection,
};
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
    let (generation, disposition) = selected_removal(&selection)?;
    let path = selection.path;
    let selected = node
        .confirmed_read(|sm| sm.select_withdrawal(&zone, &path, None))
        .await
        .map_err(unavailable)?
        .filter(|s| s.parent == original && s.generation == generation)
        .ok_or_else(|| Status::failed_precondition("original physical mount changed"))?;
    let parent = crate::ZoneHandle::new(node, tokio::runtime::Handle::current(), zone);
    parent
        .finish_withdrawal(
            registry,
            &path,
            &selected,
            disposition,
            Some(&view),
            Some(peer),
        )
        .await
        .map_err(unavailable)?;
    Ok(true)
}

fn selected_removal(selection: &MountWithdrawalSelection) -> Result<(u64, Disposition), Status> {
    match selection.action {
        Some(Action::Generation(id)) if id != 0 => Ok((id, Disposition::RestoreDirectory)),
        Some(Action::UnlinkGeneration(id)) if id != 0 => Ok((id, Disposition::Unlink)),
        _ => Err(Status::failed_precondition(
            "invalid mount removal selection",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    struct PriorSelection {
        #[prost(uint64, tag = "3")]
        generation: u64,
    }

    #[test]
    fn unlink_cannot_be_decoded_as_a_prior_directory_restoration() {
        let generation = 51;
        let prior = PriorSelection { generation }.encode_to_vec();
        let current = MountWithdrawalSelection::decode(prior.as_slice()).unwrap();
        assert_eq!(
            selected_removal(&current).unwrap(),
            (generation, Disposition::RestoreDirectory)
        );
        for (action, expected) in [
            (Action::Generation(generation), generation),
            (Action::UnlinkGeneration(generation), 0),
        ] {
            let selection = MountWithdrawalSelection {
                action: Some(action),
                ..Default::default()
            };
            let bytes = selection.encode_to_vec();
            assert_eq!(
                PriorSelection::decode(bytes.as_slice()).unwrap().generation,
                expected
            );
            if expected == 0 {
                assert_eq!(
                    selected_removal(&selection).unwrap(),
                    (generation, Disposition::Unlink)
                );
            }
        }
        for action in [
            None,
            Some(Action::Generation(0)),
            Some(Action::UnlinkGeneration(0)),
        ] {
            assert!(selected_removal(&MountWithdrawalSelection {
                action,
                ..Default::default()
            })
            .is_err());
        }
    }
}
