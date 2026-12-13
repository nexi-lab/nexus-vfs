//! Establish the local parent group's identity and inspect a slot at the selected parent.
use super::{get_zone_node, mount_transfer::unavailable, ZoneRaftRegistry};
use crate::transport::proto::MountParentResult;
use tonic::Status;

fn validate_parent(zone: &str) -> Result<(), Status> {
    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
        .map_err(|_| Status::invalid_argument("invalid parent zone"))
}

pub(super) async fn establish(
    registry: &ZoneRaftRegistry,
    peer: u64,
    zone: String,
) -> Result<MountParentResult, Status> {
    validate_parent(&zone)?;
    let node = get_zone_node(registry, &zone)?;
    let view = node.storage_activation_view().await.map_err(unavailable)?;
    if !view.member_ids().contains(&peer) {
        return Err(Status::permission_denied(
            "establishing a parent requires parent membership",
        ));
    }
    let handle = crate::ZoneHandle::new(node.clone(), tokio::runtime::Handle::current(), zone);
    let parent = handle
        .found_mount_parent(None, Some(&view))
        .await
        .map_err(unavailable)?;
    node.storage_activation_view()
        .await
        .map_err(unavailable)?
        .confirm(&view)
        .map_err(unavailable)?;
    Ok(MountParentResult {
        parent_id: Some(parent.id.to_vec()),
    })
}

pub(super) async fn inspect_slot(
    registry: &ZoneRaftRegistry,
    peer: u64,
    zone: &str,
    slot: &crate::transport::proto::InspectMountSlot,
) -> Result<crate::transport::proto::MountSlotResult, Status> {
    use crate::zone_runtime::{select_mount_parent, ParentSlot};
    validate_parent(zone)?;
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

impl crate::transport::proto::GetPublishedMount {
    pub(super) async fn authorize(
        &self,
        registry: &ZoneRaftRegistry,
        peer: u64,
        zone: &str,
    ) -> Result<(), Status> {
        validate_parent(zone)?;
        contracts::validate_zone_wire_path(&self.path)
            .map_err(|_| Status::invalid_argument("invalid mount path"))?;
        for id in [&self.parent_id, &self.target_id] {
            if !uuid::Uuid::from_slice(id).is_ok_and(|id| !id.is_nil()) {
                return Err(Status::invalid_argument("expected a non-nil mount UUID"));
            }
        }
        if self.generation == 0 {
            return Err(Status::invalid_argument(
                "expected a positive mount generation",
            ));
        }
        super::super::mount_authority::control_members(registry, peer).await?;
        if registry.deletion_outranks_disk(zone) {
            return Err(Status::failed_precondition(
                "local mount parent was retired",
            ));
        }
        Ok(())
    }

    pub(super) fn observe(
        &self,
        sm: &crate::raft::FullStateMachine,
        zone: &str,
    ) -> crate::raft::Result<crate::transport::proto::PublishedMountResult> {
        let slot = sm
            .namespace_view()?
            .routed_slot(zone, &self.path, None)?
            .filter(|slot| {
                slot.parent.as_slice() == self.parent_id
                    && slot.generation == self.generation
                    && slot.target.target.as_slice() == self.target_id
            })
            .ok_or_else(|| {
                crate::raft::RaftError::InvalidState(
                    "parent does not publish this mount generation and target".into(),
                )
            })?;
        Ok(crate::transport::proto::PublishedMountResult {
            target_zone: slot.target.zone,
            subtree: slot.target.subtree,
            publication_id: slot.target.publication.map(Vec::from),
        })
    }
}
