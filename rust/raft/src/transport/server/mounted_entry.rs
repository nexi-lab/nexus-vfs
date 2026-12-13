//! Read a mounted namespace entry across separately placed parent and target groups.
use super::{get_zone_node, mount_transfer::unavailable, ZoneRaftRegistry};
use crate::raft::{
    mount_parent::{Id, Selection},
    FullStateMachine, ZoneConsensus,
};
use crate::transport::{
    mount_authority::control_members,
    proto::{
        raft_query::Query, raft_query_response::Result as Value, MountedEntryResult,
        PublishedMountSlot, PublishedMountTarget, ReadMountedEntry,
    },
};
use tonic::Status;

async fn observe<T>(
    node: &ZoneConsensus<FullStateMachine>,
    leader_only: bool,
    read: impl FnOnce(&FullStateMachine) -> crate::raft::Result<T>,
) -> Result<T, Status> {
    let term = node.term();
    if leader_only && !node.is_leader() {
        return Err(unavailable("addressed mount replica is not the leader"));
    }
    let result = node.confirmed_read(read).await.map_err(unavailable)?;
    if !node.is_replication_member(node.id())
        || (leader_only && (!node.is_leader() || node.term() != term))
    {
        return Err(unavailable(
            "mount replica membership or leadership changed",
        ));
    }
    Ok(result)
}

fn parent_id(slot: &PublishedMountSlot) -> Result<Id, Status> {
    contracts::validate_zone_path(&slot.path)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    if slot.generation == 0 {
        return Err(Status::invalid_argument("missing mount generation"));
    }
    uuid::Uuid::from_slice(&slot.parent_id)
        .ok()
        .filter(|id| !id.is_nil())
        .map(|id| *id.as_bytes())
        .ok_or_else(|| Status::invalid_argument("invalid mount parent"))
}

pub(super) async fn published_target(
    registry: &ZoneRaftRegistry,
    peer: u64,
    zone: &str,
    slot: &PublishedMountSlot,
    leader_only: bool,
) -> Result<PublishedMountTarget, Status> {
    let id = parent_id(slot)?;
    control_members(registry, peer).await?;
    let parent = get_zone_node(registry, zone)?;
    let selection = observe(&parent, leader_only, |sm| {
        Ok(sm
            .namespace_view()?
            .mount_grant_at(zone, &slot.path)?
            .filter(|bound| bound.parent == id && bound.generation == slot.generation)
            .map(|bound| bound.target))
    })
    .await?
    .ok_or_else(|| {
        Status::failed_precondition("parent did not confirm the published generation")
    })?;
    Ok(PublishedMountTarget {
        target_id: selection.target.to_vec(),
        zone: selection.zone,
        subtree: selection.subtree,
        publication: selection.publication.map(Vec::from),
    })
}

pub(super) async fn read(
    registry: &ZoneRaftRegistry,
    peer: u64,
    zone: &str,
    request: &ReadMountedEntry,
    leader_only: bool,
) -> Result<MountedEntryResult, Status> {
    let slot = request
        .slot
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("missing mount slot"))?;
    let parent = parent_id(slot)?;
    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &request.parent_zone)
        .map_err(|_| Status::invalid_argument("invalid parent zone"))?;
    contracts::validate_zone_path(&request.relative_path)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let (control, _) = control_members(registry, peer).await?;
    let mut source = control
        .mount_peer(peer)
        .await
        .map_err(unavailable)?
        .into_mount_api(request.parent_zone.clone())
        .map_err(unavailable)?;
    // Ask the authenticated sender's own replica. This query has no forwarding path.
    let Value::PublishedMountTarget(observed) = source
        .confirmed_query(Query::PublishedMountSlot(slot.clone()), false)
        .await
        .map_err(unavailable)?
    else {
        return Err(unavailable("parent omitted its published mount target"));
    };
    if observed.zone != zone {
        return Err(Status::failed_precondition(
            "published mount selects another zone",
        ));
    }
    let decode = |bytes: &[u8]| {
        Id::try_from(bytes).map_err(|_| unavailable("malformed published mount identity"))
    };
    let selection = Selection {
        target: decode(&observed.target_id)?,
        zone: observed.zone,
        subtree: observed.subtree,
        publication: observed.publication.as_deref().map(decode).transpose()?,
    };
    let target = get_zone_node(registry, zone)?;
    // Node channels can serve node-owned grants. Replica-owner grants have a
    // separate origin and cannot match this lookup.
    let view = observe(&target, leader_only, |sm| {
        if !sm.confirms_published_grant(parent, slot.generation, &selection, None)? {
            return Ok(None);
        }
        sm.namespace_view().map(Some)
    })
    .await?
    .ok_or_else(|| Status::failed_precondition("target did not confirm the published grant"))?;
    // The read transaction pins the same applied image after the apply lock is released.
    let entry = view
        .mounted_entry(&selection.subtree, &request.relative_path)
        .map_err(unavailable)?;
    Ok(MountedEntryResult {
        relative_path: entry.relative_path.into(),
        metadata: entry.metadata,
        has_children: entry.has_children,
    })
}
