//! The target leader confirms the exact pending work with the requesting member's parent.
use super::{get_zone_node, ZoneRaftRegistry};
use crate::raft::{
    mount_parent::Id,
    mount_references::{Change, Effect, Operation},
    FullStateMachine, ZoneConsensus,
};
use crate::transport::proto::{queued_mount_transfer, QueuedMountTransfer};
use contracts::{validate_zone_id_for, ZoneIdUse};
use tonic::Status;

impl QueuedMountTransfer {
    pub(crate) fn from_change(
        parent_zone: &str,
        target_zone: &str,
        target: Id,
        change: Change,
    ) -> Self {
        Self {
            journal_operation_id: None,
            parent_zone: parent_zone.into(),
            target_zone: target_zone.into(),
            parent_id: change.parent.into(),
            target_id: target.into(),
            generation: change.generation,
            sequence: change.sequence,
            effect: Some(match change.effect {
                Effect::Grant { publication } => queued_mount_transfer::Effect::Grant(
                    publication.map(|id| id.to_vec()).unwrap_or_default(),
                ),
                Effect::Adopt => queued_mount_transfer::Effect::Adopt(true),
                Effect::Release => queued_mount_transfer::Effect::Release(true),
            }),
        }
    }

    pub(super) fn transfer(&self) -> Result<(Id, Change), Status> {
        fn identity(bytes: &[u8]) -> Result<Id, Status> {
            bytes
                .try_into()
                .map_err(|_| Status::invalid_argument("expected a 16-byte mount identity"))
        }
        for zone in [&self.parent_zone, &self.target_zone] {
            validate_zone_id_for(ZoneIdUse::ExistingRef, zone)
                .map_err(|_| Status::invalid_argument("invalid mount transfer zone"))?;
        }
        let effect = match &self.effect {
            Some(queued_mount_transfer::Effect::Grant(bytes)) => Effect::Grant {
                publication: if bytes.is_empty() {
                    None
                } else {
                    Some(identity(bytes)?)
                },
            },
            Some(queued_mount_transfer::Effect::Adopt(true)) => Effect::Adopt,
            Some(queued_mount_transfer::Effect::Release(true)) => Effect::Release,
            _ => {
                return Err(Status::invalid_argument(
                    "expected a grant, release or original mount adoption",
                ))
            }
        };
        if self.generation == 0 || self.sequence == 0 {
            return Err(Status::invalid_argument(
                "mount transfer has no generation or sequence",
            ));
        }
        Ok((
            identity(&self.target_id)?,
            Change {
                parent: identity(&self.parent_id)?,
                generation: self.generation,
                sequence: self.sequence,
                effect,
            },
        ))
    }
}

pub(super) fn unavailable(error: impl std::fmt::Display) -> Status {
    Status::unavailable(error.to_string())
}

pub(super) async fn require_target(
    node: &ZoneConsensus<FullStateMachine>,
    id: Id,
) -> Result<(), Status> {
    if node
        .confirmed_read(|sm| sm.mount_reference_target())
        .await
        .map_err(unavailable)?
        != Some(id)
    {
        return Err(Status::failed_precondition("target incarnation changed"));
    }
    Ok(())
}

pub(super) async fn confirm_queued_mount(
    registry: &ZoneRaftRegistry,
    peer: u64,
    work: QueuedMountTransfer,
) -> Result<bool, Status> {
    let (target, change) = work.transfer()?;
    if let Some(id) = &work.journal_operation_id {
        return super::journaled_transfer::confirm(registry, peer, id, &work, target, change).await;
    }
    let group = get_zone_node(registry, &work.target_zone)?;
    let members = group.membership().await.map_err(unavailable)?;
    if !members.voters.contains(&peer) {
        return Err(Status::permission_denied(
            "only a voting target member may confirm queued work",
        ));
    }
    require_target(&group, target).await?;
    if group.leader_id() != Some(peer) {
        return Err(unavailable("target leader changed"));
    }
    let parent = get_zone_node(registry, &work.parent_zone)?;
    let confirmed = parent_queue_matches(&parent, &work, target, change).await?;
    if group.leader_id() != Some(peer) {
        return Err(unavailable("target leader changed"));
    }
    Ok(confirmed)
}

pub(super) async fn parent_queue_matches(
    parent: &ZoneConsensus<FullStateMachine>,
    work: &QueuedMountTransfer,
    target: Id,
    change: Change,
) -> Result<bool, Status> {
    parent
        .confirmed_read(|sm| {
            if !sm
                .mount_parent_identity()?
                .is_some_and(|p| p.id == change.parent && p.zone == work.parent_zone)
            {
                return Ok(false);
            }
            queue_head_matches(sm, work, target, change)
        })
        .await
        .map_err(unavailable)
}

pub(super) fn queue_head_matches(
    sm: &FullStateMachine,
    work: &QueuedMountTransfer,
    target: Id,
    change: Change,
) -> crate::raft::Result<bool> {
    Ok(sm.pending_mount_transfer(target, &work.target_zone)?
        == Some(Operation::Transfer { target, change }))
}

pub(super) async fn apply_queued_mount(
    registry: &ZoneRaftRegistry,
    peer: u64,
    private_caller: Option<&tonic::Extensions>,
    work: QueuedMountTransfer,
) -> Result<bool, Status> {
    let (target, change) = work.transfer()?;
    let group = get_zone_node(registry, &work.target_zone)?;
    let view = group.storage_activation_view().await.map_err(unavailable)?;
    if !view.member_ids().contains(&peer) {
        return Err(Status::permission_denied(
            "requester is not a current target member",
        ));
    }
    if private_caller.is_some()
        && (work.parent_zone != contracts::ROOT_ZONE_ID
            || !view.data_learner(&work.target_zone, peer, None))
    {
        return Err(Status::permission_denied(
            "private mount requires the admitted data learner and its root",
        ));
    }
    require_target(&group, target).await?;
    let mut origin = group
        .mount_origin(peer, private_caller.is_some())
        .await
        .map_err(unavailable)?;
    if !origin
        .confirm_queued_mount(work)
        .await
        .map_err(unavailable)?
    {
        return Ok(false);
    }
    // The driver's admission checks this exact configuration and leadership term
    // again after the peer call, in the same dispatch that enqueues the transfer.
    let transfer = match private_caller {
        Some(extensions) => {
            group.qualify_private_mounts().await.map_err(unavailable)?;
            let current = super::super::node_authority::current_replica_id(extensions)?;
            let replica = std::num::NonZeroU64::new(peer)
                .filter(|id| Some(id.get()) == current)
                .ok_or_else(|| {
                    Status::permission_denied("private mount owner is no longer current")
                })?;
            Operation::PrivateTransfer {
                replica,
                target,
                change,
            }
        }
        None => Operation::Transfer { target, change },
    };
    group
        .commit_queued_transfer(transfer, Some(view))
        .await
        .map_err(unavailable)?;
    Ok(true)
}
