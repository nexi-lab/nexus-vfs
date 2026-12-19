//! Recover original routes using the parent's verified cut and the target's committed enrollment.
use super::MountBackup;
use crate::raft::{
    mount_parent::{
        Operation, OriginalMount, Outcome, Parent, Selection, Status, VerifiedMountReplica,
    },
    mount_references::{Decision, Operation as TargetOp},
    RaftError, Result,
};
use crate::zone_handle::ZoneHandle;
use redb::TableDefinition;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

/// The committed enrollment the custodian expects on the live group.
#[derive(Clone, Copy)]
pub enum MountEnrollment {
    /// A parent that has already adopted a route from this backup.
    Parent,
    /// An incoming mount's target, identified by the original enrollment request.
    Target(Uuid),
}

pub struct VerifiedMountParent {
    source: VerifiedMountReplica,
    group: Arc<ZoneHandle>,
    owner: Parent,
    backup: [u8; 32],
}

impl VerifiedMountParent {
    pub(in crate::raft) fn new(source: VerifiedMountReplica, group: Arc<ZoneHandle>) -> Self {
        let (owner, backup) = source.backup().parent_identity(source.zone());
        Self {
            source,
            group,
            owner,
            backup,
        }
    }

    /// Resume from an enrollment for this exact cut. An intermediate zone may have
    /// enrolled as a target before adopting any of its own outgoing mounts.
    pub async fn resume(
        source: VerifiedMountReplica,
        group: Arc<ZoneHandle>,
        enrollment: MountEnrollment,
    ) -> Result<Self> {
        if source.zone() != group.zone_id() {
            return Err(RaftError::InvalidState(
                "mount source and live parent differ".into(),
            ));
        }
        let original = Self::new(source, group);
        if !original
            .group
            .consensus_node()
            .confirmed_read(|sm| {
                let parent = sm.original_parent_matches(&original.owner, original.backup)?;
                match enrollment {
                    MountEnrollment::Parent => Ok(parent == Some(true)),
                    MountEnrollment::Target(_) if parent == Some(false) => Ok(false),
                    MountEnrollment::Target(id) => {
                        let operation = TargetOp::EnrollOriginal {
                            target: *id.as_bytes(),
                            backup: original.source.backup().commitment(original.source.zone()),
                        };
                        Ok(sm
                            .retained_mount_receipt(operation)?
                            .is_some_and(|r| r.decision == Decision::Accepted))
                    }
                }
            })
            .await?
        {
            return Err(RaftError::InvalidState(
                "live parent has no matching original enrollment".into(),
            ));
        }
        Ok(original)
    }

    /// Attach the existing source row, retaining its exact bytes and the target grant.
    pub async fn adopt(
        &self,
        path: &str,
        target: &ZoneHandle,
        target_id: Uuid,
        target_backup: MountBackup,
    ) -> Result<Outcome> {
        let (selection, image) = self.source.inspect(|position, view, _| {
            position.require_local_commit()?;
            let rows = view
                .transaction()
                .open_table(TableDefinition::<&[u8], &[u8]>::new(
                    super::super::TREE_METADATA,
                ))
                .map_err(super::storage)?;
            let raw = rows
                .get(path.as_bytes())
                .map_err(super::storage)?
                .ok_or_else(|| {
                    RaftError::InvalidState(format!("original mount '{path}' is absent"))
                })?;
            let row =
                crate::zone_manager::decode_file_metadata(raw.value()).map_err(super::storage)?;
            let route =
                kernel::vfs_router::AppliedMount::from_row(row.target_zone_id, row.target_subtree);
            if row.entry_type != crate::zone_manager::DT_MOUNT
                || row.path != path
                || row.zone_id != self.owner.zone
                || route.is_driver_in(&self.owner.zone)
            {
                return Err(RaftError::InvalidState(format!(
                    "'{path}' is not an original cross-zone or subtree mount"
                )));
            }
            let route = route.into_target();
            if target.zone_id() != route.zone {
                return Err(RaftError::InvalidState(format!(
                    "'{path}' refers to a different target zone"
                )));
            }
            Ok((
                Selection {
                    target: *target_id.as_bytes(),
                    zone: route.zone,
                    subtree: route.subtree,
                    publication: None,
                },
                *blake3::hash(raw.value()).as_bytes(),
            ))
        })?;
        let target_op = TargetOp::EnrollOriginal {
            target: selection.target,
            backup: target_backup.commitment(target.zone_id()),
        };
        if !target
            .consensus_node()
            .read_mount_reference_receipt(target_op)
            .await?
            .is_some_and(|r| r.decision == Decision::Accepted)
        {
            return Err(RaftError::InvalidState(
                "target has no matching original enrollment".into(),
            ));
        }
        let node = self.group.consensus_node();
        let original = OriginalMount {
            parent: self.owner.clone(),
            backup: self.backup,
            path: path.into(),
            selection,
            image,
        };
        let observed = || node.confirmed_read(|sm| sm.original_mount_outcome(&original));
        let prior = observed().await?;
        if prior
            .as_ref()
            .is_none_or(|outcome| outcome.status == Status::Pending)
        {
            node.lead_original_recovery().await?;
        }
        let mut outcome = match prior {
            Some(outcome) => outcome,
            None => {
                node.commit_parent_mount(Operation::AdoptOriginal(original.clone()))
                    .await?
            }
        };
        while outcome.status == Status::Pending {
            let settled = self
                .group
                .settle_next_mount(original.selection.target, target)
                .await?;
            if let Some(step) = &settled {
                if step.generation == outcome.generation && step.status.settled_transfer() {
                    return Ok(step.clone());
                }
            }
            outcome = observed().await?.ok_or_else(|| {
                RaftError::InvalidState("original mount reservation disappeared".into())
            })?;
            if outcome.status == Status::Pending
                && !settled.is_some_and(|step| step.status.settled_transfer())
            {
                // A competing caller may have advanced the queue. Resume from its committed head.
                return Ok(outcome);
            }
        }
        Ok(outcome)
    }
}

impl MountBackup {
    fn parent_identity(&self, zone: &str) -> (Parent, [u8; 32]) {
        let backup: [u8; 32] = Sha256::new()
            .chain_update(b"nexus.mount-parent.backup.v1\0")
            .chain_update(zone.as_bytes())
            .chain_update(self.raft_sha256)
            .chain_update(self.state_sha256)
            .finalize()
            .into();
        let mut short = [0; 16];
        short.copy_from_slice(&backup[..16]);
        (
            Parent {
                zone: zone.into(),
                id: *uuid::Builder::from_custom_bytes(short)
                    .into_uuid()
                    .as_bytes(),
            },
            backup,
        )
    }

    /// Return the UUID already enrolled for this exact stopped target cut.
    pub fn enrolled_target_at(
        &self,
        working: &crate::raft::ZonePersistence,
    ) -> Result<Option<Uuid>> {
        use crate::raft::state_machine::{inspection, mount_references, FullStateMachine};
        working.require_retained_backup()?;
        inspection::with_namespace(working, |position, _, rows| {
            let Some(target) = mount_references::target_in(rows)? else {
                return Ok(None);
            };
            let op = TargetOp::EnrollOriginal {
                target,
                backup: self.commitment(&position.zone),
            };
            Ok(FullStateMachine::receipt_in(rows, op)?
                .filter(|r| r.decision == Decision::Accepted)
                .map(|_| Uuid::from_bytes(target)))
        })
    }

    /// Check the stopped replica before choosing the cold-open or committed-resume path.
    /// The running group confirms custody again through Raft before adopting a route.
    pub fn enrolled_at(
        &self,
        working: &crate::raft::ZonePersistence,
        enrollment: MountEnrollment,
    ) -> Result<bool> {
        use crate::raft::state_machine::{inspection, FullStateMachine};
        if let MountEnrollment::Target(id) = enrollment {
            return Ok(self.enrolled_target_at(working)? == Some(id));
        }
        working.require_retained_backup()?;
        inspection::with_namespace(working, |position, _, rows| {
            let (parent, backup) = self.parent_identity(&position.zone);
            Ok(FullStateMachine::original_parent_matches_in(rows, &parent, backup)? == Some(true))
        })
    }
}
