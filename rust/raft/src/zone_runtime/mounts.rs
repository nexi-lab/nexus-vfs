//! Resolve a public operation ID to the physical namespace that owns its outcome.
use super::*;
use crate::raft::mount_parent::{Id, Intent, RecordedMount, Selection, Status};
use crate::zone_op_journal::{NamespaceMount, OperationClaim};
use crate::ZoneHandle;
use lib::rt::block_on_via;

fn unavailable(error: impl std::fmt::Display) -> ZoneRuntimeError {
    ZoneRuntimeError::Unavailable(error.to_string())
}

#[derive(Clone, Copy)]
pub(super) struct RequestedTarget<'a> {
    pub zone: &'a str,
    pub physical: Option<uuid::Uuid>,
}

impl<'a> RequestedTarget<'a> {
    pub(super) fn parse(request: &'a ZoneMountRequest) -> Result<Self, ZoneRuntimeError> {
        use kernel::kernel::vfs_proto::zone_mount_request::Target;
        match request.target.as_ref() {
            Some(Target::TargetZoneId(zone)) => Ok(Self {
                zone,
                physical: None,
            }),
            Some(Target::TargetVolume(volume)) => {
                let physical = uuid::Uuid::parse_str(&volume.target_id)
                    .ok()
                    .filter(|id| !id.is_nil())
                    .ok_or_else(|| {
                        ZoneRuntimeError::Invalid("target_id must be a non-nil UUID".into())
                    })?;
                Ok(Self {
                    zone: &volume.zone_id,
                    physical: Some(physical),
                })
            }
            None => Err(ZoneRuntimeError::Invalid("missing mount target".into())),
        }
    }

    pub(super) fn request_hash(&self, parent: &str, path: &str) -> u64 {
        match self.physical {
            Some(id) => request_hash(b"mount-volume", &[parent, path, self.zone, &id.to_string()]),
            None => request_hash(b"mount", &[parent, path, self.zone]),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParentSlot {
    Missing,
    Selected(Id, Option<u64>),
}

/// Capture the original namespace and slot at one quorum-confirmed read point.
pub(super) async fn select_mount_parent(
    source: &ZoneHandle,
    unmount_path: Option<&str>,
) -> Result<ParentSlot, ZoneRuntimeError> {
    use std::ops::ControlFlow;
    let node = source.consensus_node();
    let observation = node
        .confirmed_read(|sm| {
            if let Some(parent) = sm.mount_parent_identity()? {
                if parent.zone != source.zone_id() {
                    return Err(RaftError::InvalidState("wrong parent zone".into()));
                }
                let generation = unmount_path
                    .map(|path| sm.mount_generation_at(parent.id, path))
                    .transpose()?
                    .flatten();
                return Ok(ControlFlow::Break(ParentSlot::Selected(
                    parent.id, generation,
                )));
            }
            Ok(ControlFlow::Continue((
                sm.mount_reference_target()?,
                sm.mount_inventory()?,
            )))
        })
        .await
        .map_err(unavailable)?;
    let (physical, inventory) = match observation {
        ControlFlow::Break(selected) => return Ok(selected),
        ControlFlow::Continue(unowned) => unowned,
    };
    // Scan a stable read view outside the apply lock. Found checks the live
    // namespace again in its own transaction if another publisher races this read.
    let enrollment = |path: &str| {
        ZoneRuntimeError::RecoveryRequired(format!(
            "zone '{}' requires enrollment of existing mount '{path}'",
            source.zone_id()
        ))
    };
    if let Some(path) = unmount_path {
        if inventory.is_mount_at(path).map_err(unavailable)? {
            return Err(enrollment(path));
        }
        return Ok(ParentSlot::Missing);
    }
    let existing = tokio::task::spawn_blocking(move || inventory.first_mount_path())
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
    if let Some(path) = existing {
        return Err(enrollment(&path));
    }
    let parent = match physical {
        Some(id) => id,
        None => source.ensure_mount_parent().await.map_err(unavailable)?.id,
    };
    Ok(ParentSlot::Selected(parent, None))
}

impl ZoneRuntimeBackend {
    fn mount_group(&self, zone: &str) -> Result<Arc<ZoneHandle>, ZoneRuntimeError> {
        self.zm
            .try_get_zone(zone)
            .map_err(unavailable)?
            .ok_or_else(|| ZoneRuntimeError::NotFound(format!("zone '{zone}' is not hosted here")))
    }

    pub(super) fn namespace_request(
        &self,
        id: &str,
        hash: u64,
        zone: &str,
        path: &str,
        target: Option<RequestedTarget<'_>>,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let (kind, receipt_zone) = target.map_or(("unmount", zone), |t| ("mount", t.zone));
        if let Some(record) = self.journal.lookup(id).map_err(unavailable)? {
            return self.resume_namespace_request(id, hash, kind, receipt_zone, record);
        }
        let rt = self.zm.runtime_handle();
        let selection = if let Some(requested) = target {
            let target = requested.zone;
            if self.zm.deleted_newer_than_disk(target) {
                if let Some(expected) = requested.physical {
                    // A tombstone indexed by zone name cannot decide an operation on this UUID.
                    return Err(ZoneRuntimeError::NotFound(format!(
                        "mount target {expected} for '{target}' is not hosted here"
                    )));
                }
                return self.refuse_namespace(
                    id,
                    hash,
                    kind,
                    receipt_zone,
                    format!("zone '{target}' was deprovisioned"),
                );
            }
            let group = self.mount_group(target)?;
            let physical = block_on_via(
                &rt,
                group
                    .consensus_node()
                    .confirmed_read(|sm| sm.mount_reference_target()),
            )
            .map_err(unavailable)?
            .ok_or_else(|| {
                ZoneRuntimeError::RecoveryRequired(format!(
                    "zone '{target}' requires mount reference enrollment"
                ))
            })?;
            if let Some(expected) = requested.physical {
                let observed = uuid::Uuid::from_bytes(physical);
                if observed != expected {
                    return Err(ZoneRuntimeError::Conflict(format!(
                        "zone '{target}' selects mount target {observed}, expected {expected}"
                    )));
                }
            }
            Some(Selection {
                target: physical,
                zone: target.into(),
                subtree: contracts::VFS_ROOT.into(),
                publication: None,
            })
        } else {
            None
        };
        let source = self.mount_group(zone)?;
        let (parent, generation) = match block_on_via(
            &rt,
            select_mount_parent(&source, target.is_none().then_some(path)),
        )? {
            ParentSlot::Selected(parent, generation) => (parent, generation),
            ParentSlot::Missing => {
                return self.refuse_namespace(
                    id,
                    hash,
                    kind,
                    receipt_zone,
                    format!("namespace decision for '{id}': {:?}", Status::Missing),
                )
            }
        };
        let intent = if let Some(selection) = selection {
            Intent::Mount {
                path: path.into(),
                selection,
            }
        } else {
            Intent::UnmountAt {
                path: path.into(),
                generation,
            }
        };
        let binding = NamespaceMount {
            parent,
            zone: zone.into(),
            intent,
        };
        if let BeginOutcome::AlreadyInProgress(record) = self
            .journal
            .claim(
                id,
                hash,
                kind,
                receipt_zone,
                OperationClaim::Namespace(binding.clone()),
            )
            .map_err(journal_error)?
        {
            return self.resume_namespace_request(id, hash, kind, receipt_zone, *record);
        }
        self.drive_namespace(id, kind, receipt_zone, &binding, false)
    }

    fn refuse_namespace(
        &self,
        id: &str,
        hash: u64,
        kind: &str,
        zone: &str,
        reason: String,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        // Record the refusal in the first claim. A crash must not leave a
        // pending operation that could select a different slot on replay.
        match self
            .journal
            .claim(
                id,
                hash,
                kind,
                zone,
                OperationClaim::Rejected(reason.clone()),
            )
            .map_err(journal_error)?
        {
            BeginOutcome::Begin => Err(ZoneRuntimeError::Conflict(reason)),
            BeginOutcome::AlreadyInProgress(record) => {
                self.resume_namespace_request(id, hash, kind, zone, *record)
            }
        }
    }

    fn resume_namespace_request(
        &self,
        id: &str,
        hash: u64,
        kind: &str,
        zone: &str,
        record: JournalRecord,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        if !record.matches(id, kind, zone, hash) {
            return Err(ZoneRuntimeError::Conflict(format!(
                "operation_id '{id}' belongs to a different request"
            )));
        }
        if let Some(receipt) = terminal_receipt(&record)? {
            return Ok(receipt);
        }
        if let Some(owner) = &record.namespace_mount {
            return self.drive_namespace(id, kind, zone, owner, true);
        }
        self.resume_operation(id, zone, record)?.ok_or_else(|| {
            ZoneRuntimeError::RecoveryRequired(format!(
                "operation '{id}' has no recorded namespace owner"
            ))
        })
    }

    fn drive_namespace(
        &self,
        id: &str,
        kind: &str,
        zone: &str,
        binding: &NamespaceMount,
        replayed: bool,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let source = self.mount_group(&binding.zone).map_err(unavailable)?;
        let node = source.consensus_node();
        let observed = block_on_via(&self.zm.runtime_handle(), async {
            if let Some(leader) = node.leader_id().filter(|id| *id != node.id()) {
                let routed = node
                    .advance_mount_at_leader(leader, &binding.zone, binding.parent, id)
                    .await;
                if let Some(result) = source.journaled_mount_result(id, binding).await? {
                    if result.status != Status::Pending {
                        return Ok(result);
                    }
                }
                routed?;
                return Err(RaftError::ProposalOutcomeUnknown(
                    "original parent mount is still pending".into(),
                ));
            }
            source
                .advance_journaled_mount(id, binding, None, |zone, work| async move {
                    let target = self.zm.try_get_zone(&zone)?.ok_or_else(|| {
                        RaftError::InvalidState(format!("zone '{zone}' is not hosted here"))
                    })?;
                    target
                        .consensus_node()
                        .resolve_public_mount(&binding.zone, &zone, work)
                        .await
                })
                .await
        })
        .map_err(unavailable)?;
        let RecordedMount {
            status,
            selection,
            links,
        } = observed;
        let (outcome, count) = match status {
            Status::Mounted | Status::Unmounted => (
                if status == Status::Mounted {
                    OUTCOME_MOUNTED
                } else {
                    OUTCOME_UNMOUNTED
                },
                links.ok_or_else(|| {
                    ZoneRuntimeError::RecoveryRequired(format!(
                        "operation '{id}' has no retained target count"
                    ))
                })?,
            ),
            Status::Pending => return Err(unavailable("target transfer is pending")),
            Status::Missing | Status::Occupied | Status::TargetRefused(_) => {
                return self.fail(
                    id,
                    ZoneRuntimeError::Conflict(format!(
                        "namespace decision for '{id}': {status:?}"
                    )),
                    kind,
                    zone,
                )
            }
            _ => {
                return Err(ZoneRuntimeError::RecoveryRequired(format!(
                    "unresolved namespace decision: {status:?}"
                )))
            }
        };
        let target = selection.ok_or_else(|| {
            ZoneRuntimeError::RecoveryRequired(format!(
                "operation '{id}' has no retained mount target"
            ))
        })?;
        let mut receipt = base_receipt(id, zone, kind, outcome);
        receipt.mount = Some(MountFacts {
            mount_path: binding.intent.path().into(),
            target_zone_id: target.zone,
            i_links_count: count,
        });
        receipt.evidence = vec![format!(
            "parent '{}' committed the {kind} outcome",
            binding.zone
        )];
        let mut receipt = self.complete(id, zone, receipt)?;
        receipt.replayed = replayed;
        Ok(receipt)
    }
}
