//! Resolve a public operation ID to the physical namespace that owns its outcome.
use super::*;
use crate::raft::mount_parent::{Intent, RecordedMount, Selection, Status};
use crate::zone_op_journal::{ClaimBinding, NamespaceMount};
use crate::ZoneHandle;
use lib::rt::block_on_via;

fn unavailable(error: impl std::fmt::Display) -> ZoneRuntimeError {
    ZoneRuntimeError::Unavailable(error.to_string())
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
        target: Option<&str>,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let (kind, receipt_zone) = target.map_or(("unmount", zone), |t| ("mount", t));
        if let Some(record) = self.journal.lookup(id).map_err(unavailable)? {
            return self.resume_namespace_request(id, hash, kind, receipt_zone, record);
        }
        let rt = self.zm.runtime_handle();
        let selection = if let Some(target) = target {
            if self.zm.deleted_newer_than_disk(target) {
                if let Some(receipt) = self.begin_or_replay(id, hash, kind, receipt_zone)? {
                    return Ok(receipt);
                }
                return self.fail(
                    id,
                    ZoneRuntimeError::Conflict(format!("zone '{target}' was deprovisioned")),
                    kind,
                    receipt_zone,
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
        let parent = block_on_via(&rt, source.public_mount_parent()).map_err(unavailable)?;
        let intent = if let Some(selection) = selection {
            Intent::Mount {
                path: path.into(),
                selection,
            }
        } else {
            let generation = block_on_via(
                &rt,
                source
                    .consensus_node()
                    .confirmed_read(|sm| sm.mount_generation_at(parent.id, path)),
            )
            .map_err(unavailable)?;
            Intent::UnmountAt {
                path: path.into(),
                generation,
            }
        };
        let binding = NamespaceMount {
            parent: parent.id,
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
                ClaimBinding::Namespace(binding.clone()),
            )
            .map_err(journal_error)?
        {
            return self.resume_namespace_request(id, hash, kind, receipt_zone, *record);
        }
        self.drive_namespace(id, kind, receipt_zone, &binding, false)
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
            let recorded =
                || node.confirmed_read(|sm| sm.recorded_mount(binding.parent, id, &binding.intent));
            let mut fact = recorded().await.map_err(unavailable)?;
            if fact.is_none() {
                let accepted = source
                    .accept_parent_mount(binding.parent, id.into(), binding.intent.clone())
                    .await
                    .map_err(unavailable)?;
                if matches!(
                    accepted.status,
                    Status::WrongParent | Status::RequestConflict | Status::Invalid
                ) {
                    return Err(ZoneRuntimeError::RecoveryRequired(format!(
                        "original namespace cannot accept operation '{id}': {:?}",
                        accepted.status
                    )));
                }
                fact = recorded().await.map_err(unavailable)?;
            }
            let mut fact =
                fact.ok_or_else(|| unavailable("original mount binding is unavailable"))?;
            // A retry drives one durable queue head. Other pending operations stay bounded
            // even when many independent requests selected the same target.
            if fact.status == Status::Pending {
                let selection = fact
                    .selection
                    .as_ref()
                    .ok_or_else(|| unavailable("pending mount has no target"))?;
                let target = self.mount_group(&selection.zone).map_err(unavailable)?;
                let settlement = source.settle_next_mount(selection.target, &target).await;
                fact = recorded()
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| unavailable("original mount binding is unavailable"))?;
                if fact.status == Status::Pending {
                    settlement.map_err(unavailable)?;
                }
            }
            Ok(fact)
        })?;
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
            Status::Missing if kind == "unmount" => (OUTCOME_UNMOUNTED, 0),
            Status::Pending => return Err(unavailable("target transfer is pending")),
            Status::Occupied | Status::TargetRefused(_) => {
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
        let mut receipt = base_receipt(id, zone, kind, outcome);
        receipt.mount = Some(MountFacts {
            mount_path: binding.intent.path().into(),
            target_zone_id: selection.map(|s| s.zone).unwrap_or_default(),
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
