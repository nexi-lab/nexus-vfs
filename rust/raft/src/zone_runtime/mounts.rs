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
        let (parent, generation) = block_on_via(
            &rt,
            source.select_mount_parent(target.is_none().then_some(path)),
        )
        .map_err(unavailable)?;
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
