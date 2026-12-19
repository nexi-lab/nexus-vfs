use super::*;
use crate::raft::mount_references::{Decision, Operation};
use crate::raft::{FullStateMachine, ZoneConsensus};
use crate::zone_manager::read_links_count;
use crate::zone_op_journal::MountRetirement;
use lib::rt::block_on_via;

struct DeprovisionView {
    node: ZoneConsensus<FullStateMachine>,
    /// The enrolled target this deletion retires. A node that keeps the
    /// zone's store in the released format has none, and deletes the zone as
    /// the previous release does.
    binding: Option<MountRetirement>,
    links: i64,
}

impl ZoneRuntimeBackend {
    fn deprovision_view(&self, zone: &str) -> Result<DeprovisionView, ZoneRuntimeError> {
        let node = self.zm.try_get_node(zone)
            .map_err(|error| ZoneRuntimeError::Unavailable(error.to_string()))?
            .ok_or_else(|| {
                ZoneRuntimeError::NotFound(format!(
                    "zone '{zone}' is not hosted on this node; route the deprovision to one of its hosting nodes"
                ))
            })?;
        let (links, target) = block_on_via(
            &self.zm.runtime_handle(),
            node.confirmed_read(|sm| Ok((read_links_count(sm)?, sm.grant_target()?))),
        )
        .map_err(|error| match error {
            RaftError::ReadBarrierTimeout
            | RaftError::ChannelFull(_)
            | RaftError::ChannelClosed => ZoneRuntimeError::Unavailable(format!(
                "cannot confirm references on '{zone}': {error}"
            )),
            other => ZoneRuntimeError::Internal(format!(
                "cannot confirm references on '{zone}': {other}"
            )),
        })?;
        if target.is_none() && node.mount_reference_reader_prepared() {
            return Err(ZoneRuntimeError::Unavailable(format!(
                "zone '{zone}' has prepared the mount reader but its target is not yet confirmed"
            )));
        }
        let Some(target) = target else {
            require_no_links(zone, links)?;
            // Retiring a target is a command the previous release cannot
            // read, and it needs an enrolled target. A node that may not take
            // this store out of the released format can provide neither.
            if !node.storage_upgradable() {
                // That release's record removes no replica whose mount
                // reader is prepared, so it would delete this zone in part.
                let kept =
                    block_on_via(&self.zm.runtime_handle(), node.members_with_mount_reader())
                        .map_err(|error| {
                            ZoneRuntimeError::Unavailable(format!(
                                "cannot confirm the store format of every member of '{zone}': \
                                 {error}"
                            ))
                        })?;
                if !kept.is_empty() {
                    return Err(ZoneRuntimeError::RecoveryRequired(format!(
                        "zone '{zone}' is held by member(s) {kept:?} in a store prepared for \
                         owned mounts; such a zone is deleted by retiring its mount target, \
                         which requires that every member may upgrade its store"
                    )));
                }
                return Ok(DeprovisionView {
                    node,
                    links,
                    binding: None,
                });
            }
            return Err(ZoneRuntimeError::RecoveryRequired(format!(
                "zone '{zone}' requires enrollment of its existing mount references before retirement"
            )));
        };
        Ok(DeprovisionView {
            node,
            links,
            binding: Some(MountRetirement {
                target,
                operation: *uuid::Uuid::now_v7().as_bytes(),
            }),
        })
    }

    fn replay_deprovision(
        &self,
        id: &str,
        hash: u64,
        zone: &str,
        record: JournalRecord,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        if !record.matches(id, "deprovision", zone, hash) {
            return Err(ZoneRuntimeError::Conflict(format!(
                "operation_id '{id}' already belongs to a different request"
            )));
        }
        self.resume_operation(id, zone, record)?.ok_or_else(|| {
            ZoneRuntimeError::RecoveryRequired(format!(
                "operation '{id}' has no recorded deletion to replay"
            ))
        })
    }

    pub fn zone_deprovision(
        &self,
        req: &ZoneDeprovisionRequest,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let deletions = self.deletion_authority()?;
        let header = require_header(req.mutation.as_ref())?;
        validate_zone_id_for(ZoneIdUse::ExistingRef, &req.zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("zone_id: {e}")))?;
        if contracts::RESERVED_ZONE_IDS.contains(&req.zone_id.as_str()) {
            return Err(ZoneRuntimeError::Conflict(format!(
                "zone '{}' is reserved and cannot be deprovisioned",
                req.zone_id
            )));
        }
        let hash = request_hash(b"deprovision", &[&req.zone_id]);

        if let Some(record) = self
            .journal
            .lookup(&header.operation_id)
            .map_err(ZoneRuntimeError::Unavailable)?
        {
            return self.replay_deprovision(&header.operation_id, hash, &req.zone_id, record);
        }

        let view = match self.deprovision_view(&req.zone_id) {
            Err(
                error @ (ZoneRuntimeError::Unavailable(_)
                | ZoneRuntimeError::Internal(_)
                | ZoneRuntimeError::RecoveryRequired(_)),
            ) => {
                return Err(error);
            }
            result => result,
        };
        let claim = match view.as_ref().map(|view| view.binding) {
            Ok(Some(binding)) => crate::zone_op_journal::OperationClaim::Retirement(binding),
            Ok(None) | Err(_) => crate::zone_op_journal::OperationClaim::Ordinary,
        };
        if let BeginOutcome::AlreadyInProgress(record) = self
            .journal
            .claim(
                &header.operation_id,
                hash,
                "deprovision",
                &req.zone_id,
                claim,
            )
            .map_err(journal_error)?
        {
            return self.replay_deprovision(&header.operation_id, hash, &req.zone_id, *record);
        }

        let admission = view.and_then(|view| {
            require_no_links(&req.zone_id, view.links)?;
            let Some(binding) = view.binding else {
                return Ok(None);
            };
            let operation = Operation::Retire {
                target: binding.target,
                operation: binding.operation,
            };
            let receipt = block_on_via(
                &self.zm.runtime_handle(),
                view.node.commit_mount_reference(operation),
            )
            .map_err(|error| {
                ZoneRuntimeError::Unavailable(format!(
                    "could not confirm target retirement: {error}"
                ))
            })?;
            match receipt.decision {
                Decision::Accepted => Ok(Some(binding)),
                Decision::OriginalReferencesUnresolved => Err(ZoneRuntimeError::RecoveryRequired(format!(
                    "zone '{}' retains original mounts whose parent references require reconciliation", req.zone_id
                ))),
                Decision::InUse => Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{}' has outstanding mount grants",
                    req.zone_id
                ))),
                other => Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{}' refused retirement of the selected target: {other:?}",
                    req.zone_id
                ))),
            }
        });
        let binding = match admission {
            Ok(binding) => binding,
            Err(error) => {
                return self.fail(&header.operation_id, error, "deprovision", &req.zone_id)
            }
        };

        // Record the deletion FIRST: the epoch must exist in the replicated
        // registry before any replica tears down, so a process crash
        // still leaves the anti-resurrection authority in place.
        let decision = match deletions.publish_deletion(&req.zone_id, &header.operation_id, binding)
        {
            Ok(decision) => decision,
            Err(e) => {
                return self.fail(
                    &header.operation_id,
                    ZoneRuntimeError::Internal(e),
                    "deprovision",
                    &req.zone_id,
                )
            }
        };
        let removed = match binding {
            Some(_) => self
                .zm
                .remove_retired_replica(&req.zone_id, decision.replica_deletion()),
            None => self.zm.remove_deleted_zone(&req.zone_id),
        };
        if let Err(error) = removed {
            tracing::warn!(zone = %req.zone_id, epoch = decision.deletion_epoch, %error,
                "zone deprovision: local teardown pending");
        }
        self.complete(
            &header.operation_id,
            &req.zone_id,
            deprovision_receipt(&header.operation_id, &req.zone_id, &decision),
        )
    }
}

fn require_no_links(zone: &str, links: i64) -> Result<(), ZoneRuntimeError> {
    if links > 0 {
        return Err(ZoneRuntimeError::Conflict(format!(
            "zone '{zone}' still has {links} reference(s) (i_links_count > 0); unmount all references first"
        )));
    }
    Ok(())
}
