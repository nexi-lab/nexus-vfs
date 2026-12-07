use super::*;
use crate::raft::mount_references::{Decision, Operation};
use crate::raft::{FullStateMachine, ZoneConsensus};
use crate::zone_manager::read_links_count;
use crate::zone_op_journal::MountRetirement;
use lib::rt::block_on_via;

struct RetirementTarget {
    node: ZoneConsensus<FullStateMachine>,
    links: i64,
    incarnation: Option<[u8; 16]>,
}

impl ZoneRuntimeBackend {
    fn deprovision_view(&self, zone: &str) -> Result<RetirementTarget, ZoneRuntimeError> {
        let node = self.zm.try_get_node(zone)
            .map_err(|error| ZoneRuntimeError::Unavailable(error.to_string()))?
            .ok_or_else(|| {
                ZoneRuntimeError::NotFound(format!(
                    "zone '{zone}' is not hosted on this node; route the deprovision to one of its hosting nodes"
                ))
            })?;
        let (links, target) = block_on_via(
            &self.zm.runtime_handle(),
            node.confirmed_read(|sm| Ok((read_links_count(sm)?, sm.mount_reference_target()?))),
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
        Ok(RetirementTarget {
            node,
            links,
            incarnation: target,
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
                "operation '{id}' needs its original retirement decision"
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
            // No mutation has been proposed. A transient read failure cannot
            // bind this operation to a legacy or unidentified physical target.
            Err(error @ (ZoneRuntimeError::Unavailable(_) | ZoneRuntimeError::Internal(_))) => {
                return Err(error);
            }
            result => result,
        };
        let binding = view.as_ref().ok().and_then(|view| {
            view.incarnation.map(|target| MountRetirement {
                target,
                operation: *uuid::Uuid::now_v7().as_bytes(),
            })
        });
        if let BeginOutcome::AlreadyInProgress(record) = self
            .journal
            .claim(
                &header.operation_id,
                hash,
                "deprovision",
                &req.zone_id,
                binding.map_or(
                    crate::zone_op_journal::ClaimBinding::Ordinary,
                    crate::zone_op_journal::ClaimBinding::Retirement,
                ),
            )
            .map_err(journal_error)?
        {
            return self.replay_deprovision(&header.operation_id, hash, &req.zone_id, *record);
        }

        let admission = view.and_then(|view| {
            if view.links > 0 {
                return Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{}' still has {} reference(s) (i_links_count > 0); unmount all references first",
                    req.zone_id, view.links
                )));
            }
            let Some(binding) = binding else { return Ok(()) };
            let operation = Operation::Retire {
                target: binding.target,
                operation: binding.operation,
            };
            let receipt = block_on_via(
                &self.zm.runtime_handle(),
                view.node.commit_mount_reference(operation),
            ).map_err(|error| {
                ZoneRuntimeError::Unavailable(format!("could not confirm target retirement: {error}"))
            })?;
            match receipt.decision {
                Decision::Accepted => Ok(()),
                Decision::InUse => Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{}' has outstanding mount grants", req.zone_id
                ))),
                other => Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{}' refused retirement of the selected target: {other:?}", req.zone_id
                ))),
            }
        });
        if let Err(error) = admission {
            return self.fail(&header.operation_id, error, "deprovision", &req.zone_id);
        }

        // Record the deletion FIRST: the epoch must exist in the replicated
        // registry before any replica tears down, so a crash mid-fan-out
        // still leaves the anti-resurrection authority in place.
        let decision =
            match deletions.publish_deletion(&req.zone_id, Some(&header.operation_id), binding) {
                Ok(decision) => decision,
                Err(e) => {
                    return self.fail(
                        &header.operation_id,
                        ZoneRuntimeError::Internal(format!("mark_deleted: {e}")),
                        "deprovision",
                        &req.zone_id,
                    )
                }
            };
        // Managed peers consume the scoped decision from the control zone.
        if binding.is_none() {
            self.zm.fan_out_delete_best_effort(&req.zone_id, false);
        }
        let removed = self
            .zm
            .remove_retired_replica(&req.zone_id, decision.replica_deletion());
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
