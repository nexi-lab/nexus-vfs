//! Apply a zone operation and its Raft applied index in the same transaction.
use super::{control_key, CommandResult, FullStateMachine, ZoneOperationChange};
use crate::raft::{MemberReader, RaftError, Result};
use redb::ReadableTable;
use serde::{Deserialize, Serialize};

/// Record status — a one-way walk. `PENDING` means the executor is
/// mid-flight or stopped before recording its outcome. Callers can query
/// the original ID with `GetZoneOperation`.
pub(crate) const STATUS_PENDING: &str = "PENDING";
pub(crate) const STATUS_COMPLETED: &str = "COMPLETED";
pub(crate) const STATUS_REJECTED: &str = "REJECTED";

/// Target address and native operation ID selected by the original control journal claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRetirement {
    pub target: [u8; 16],
    pub operation: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceMount {
    pub parent: [u8; 16],
    pub zone: String,
    pub intent: crate::raft::mount_parent::Intent,
}

/// One journal entry under `zone-ops/{operation_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalRecord {
    pub operation_id: String,
    pub request_hash: u64,
    /// create | join | mount | unmount | remove_replica | deprovision.
    pub kind: String,
    pub zone_id: String,
    /// [`STATUS_PENDING`] | [`STATUS_COMPLETED`] | [`STATUS_REJECTED`].
    pub status: String,
    /// Prost-encoded `ZoneReceipt` — present iff status == COMPLETED.
    pub receipt: Option<Vec<u8>>,
    /// Human-readable refusal reason — present iff status == REJECTED.
    pub error: Option<String>,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_retirement: Option<MountRetirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_mount: Option<Box<NamespaceMount>>,
}

impl FullStateMachine {
    pub(super) fn update_zone_operation(
        &self,
        txn: &redb::WriteTransaction,
        id: &str,
        at_ms: i64,
        change: &ZoneOperationChange,
    ) -> Result<CommandResult> {
        let def = redb::TableDefinition::<&[u8], &[u8]>::new(self.control_state.name());
        let mut table = txn.open_table(def).map_err(storage_error)?;
        if !Self::member_reader_selected_in(&table, MemberReader::ZoneOperations)? {
            return Ok(CommandResult::Error(
                "zone journal reader is inactive".into(),
            ));
        }
        let key = control_key(contracts::CONTROL_NS_ZONE_OPS, id);
        let mut record: JournalRecord = {
            let Some(row) = table.get(key.as_slice()).map_err(storage_error)? else {
                return Ok(CommandResult::Error(format!(
                    "missing zone operation '{id}'"
                )));
            };
            let record: JournalRecord = match serde_json::from_slice(row.value()) {
                Ok(record) => record,
                Err(error) => {
                    return Ok(CommandResult::Error(format!(
                        "invalid zone operation '{id}': {error}"
                    )))
                }
            };
            if record.operation_id != id {
                return Ok(CommandResult::Error(format!(
                    "zone operation '{id}' has a different identity"
                )));
            }
            if !matches!(
                record.status.as_str(),
                STATUS_PENDING | STATUS_COMPLETED | STATUS_REJECTED
            ) {
                return Ok(CommandResult::Error(format!(
                    "unknown status for zone operation '{id}'"
                )));
            }
            if record.status != STATUS_PENDING
                || matches!(change, ZoneOperationChange::Refresh { observed_ms } if *observed_ms != record.updated_at_ms)
            {
                return Ok(CommandResult::Value(row.value().to_vec()));
            }
            record
        };
        match change {
            ZoneOperationChange::Complete(receipt) => {
                record.status = STATUS_COMPLETED.into();
                record.receipt = Some(receipt.clone());
            }
            ZoneOperationChange::Reject(reason) => {
                record.status = STATUS_REJECTED.into();
                record.error = Some(reason.clone());
            }
            ZoneOperationChange::Refresh { .. } => {
                let Some(next) = record.updated_at_ms.checked_add(1) else {
                    return Ok(CommandResult::Error(
                        "zone operation timestamp exhausted".into(),
                    ));
                };
                record.updated_at_ms = next;
            }
        }
        record.updated_at_ms = record.updated_at_ms.max(at_ms);
        let encoded = serde_json::to_vec(&record).map_err(storage_error)?;
        table
            .insert(key.as_slice(), encoded.as_slice())
            .map_err(storage_error)?;
        Ok(CommandResult::Success)
    }
}

fn storage_error(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("zone journal: {error}"))
}
