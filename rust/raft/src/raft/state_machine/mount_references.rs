//! Target-side mount grants and retirement share one committed transaction.
use super::mount_rows::{failed, put, read, Rows};
use super::{control_key, file_format, CommandResult, FullStateMachine, Result, Snapshot};
use crate::raft::StateMachine;
use redb::{ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(super) const NAMESPACE: &str = "zone-mount-references-v1";
type Id = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Grant { publication: Option<Id> },
    Release,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub parent: Id,
    pub sequence: u64,
    pub generation: u64,
    pub effect: Effect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    Found { target: Id },
    Transfer { target: Id, change: Change },
    Retire { target: Id, operation: Id },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Accepted,
    WrongTarget,
    Uninitialized,
    Closed,
    InUse,
    SequenceGap,
    SequenceConflict,
    Superseded,
    PublicationMismatch,
}

/// The source can settle only the matching head of its own transfer queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub operation: Operation,
    pub decision: Decision,
}

#[derive(Serialize, Deserialize)]
struct Lifecycle {
    target: Id,
    closed_by: Option<Id>,
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    change: Change,
    decision: Decision,
}

fn key(name: &str) -> Vec<u8> {
    control_key(NAMESPACE, name)
}

fn cursor_key(parent: Id) -> Vec<u8> {
    key(&format!("cursor/{}", Uuid::from_bytes(parent).simple()))
}

/// Inspect a stopped replica without starting a Raft group or creating a database.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn cold_target(path: &std::path::Path) -> Result<Option<Id>> {
    use redb::{ReadOnlyDatabase, ReadableDatabase};

    let db = ReadOnlyDatabase::open(path).map_err(failed)?;
    let txn = db.begin_read().map_err(failed)?;
    let table = txn
        .open_table(TableDefinition::<&[u8], &[u8]>::new(
            super::TREE_CONTROL_STATE,
        ))
        .map_err(failed)?;
    let row = table.get(key("lifecycle").as_slice()).map_err(failed)?;
    row.map(|bytes| {
        bincode::deserialize::<Lifecycle>(bytes.value())
            .map(|life| life.target)
            .map_err(failed)
    })
    .transpose()
}

impl FullStateMachine {
    fn mount_lifecycle(&self) -> Result<Option<Lifecycle>> {
        self.control_state
            .get(&key("lifecycle"))?
            .map(|bytes| bincode::deserialize(&bytes).map_err(failed))
            .transpose()
    }

    pub(crate) fn mount_reference_target(&self) -> Result<Option<[u8; 16]>> {
        Ok(self.mount_lifecycle()?.map(|life| life.target))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn mount_receipt_with_links(
        &self,
        operation: Operation,
    ) -> Result<Option<(Receipt, i64)>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        let Some(receipt) = Self::receipt_in(&rows, operation)? else {
            return Ok(None);
        };
        Ok(Some((receipt, self.link_count_in(&txn, &rows)?)))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn mount_link_count(&self) -> Result<i64> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        self.link_count_in(&txn, &rows)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    fn link_count_in(
        &self,
        txn: &redb::ReadTransaction,
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    ) -> Result<i64> {
        let prefix = key("grant/");
        let mut count = 0i64;
        for row in rows.range(prefix.as_slice()..).map_err(failed)? {
            if !row.map_err(failed)?.0.value().starts_with(&prefix) {
                break;
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| failed("mount reference count overflow"))?;
        }
        // The legacy counter remains authoritative for declarations awaiting adoption.
        let metadata = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        let raw = metadata
            .get(crate::zone_manager::I_LINKS_COUNT_KEY.as_bytes())
            .map_err(failed)?;
        let legacy = crate::zone_manager::decode_links_count(raw.as_ref().map(|v| v.value()))?;
        let links = count
            .checked_add(legacy)
            .ok_or_else(|| failed("invalid mount reference count"))?;
        Ok(links)
    }

    /// A retained decision must belong to both the physical target and the exact request.
    pub(super) fn retained_mount_receipt(&self, operation: Operation) -> Result<Option<Receipt>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.control_state.name(),
            ))
            .map_err(failed)?;
        Self::receipt_in(&rows, operation)
    }

    fn receipt_in(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        operation: Operation,
    ) -> Result<Option<Receipt>> {
        let Some(life): Option<Lifecycle> = read(rows, &key("lifecycle"))? else {
            return Ok(None);
        };
        let decision = match operation {
            Operation::Found { target } if target == life.target => Decision::Accepted,
            Operation::Retire {
                target,
                operation: id,
            } if target == life.target && life.closed_by == Some(id) => Decision::Accepted,
            Operation::Transfer { target, change } if target == life.target => {
                let cursor: Option<Cursor> = read(rows, &cursor_key(change.parent))?;
                let Some(cursor) = cursor.filter(|cursor| cursor.change == change) else {
                    return Ok(None);
                };
                cursor.decision
            }
            _ => return Ok(None),
        };
        Ok(Some(Receipt {
            operation,
            decision,
        }))
    }

    pub(super) fn validate_mount_storage(&self, required: bool) -> Result<()> {
        if self.mount_lifecycle()?.is_some() != required {
            return Err(failed("target incarnation and reader requirement disagree"));
        }
        Ok(())
    }

    pub(super) fn validate_mount_snapshot(&self, image: &Snapshot, required: bool) -> Result<()> {
        let lifecycle_key = String::from_utf8(key("lifecycle")).map_err(failed)?;
        let incoming = image
            .control_state
            .get(&lifecycle_key)
            .map(|row| bincode::deserialize::<Lifecycle>(row))
            .transpose()?;
        if required != incoming.is_some() {
            return Err(failed(
                "snapshot incarnation and reader requirement disagree",
            ));
        }
        if let Some(current) = self.mount_lifecycle()? {
            if image.last_applied >= self.last_applied_index()
                && !incoming.is_some_and(|next| {
                    next.target == current.target
                        && (current.closed_by.is_none() || next.closed_by == current.closed_by)
                })
            {
                return Err(failed(
                    "snapshot replaces the target incarnation or reopens it",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn restoring_older_mount_history(&self, index: u64) -> Result<bool> {
        Ok(index < self.last_applied_index()
            && (self.mount_lifecycle()?.is_some() || self.mount_parent_identity()?.is_some()))
    }

    pub(super) fn apply_mount_reference(
        &self,
        txn: &WriteTransaction,
        op: &Operation,
    ) -> Result<CommandResult> {
        let def = TableDefinition::new(self.control_state.name());
        let mut rows = txn.open_table(def).map_err(failed)?;
        let life_key = key("lifecycle");
        let life: Option<Lifecycle> = read(&rows, &life_key)?;
        let decision = match (life, op) {
            (None, Operation::Found { target }) => {
                put(
                    &mut rows,
                    &life_key,
                    &Lifecycle {
                        target: *target,
                        closed_by: None,
                    },
                )?;
                drop(rows);
                self.require_mount_reader(txn)?;
                Decision::Accepted
            }
            (None, _) => Decision::Uninitialized,
            (
                Some(life),
                Operation::Found { target }
                | Operation::Transfer { target, .. }
                | Operation::Retire { target, .. },
            ) if life.target != *target => Decision::WrongTarget,
            (Some(_), Operation::Found { .. }) => Decision::Accepted,
            (Some(life), Operation::Retire { operation, .. }) => {
                if let Some(original) = life.closed_by {
                    if original == *operation {
                        Decision::Accepted
                    } else {
                        Decision::Closed
                    }
                } else {
                    let prefix = key("grant/");
                    let first = rows
                        .range(prefix.as_slice()..)
                        .map_err(failed)?
                        .next()
                        .transpose()
                        .map_err(failed)?;
                    let in_use = first
                        .as_ref()
                        .is_some_and(|(k, _)| k.value().starts_with(&prefix));
                    drop(first);
                    if in_use {
                        Decision::InUse
                    } else {
                        put(
                            &mut rows,
                            &life_key,
                            &Lifecycle {
                                closed_by: Some(*operation),
                                ..life
                            },
                        )?;
                        Decision::Accepted
                    }
                }
            }
            (Some(life), Operation::Transfer { change, .. }) => {
                self.apply_mount_transfer(txn, &mut rows, &life, *change)?
            }
        };
        Ok(CommandResult::Value(bincode::serialize(&Receipt {
            operation: *op,
            decision,
        })?))
    }

    fn apply_mount_transfer(
        &self,
        txn: &WriteTransaction,
        rows: &mut Rows<'_>,
        life: &Lifecycle,
        change: Change,
    ) -> Result<Decision> {
        let parent = Uuid::from_bytes(change.parent).simple();
        let cursor_key = cursor_key(change.parent);
        let previous: Option<Cursor> = read(rows, &cursor_key)?;
        if let Some(last) = &previous {
            if last.change.sequence == change.sequence {
                return Ok(if last.change == change {
                    last.decision
                } else {
                    Decision::SequenceConflict
                });
            }
        }
        let last = previous.map_or(0, |cursor| cursor.change.sequence);
        if change.sequence <= last {
            return Ok(Decision::Superseded);
        }
        if last.checked_add(1) != Some(change.sequence) {
            return Ok(Decision::SequenceGap);
        }
        let grant = key(&format!("grant/{parent}/{:016x}", change.generation));
        let decision = match change.effect {
            Effect::Grant { .. } if life.closed_by.is_some() => Decision::Closed,
            Effect::Grant {
                publication: Some(id),
            } if self.mount_publication(txn)? != Some(id) => Decision::PublicationMismatch,
            Effect::Grant { .. } => {
                rows.insert(grant.as_slice(), &[][..]).map_err(failed)?;
                Decision::Accepted
            }
            Effect::Release => {
                rows.remove(grant.as_slice()).map_err(failed)?;
                Decision::Accepted
            }
        };
        put(rows, &cursor_key, &Cursor { change, decision })?;
        Ok(decision)
    }

    fn mount_publication(&self, txn: &WriteTransaction) -> Result<Option<Id>> {
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        Ok(
            read::<file_format::FileActivation>(&rows, file_format::ZONE_PUBLICATION)?
                .map(|fact| fact.lineage),
        )
    }
}

#[cfg(test)]
mod tests;
