//! Target-side mount grants and retirement share one committed transaction.
use super::mount_rows::{failed, put, read, Rows};
use super::{control_key, file_format, CommandResult, FullStateMachine, Result, SnapshotView};
use crate::raft::StateMachine;
use redb::{ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(all(feature = "grpc", has_protos))]
mod view;
#[cfg(all(feature = "grpc", has_protos))]
pub(super) use view::{link_count_in, original_link_count_in};

pub(super) const NAMESPACE: &str = "zone-mount-references-v1";
/// Raft counter key for a zone's POSIX i_links_count.
pub(crate) const I_LINKS_COUNT_KEY: &str = "__i_links_count__";

pub(crate) fn decode_links_count(bytes: Option<&[u8]>) -> Result<i64> {
    let Some(bytes) = bytes else {
        return Ok(0);
    };
    let value: [u8; 8] = bytes.try_into().map_err(|_| {
        crate::raft::RaftError::Storage(format!("invalid i_links_count length {}", bytes.len()))
    })?;
    let count = i64::from_be_bytes(value);
    if count < 0 {
        return Err(crate::raft::RaftError::Storage(format!(
            "negative i_links_count {count}"
        )));
    }
    Ok(count)
}

type Id = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Grant { publication: Option<Id> },
    Release,
    Adopt,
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
    Found {
        target: Id,
    },
    Transfer {
        target: Id,
        change: Change,
    },
    Retire {
        target: Id,
        operation: Id,
    },
    PrivateTransfer {
        replica: std::num::NonZeroU64,
        target: Id,
        change: Change,
    },
    EnrollOriginal {
        target: Id,
        backup: [u8; 32],
    },
    EnableFoundingGrants {
        target: Id,
    },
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
    OriginalReferencesUnresolved,
    OriginMismatch,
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

const ORIGINAL_BACKUP: &str = "original-backup";

fn key(name: &str) -> Vec<u8> {
    control_key(NAMESPACE, name)
}

struct Origin {
    parent: Id,
    replica: Option<std::num::NonZeroU64>,
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(replica) = self.replica {
            write!(f, "replica/{replica:016x}/")?;
        }
        write!(f, "{}", Uuid::from_bytes(self.parent).simple())
    }
}

impl Origin {
    fn grant_key(&self, generation: u64) -> Vec<u8> {
        key(&format!("grant/{self}/{generation:016x}"))
    }

    fn cursor_key(&self) -> Vec<u8> {
        key(&format!("cursor/{self}"))
    }
}

impl Operation {
    #[cfg(feature = "consensus")]
    pub(crate) fn enrollment_reader(&self) -> Option<crate::raft::MemberReader> {
        match self {
            Self::EnableFoundingGrants { .. } => {
                Some(crate::raft::MemberReader::FoundingMountGrants)
            }
            Self::EnrollOriginal { .. } => Some(crate::raft::MemberReader::OriginalMountTarget),
            _ => None,
        }
    }

    #[cfg(feature = "consensus")]
    pub(crate) fn initializes_ledger(&self) -> bool {
        matches!(self, Self::Found { .. }) || self.enrollment_reader().is_some()
    }

    pub(crate) fn adopts_original(&self) -> bool {
        matches!(self, Self::Transfer { change, .. } | Self::PrivateTransfer { change, .. } if change.effect == Effect::Adopt)
    }

    fn origin(&self, parent: Id) -> Origin {
        let replica = match self {
            Self::PrivateTransfer { replica, .. } => Some(*replica),
            _ => None,
        };
        Origin { parent, replica }
    }
}

/// Inspect a stopped replica without starting a Raft group or creating a database.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn cold_target(
    path: &std::path::Path,
    access: crate::raft::zone_persistence::ColdRead,
) -> Result<Option<Id>> {
    access.read(path, |txn| {
        let table = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                super::TREE_CONTROL_STATE,
            ))
            .map_err(failed)?;
        target_in(&table)
    })
}

#[cfg(all(feature = "grpc", has_protos))]
pub(super) fn target_in(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<Option<Id>> {
    Ok(target_state_in(table)?.map(|(target, _)| target))
}

#[cfg(all(feature = "grpc", has_protos))]
impl Lifecycle {
    fn target_state(self) -> (Id, bool) {
        (self.target, self.closed_by.is_none())
    }
}

#[cfg(all(feature = "grpc", has_protos))]
pub(super) fn target_state_in(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<Option<(Id, bool)>> {
    Ok(read::<Lifecycle>(table, &key("lifecycle"))?.map(Lifecycle::target_state))
}

fn validate_original(backup: Option<&[u8]>, life: Option<&Lifecycle>, members: u16) -> Result<()> {
    if backup.is_some() != crate::raft::MemberReader::OriginalMountTarget.included(members) {
        return Err(failed(
            "original target provenance and reader requirement disagree",
        ));
    }
    if let Some(bytes) = backup {
        if bytes.len() != 32
            || !life.is_some_and(|life| life.closed_by.is_none() && life.target != [0; 16])
        {
            return Err(failed("invalid original mount target provenance"));
        }
    }
    Ok(())
}

impl FullStateMachine {
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn has_mount_grant(
        &self,
        parent: Id,
        generation: u64,
        replica: Option<std::num::NonZeroU64>,
    ) -> Result<bool> {
        Ok(self
            .control_state
            .get(&Origin { parent, replica }.grant_key(generation))?
            .is_some())
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn confirms_published_grant(
        &self,
        parent: Id,
        generation: u64,
        selection: &super::mount_parent::Selection,
        replica: Option<std::num::NonZeroU64>,
    ) -> Result<bool> {
        if self.grant_target_state()? != Some((selection.target, true))
            || !self.has_mount_grant(parent, generation, replica)?
        {
            return Ok(false);
        }
        match selection.publication {
            Some(lineage) => Ok(self.file_publication_lineage()? == Some(lineage)),
            None => Ok(true),
        }
    }

    fn mount_lifecycle(&self) -> Result<Option<Lifecycle>> {
        self.control_state
            .get(&key("lifecycle"))?
            .map(|bytes| bincode::deserialize(&bytes).map_err(failed))
            .transpose()
    }

    pub(crate) fn mount_reference_target(&self) -> Result<Option<[u8; 16]>> {
        Ok(self.mount_lifecycle()?.map(|life| life.target))
    }

    fn grant_volume_in(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    ) -> Result<Option<Id>> {
        if Self::member_reader_selected_in(rows, crate::raft::MemberReader::FoundingMountGrants)? {
            return super::volume_identity::founding_id_in(rows);
        }
        Ok(None)
    }

    pub(crate) fn grant_target(&self) -> Result<Option<Id>> {
        Ok(self.grant_target_state()?.map(|(id, _)| id))
    }

    pub(crate) fn grant_target_state(&self) -> Result<Option<(Id, bool)>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        if let Some(life) = read::<Lifecycle>(&rows, &key("lifecycle"))? {
            return Ok(Some((life.target, life.closed_by.is_none())));
        }
        Ok(Self::grant_volume_in(&rows)?.map(|id| (id, true)))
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

    pub(super) fn receipt_in(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        operation: Operation,
    ) -> Result<Option<Receipt>> {
        let life: Option<Lifecycle> = read(rows, &key("lifecycle"))?;
        let founding = if life.is_none() {
            Self::grant_volume_in(rows)?
        } else {
            None
        };
        let Some(physical) = life.as_ref().map(|life| life.target).or(founding) else {
            return Ok(None);
        };
        let decision = match operation {
            Operation::EnableFoundingGrants { target }
                if target == physical
                    && Self::member_reader_selected_in(
                        rows,
                        crate::raft::MemberReader::FoundingMountGrants,
                    )? =>
            {
                Decision::Accepted
            }
            Operation::Found { target }
                if life.is_some()
                    && target == physical
                    && rows
                        .get(key(ORIGINAL_BACKUP).as_slice())
                        .map_err(failed)?
                        .is_none() =>
            {
                Decision::Accepted
            }
            Operation::EnrollOriginal { target, backup }
                if target == physical
                    && read::<[u8; 32]>(rows, &key(ORIGINAL_BACKUP))? == Some(backup) =>
            {
                Decision::Accepted
            }
            Operation::Retire {
                target,
                operation: id,
            } if target == physical && life.is_some_and(|life| life.closed_by == Some(id)) => {
                Decision::Accepted
            }
            Operation::Transfer { target, change }
            | Operation::PrivateTransfer { target, change, .. }
                if target == physical =>
            {
                let cursor: Option<Cursor> =
                    read(rows, &operation.origin(change.parent).cursor_key())?;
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

    pub(super) fn validate_mount_storage(&self, required: bool, members: u16) -> Result<()> {
        let life = self.mount_lifecycle()?;
        let founding = self.founding_volume()?;
        if founding.is_some() && life.is_some() {
            return Err(failed("two volume identities in one state machine"));
        }
        let backup = self.control_state.get(&key(ORIGINAL_BACKUP))?;
        validate_original(backup.as_deref(), life.as_ref(), members)?;
        let grants = crate::raft::MemberReader::FoundingMountGrants.included(members);
        if grants && founding.is_none() && backup.is_none() {
            return Err(failed(
                "founding grants require a founding volume or its enrolled original",
            ));
        }
        if (life.is_some() || grants) != required {
            return Err(failed("target incarnation and reader requirement disagree"));
        }
        Ok(())
    }

    pub(super) fn validate_mount_snapshot(
        &self,
        image: &SnapshotView<'_>,
        required: bool,
        members: u16,
    ) -> Result<()> {
        let lifecycle_key = String::from_utf8(key("lifecycle")).map_err(failed)?;
        let incoming = image
            .control_state
            .get(&lifecycle_key)
            .map(|row| bincode::deserialize::<Lifecycle>(row))
            .transpose()?;
        let backup_key = String::from_utf8(key(ORIGINAL_BACKUP)).map_err(failed)?;
        let backup = image.control_state.get(&backup_key).copied();
        validate_original(backup, incoming.as_ref(), members)?;
        let founding = self.validate_volume_snapshot(
            image,
            incoming.as_ref().map(|life| life.target),
            backup.is_some(),
        )?;
        let grants = crate::raft::MemberReader::FoundingMountGrants.included(members);
        if grants && founding.is_none() && backup.is_none() {
            return Err(failed(
                "snapshot lacks the volume that owns its founding grants",
            ));
        }
        if required != (incoming.is_some() || grants) {
            return Err(failed(
                "snapshot incarnation and reader requirement disagree",
            ));
        }
        if let Some(current) = self.mount_lifecycle()? {
            if image.last_applied >= self.last_applied_index()
                && (self.control_state.get(&key(ORIGINAL_BACKUP))?.as_deref() != backup
                    || !incoming.is_some_and(|next| {
                        next.target == current.target
                            && (current.closed_by.is_none() || next.closed_by == current.closed_by)
                    }))
            {
                return Err(failed(
                    "snapshot replaces the target incarnation or reopens it",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn snapshot_predates_protected_history(&self, index: u64) -> Result<bool> {
        Ok(index < self.last_applied_index()
            && (self.volume_identity()?.is_some()
                || self.mount_parent_identity()?.is_some()
                || self.has_selected_member_readers()?))
    }

    pub(super) fn apply_mount_reference(
        &self,
        txn: &WriteTransaction,
        op: &Operation,
    ) -> Result<CommandResult> {
        let def = TableDefinition::new(self.control_state.name());
        let mut rows = txn.open_table(def).map_err(failed)?;
        if matches!(op, Operation::PrivateTransfer { .. })
            && !Self::member_reader_selected_in(&rows, crate::raft::MemberReader::PrivateMounts)?
        {
            return Err(failed(
                "private mount transfer has no committed reader selection",
            ));
        }
        if op.adopts_original()
            && !Self::member_reader_selected_in(
                &rows,
                crate::raft::MemberReader::OriginalMountAdoption,
            )?
        {
            return Err(failed(
                "original transfer has no committed reader selection",
            ));
        }
        let life_key = key("lifecycle");
        let life: Option<Lifecycle> = read(&rows, &life_key)?;
        let decision = match (life, op) {
            (None, Operation::EnableFoundingGrants { target }) => {
                match super::volume_identity::founding_id_in(&rows)? {
                    Some(id) if id == *target => {
                        drop(rows);
                        self.require_mount_reader(txn)?;
                        self.require_membership_reader(
                            txn,
                            crate::raft::MemberReader::FoundingMountGrants,
                        )?;
                        Decision::Accepted
                    }
                    Some(_) => Decision::WrongTarget,
                    None => Decision::Uninitialized,
                }
            }
            (
                None,
                Operation::Transfer { target, change }
                | Operation::PrivateTransfer { target, change, .. },
            ) => match Self::grant_volume_in(&rows)? {
                Some(id) if id == *target => self.apply_mount_transfer(
                    txn,
                    &mut rows,
                    false,
                    op.origin(change.parent),
                    *change,
                )?,
                Some(_) => Decision::WrongTarget,
                None => Decision::Uninitialized,
            },
            (None, Operation::Retire { target, .. }) => match Self::grant_volume_in(&rows)? {
                Some(id) if id == *target => Decision::OriginalReferencesUnresolved,
                Some(_) => Decision::WrongTarget,
                None => Decision::Uninitialized,
            },
            (None, Operation::EnrollOriginal { target, .. }) if *target == [0; 16] => {
                Decision::OriginMismatch
            }
            (None, Operation::Found { .. })
                if super::volume_identity::founding_id_in(&rows)?.is_some() =>
            {
                Decision::OriginMismatch
            }
            (None, Operation::EnrollOriginal { target, .. })
                if !super::volume_identity::consume(&mut rows, *target)? =>
            {
                Decision::WrongTarget
            }
            (None, Operation::Found { target } | Operation::EnrollOriginal { target, .. }) => {
                if let Operation::EnrollOriginal { backup, .. } = op {
                    put(&mut rows, &key(ORIGINAL_BACKUP), backup)?;
                }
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
                if matches!(op, Operation::EnrollOriginal { .. }) {
                    self.require_membership_reader(
                        txn,
                        crate::raft::MemberReader::OriginalMountTarget,
                    )?;
                }
                Decision::Accepted
            }

            (
                Some(life),
                Operation::Found { target }
                | Operation::EnrollOriginal { target, .. }
                | Operation::EnableFoundingGrants { target }
                | Operation::Transfer { target, .. }
                | Operation::PrivateTransfer { target, .. }
                | Operation::Retire { target, .. },
            ) if life.target != *target => Decision::WrongTarget,
            (Some(_), Operation::Found { .. })
                if rows
                    .get(key(ORIGINAL_BACKUP).as_slice())
                    .map_err(failed)?
                    .is_some() =>
            {
                Decision::OriginMismatch
            }
            (Some(_), Operation::EnableFoundingGrants { .. }) => {
                if Self::member_reader_selected_in(
                    &rows,
                    crate::raft::MemberReader::FoundingMountGrants,
                )? {
                    Decision::Accepted
                } else {
                    Decision::OriginMismatch
                }
            }
            (Some(_), Operation::Found { .. }) => Decision::Accepted,
            (Some(_), Operation::EnrollOriginal { backup, .. }) => {
                if read::<[u8; 32]>(&rows, &key(ORIGINAL_BACKUP))? == Some(*backup) {
                    Decision::Accepted
                } else {
                    Decision::OriginMismatch
                }
            }
            (Some(life), Operation::Retire { operation, .. }) => {
                if let Some(original) = life.closed_by {
                    if original == *operation {
                        Decision::Accepted
                    } else {
                        Decision::Closed
                    }
                } else if rows
                    .get(key(ORIGINAL_BACKUP).as_slice())
                    .map_err(failed)?
                    .is_some()
                {
                    Decision::OriginalReferencesUnresolved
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
            (
                Some(life),
                Operation::Transfer { change, .. } | Operation::PrivateTransfer { change, .. },
            ) => self.apply_mount_transfer(
                txn,
                &mut rows,
                life.closed_by.is_some(),
                op.origin(change.parent),
                *change,
            )?,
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
        closed: bool,
        origin: Origin,
        change: Change,
    ) -> Result<Decision> {
        let cursor_key = origin.cursor_key();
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
        let grant = origin.grant_key(change.generation);
        let decision = match change.effect {
            Effect::Grant { .. } | Effect::Adopt if closed => Decision::Closed,
            Effect::Grant {
                publication: Some(id),
            } if self.mount_publication(txn)? != Some(id) => Decision::PublicationMismatch,
            Effect::Grant { .. } => {
                rows.insert(grant.as_slice(), &[][..]).map_err(failed)?;
                Decision::Accepted
            }
            Effect::Adopt => self.adopt_original_reference(txn, rows, &grant)?,
            Effect::Release => {
                rows.remove(grant.as_slice()).map_err(failed)?;
                Decision::Accepted
            }
        };
        put(rows, &cursor_key, &Cursor { change, decision })?;
        Ok(decision)
    }

    fn adopt_original_reference(
        &self,
        txn: &WriteTransaction,
        rows: &mut Rows<'_>,
        grant: &[u8],
    ) -> Result<Decision> {
        if rows
            .get(key(ORIGINAL_BACKUP).as_slice())
            .map_err(failed)?
            .is_none()
            || rows.get(grant).map_err(failed)?.is_some()
        {
            return Ok(Decision::OriginMismatch);
        }
        let mut metadata = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        let counter = I_LINKS_COUNT_KEY.as_bytes();
        let remaining = {
            let raw = metadata.get(counter).map_err(failed)?;
            decode_links_count(raw.as_ref().map(|v| v.value()))
        };
        // Each proved original route owns one grant. Consume an anonymous reference
        // when available. A group that selected reconciliation can restore a missing one.
        match remaining {
            Ok(n) if n > 0 => {
                metadata
                    .insert(counter, (n - 1).to_be_bytes().as_slice())
                    .map_err(failed)?;
            }
            Ok(0)
                if Self::member_reader_selected_in(
                    rows,
                    crate::raft::MemberReader::OriginalMountReconciliation,
                )? => {}
            _ => return Ok(Decision::OriginMismatch),
        }
        rows.insert(grant, &[][..]).map_err(failed)?;
        Ok(Decision::Accepted)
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
