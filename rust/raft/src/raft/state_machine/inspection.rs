//! Read-only inspection of a stopped replica's applied namespace.
use super::{
    file_format, namespace_view::NamespaceView, storage_admission, volume_identity, Command,
    TREE_CONTROL_STATE,
};
use crate::raft::{
    storage::StoppedRaftState, zone_persistence::ColdRead, RaftError, RaftStorage, Result,
    ZonePersistence,
};
use crate::transport::proto::nexus::core::{DirEntryType, FileMetadata};
use crate::zone_manager::{decode_file_metadata, DT_REG};
use raft::eraftpb::EntryType;
use redb::{ReadOnlyTable, TableDefinition};
use serde::Serialize;

pub(crate) mod file_backup;
pub(super) mod replica;

/// A stopped log and the last of its committed entries that writes to the
/// state-machine store.
pub(super) struct StoppedLog {
    disk: StoppedRaftState,
    last_stored: u64,
}

impl StoppedLog {
    /// A lock command changes the advisory map and nothing stored: applying
    /// one leaves the store's index where it was. Every other entry is one
    /// the store holds once it is applied, an entry this reader cannot
    /// decode included. `last_stored` is the last committed entry that is
    /// not a lock command, or the entry before the log's first when every
    /// committed entry the log retains is one.
    pub(super) fn read(txn: &redb::ReadTransaction) -> Result<Self> {
        let disk = RaftStorage::inspect_transaction(txn)?;
        let mut last_stored = disk.first_index.saturating_sub(1);
        RaftStorage::visit_committed_back(txn, &disk, |entry| {
            let lock = entry.get_entry_type() == EntryType::EntryNormal
                && Command::from_log_data(&entry.data)
                    .is_ok_and(|(_, command)| command.is_lock_command());
            if !lock {
                last_stored = entry.index;
            }
            lock
        })?;
        Ok(Self { disk, last_stored })
    }

    pub(super) fn disk(&self) -> &StoppedRaftState {
        &self.disk
    }
}

#[derive(Serialize)]
pub(super) struct Position {
    pub(super) zone: String,
    /// The log index the stored image reflects: the commit, once the store
    /// holds the last committed entry that writes to it.
    pub(super) local_applied_index: u64,
    pub(super) local_commit_index: u64,
    pub(super) local_last_log_index: u64,
}

impl Position {
    pub(super) fn require_local_commit(&self) -> Result<()> {
        if self.local_applied_index < self.local_commit_index {
            return Err(RaftError::InvalidState(format!(
                "'{}' has committed entries awaiting application (applied {}, local commit {}). \
                 Recover this replica through normal startup and retry the inspection after shutdown",
                self.zone, self.local_applied_index, self.local_commit_index
            )));
        }
        Ok(())
    }
}

fn failed(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("inspect stopped namespace: {error}"))
}

pub(super) fn with_namespace<T>(
    replica: &ZonePersistence,
    inspect: impl FnOnce(
        Position,
        &NamespaceView,
        &ReadOnlyTable<&'static [u8], &'static [u8]>,
    ) -> Result<T>,
) -> Result<T> {
    let zone = replica
        .zone_path()
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| failed("invalid zone directory name"))?;
    ColdRead::Audit.read(&replica.sm_path(), |txn| {
        // The state machine stays locked while reading the companion log.
        let log = ColdRead::Audit
            .read(&RaftStorage::database_path(&replica.raft_path()), |log| {
                StoppedLog::read(&log)
            })?;
        namespace_at(zone, txn, &log, inspect)
    })
}

pub(super) fn namespace_at<T>(
    zone: &str,
    txn: redb::ReadTransaction,
    log: &StoppedLog,
    inspect: impl FnOnce(
        Position,
        &NamespaceView,
        &ReadOnlyTable<&'static [u8], &'static [u8]>,
    ) -> Result<T>,
) -> Result<T> {
    let view = NamespaceView::open(txn)?;
    let stored = view.applied_index()?;
    let disk = &log.disk;
    let commit = disk.state.hard_state.commit;
    if stored > commit || commit > disk.last_index {
        return Err(failed(format!(
            "inconsistent indices for '{zone}': applied {stored}, commit {commit}, last log {}",
            disk.last_index
        )));
    }
    let rows = view
        .transaction()
        .open_table(TableDefinition::new(TREE_CONTROL_STATE))
        .map_err(failed)?;
    let marker = rows
        .get(storage_admission::requirement_key().as_slice())
        .map_err(failed)?;
    storage_admission::StorageFormat::decode(marker.as_ref().map(|row| row.value()))?;
    let position = Position {
        zone: zone.into(),
        local_applied_index: if stored >= log.last_stored {
            commit
        } else {
            stored
        },
        local_commit_index: commit,
        local_last_log_index: disk.last_index,
    };
    inspect(position, &view, &rows)
}

pub(super) fn visit_entries(
    zone: &str,
    view: &NamespaceView,
    mut visit: impl FnMut(&str, &[u8], FileMetadata) -> Result<()>,
) -> Result<()> {
    view.visit_subtree("", |path, bytes| {
        let row = decode_file_metadata(bytes)
            .map_err(|error| failed(format!("decode '{zone}:{path}': {error}")))?;
        DirEntryType::try_from(row.entry_type).map_err(|_| {
            failed(format!(
                "unknown entry type {} at '{zone}:{path}'",
                row.entry_type
            ))
        })?;
        visit(path, bytes, row)
    })
}

#[derive(Serialize)]
pub struct FileRecordSource {
    #[serde(flatten)]
    position: Position,
    physical_target: Option<String>,
    publication: Option<String>,
}

#[derive(Serialize)]
pub struct FileRecord<'a> {
    path: &'a str,
    content_id: String,
    last_writer_address: String,
    size: i64,
    version: i32,
    gen: u64,
    metadata_blake3: String,
}

/// Stream the recorded regular-file heads and identify the local applied image.
/// The metadata digest covers the original serialized row.
pub fn visit_file_records(
    replica: &ZonePersistence,
    mut visit: impl FnMut(FileRecord<'_>) -> std::io::Result<()>,
) -> Result<FileRecordSource> {
    visit_regular_heads(replica, |path, bytes, row| {
        visit(FileRecord {
            path,
            content_id: row.content_id,
            last_writer_address: row.last_writer_address,
            size: row.size,
            version: row.version,
            gen: row.gen,
            metadata_blake3: blake3::hash(bytes).to_hex().to_string(),
        })
        .map_err(failed)
    })
}

fn visit_regular_heads(
    replica: &ZonePersistence,
    mut visit: impl FnMut(&str, &[u8], FileMetadata) -> Result<()>,
) -> Result<FileRecordSource> {
    with_namespace(replica, |position, view, rows| {
        regular_heads_at(position, view, rows, &mut visit)
    })
}

type VisitHead<'a> = dyn FnMut(&str, &[u8], FileMetadata) -> Result<()> + 'a;

fn regular_heads_at(
    position: Position,
    view: &NamespaceView,
    rows: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    visit: &mut VisitHead<'_>,
) -> Result<FileRecordSource> {
    let physical_target = volume_identity::physical_state_in(rows)?
        .map(|(id, _)| uuid::Uuid::from_bytes(id).to_string());
    let publication = match view
        .transaction()
        .open_table(TableDefinition::<&[u8], &[u8]>::new(file_format::TABLE))
    {
        Ok(files) => files
            .get(file_format::ZONE_PUBLICATION)
            .map_err(failed)?
            .map(|row| file_format::FileActivation::decode(row.value()))
            .transpose()?
            .map(|selection| uuid::Uuid::from_bytes(selection.lineage).to_string()),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(error) => return Err(failed(error)),
    };
    visit_entries(&position.zone, view, |path, bytes, row| {
        if row.entry_type == DT_REG {
            visit(path, bytes, row)?;
        }
        Ok(())
    })?;
    Ok(FileRecordSource {
        position,
        physical_target,
        publication,
    })
}
