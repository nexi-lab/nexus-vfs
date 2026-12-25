//! Raft storage implementation using sled.
//!
//! This module implements the `raft::Storage` trait from tikv/raft-rs
//! using our sled-based storage layer for persistence.

use raft::eraftpb::{ConfState, Entry, HardState, Snapshot};
use raft::{Error as RaftCoreError, RaftState, Storage, StorageError as RaftStorageError};
// `ReadableTable` brings `Table::get` into scope so the snapshot-apply
// transaction can read the current HardState before writing the
// advanced one (needed to preserve `vote` and to compute the
// `max(current, snapshot)` advancement of `term` / `commit`).
use redb::{ReadableDatabase, ReadableTable};

use crate::storage::{RedbStore, RedbTree};

use super::{RaftError, Result};

use super::VolumeIdentity;

// Storage tree names
const RAFT_DB_FILE: &str = "raft.redb";
const TREE_ENTRIES: &str = "raft_entries";
const TREE_STATE: &str = "raft_state";

// State keys
const KEY_HARD_STATE: &[u8] = b"hard_state";
const KEY_CONF_STATE: &[u8] = b"conf_state";
const KEY_MEMBERSHIP_ORIGIN: &[u8] = b"membership_origin";
const KEY_SNAPSHOT: &[u8] = b"snapshot";
const KEY_FIRST_INDEX: &[u8] = b"first_index";
/// `(index, term)` of the entry just before the log, written by [`RaftStorage::compact`]:
/// raft-rs's `Storage::term` contract keeps `term(first_index - 1)` answerable
/// after compaction. Valid only while its index is `first_index - 1`. An
/// additive key: earlier readers ignore it, and an older binary's own
/// compaction leaves it stale, which that check then rejects.
const KEY_LOG_BOUNDARY_TERM: &[u8] = b"log_boundary_term";

/// Raft storage backed by redb.
///
/// This implements the `raft::Storage` trait, providing persistent storage
/// for Raft log entries, hard state, and snapshots.
///
/// # Storage Layout
///
/// ```text
/// redb database
/// ├── raft_entries/     # Log entries (key: index as bytes)
/// │   ├── 1 -> Entry
/// │   ├── 2 -> Entry
/// │   └── ...
/// └── raft_state/       # Raft state
///     ├── hard_state -> HardState (term, vote, commit)
///     ├── conf_state -> ConfState (voters, learners)
///     ├── snapshot -> Snapshot
///     └── first_index -> u64
/// ```
///
/// Cloned handles refer to the same redb database and tables.
#[derive(Clone)]
pub struct RaftStorage {
    /// Underlying redb store.
    store: RedbStore,
    /// Tree for log entries.
    entries: RedbTree,
    /// Tree for raft state.
    state: RedbTree,
    upgrade: StorageUpgrade,
}

/// Whether a node's stores may leave the format the previous release reads.
///
/// That release refuses a store whose reader floor was raised, so a raise
/// ends the way back to it. A node's registry shares one of these with every
/// store it opens. A store that has already left the released format may be
/// raised further without it.
#[derive(Clone, Debug)]
pub struct StorageUpgrade(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl StorageUpgrade {
    pub fn refused() -> Self {
        Self(Default::default())
    }

    pub fn allowed() -> Self {
        let upgrade = Self::refused();
        upgrade.allow();
        upgrade
    }

    pub fn allow(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn is_allowed(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// The local durable state and log bounds of a stopped Raft replica.
#[cfg(all(feature = "grpc", has_protos))]
pub struct StoppedRaftState {
    pub state: RaftState,
    pub first_index: u64,
    pub last_index: u64,
}

fn decode_raft_state(hard: Option<&[u8]>, conf: Option<&[u8]>) -> Result<RaftState> {
    fn decode<M: protobuf::Message + Default>(bytes: Option<&[u8]>) -> Result<M> {
        bytes
            .map(M::parse_from_bytes)
            .transpose()
            .map(|value| value.unwrap_or_default())
            .map_err(|e| RaftError::Serialization(e.to_string()))
    }
    Ok(RaftState {
        hard_state: decode(hard)?,
        conf_state: decode(conf)?,
    })
}

/// The term of an encoded entry, read up to that field. An entry is encoded
/// with its term ahead of its data, so the data is not read.
fn entry_term(encoded: &[u8]) -> Result<u64> {
    use protobuf::wire_format::WireType;
    /// `term` in `eraftpb.Entry`.
    const TERM: u32 = 2;
    let malformed = |error: protobuf::ProtobufError| RaftError::Serialization(error.to_string());
    let mut input = protobuf::CodedInputStream::from_bytes(encoded);
    while !input.eof().map_err(malformed)? {
        let (field, wire_type) = input.read_tag_unpack().map_err(malformed)?;
        if field != TERM {
            input.skip_field(wire_type).map_err(malformed)?;
        } else if wire_type == WireType::WireTypeVarint {
            return input.read_uint64().map_err(malformed);
        } else {
            return Err(malformed(protobuf::rt::unexpected_wire_type(wire_type)));
        }
    }
    Ok(0)
}

fn last_entry_index(first: u64, last_key: Option<&[u8]>) -> Result<u64> {
    match last_key {
        Some(key) => {
            Ok(u64::from_be_bytes(key.try_into().map_err(|_| {
                RaftError::Storage("invalid entry key".into())
            })?))
        }
        None => Ok(first.saturating_sub(1)),
    }
}

/// A row of the entries table as the entry a contiguous log holds at `index`.
fn entry_at(index: u64, key: &[u8], value: &[u8]) -> Result<Entry> {
    let entry: Entry = protobuf::Message::parse_from_bytes(value)
        .map_err(|error| RaftError::Serialization(error.to_string()))?;
    if entry.index != index || key != entry.index.to_be_bytes() {
        return Err(RaftError::Storage(format!(
            "noncontiguous retained log at {index}"
        )));
    }
    Ok(entry)
}

impl RaftStorage {
    /// Create a new Raft storage instance. Nothing governs its format until
    /// its node attaches a policy with [`Self::governed_by`].
    ///
    /// # Arguments
    /// * `store` - The redb store to use for persistence
    pub fn new(store: RedbStore) -> Result<Self> {
        let entries = store.tree(TREE_ENTRIES)?;
        let state = store.tree(TREE_STATE)?;

        let storage = Self {
            store,
            entries,
            state,
            upgrade: StorageUpgrade::allowed(),
        };

        // Existing stores need only a read. Initialization checks the current
        // value again inside its transaction so it preserves a concurrent upgrade.
        if let Some(bytes) = storage.state.get(KEY_FIRST_INDEX)? {
            reader_format::LogBoundary::decode(Some(&bytes))?;
        } else {
            storage.update_log_boundary(None, 0)?;
        }

        Ok(storage)
    }

    /// Create Raft storage from a path.
    ///
    /// Appends `raft.redb` to the path so callers can pass a directory
    /// (sled used the path as a directory; redb uses it as a file).
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let store = RedbStore::open(Self::database_path(path.as_ref()))?;
        Self::new(store)
    }

    /// Let `upgrade` decide whether this store may leave the released format.
    pub fn governed_by(mut self, upgrade: StorageUpgrade) -> Self {
        self.upgrade = upgrade;
        self
    }

    pub(crate) fn upgrade_policy(&self) -> StorageUpgrade {
        self.upgrade.clone()
    }

    /// Database file containing this replica's Raft log and HardState.
    pub fn database_path(directory: &std::path::Path) -> std::path::PathBuf {
        directory.join(RAFT_DB_FILE)
    }

    /// Read one durable image without initializing or repairing the source.
    #[cfg(all(feature = "grpc", has_protos))]
    pub fn inspect(path: &std::path::Path) -> Result<StoppedRaftState> {
        super::zone_persistence::ColdRead::Audit.read(&Self::database_path(path), |txn| {
            Self::inspect_transaction(&txn)
        })
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn inspect_transaction(txn: &redb::ReadTransaction) -> Result<StoppedRaftState> {
        let db_error = |err: redb::StorageError| RaftError::Storage(err.to_string());
        let open = |name| {
            txn.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(name))
                .map_err(|err| RaftError::Storage(err.to_string()))
        };
        let state = open(TREE_STATE)?;
        let entries = open(TREE_ENTRIES)?;
        let hard = state.get(KEY_HARD_STATE).map_err(db_error)?;
        let conf = state.get(KEY_CONF_STATE).map_err(db_error)?;
        let first = state.get(KEY_FIRST_INDEX).map_err(db_error)?;
        let first_index =
            reader_format::LogBoundary::decode(first.as_ref().map(|v| v.value()))?.index;
        let last = entries.last().map_err(db_error)?;
        Ok(StoppedRaftState {
            state: decode_raft_state(
                hard.as_ref().map(|v| v.value()),
                conf.as_ref().map(|v| v.value()),
            )?,
            first_index,
            last_index: last_entry_index(first_index, last.as_ref().map(|(key, _)| key.value()))?,
        })
    }

    /// The committed entries a stopped log retains, from the last one back,
    /// for as long as `visit` asks for the one before.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn visit_committed_back(
        txn: &redb::ReadTransaction,
        disk: &StoppedRaftState,
        mut visit: impl FnMut(&Entry) -> bool,
    ) -> Result<()> {
        let db_error = |err: redb::StorageError| RaftError::Storage(err.to_string());
        let last = disk.state.hard_state.commit.min(disk.last_index);
        if last < disk.first_index {
            return Ok(());
        }
        let entries = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TREE_ENTRIES))
            .map_err(|err| RaftError::Storage(err.to_string()))?;
        let range = entries
            .range::<&[u8]>(
                disk.first_index.to_be_bytes().as_slice()..=last.to_be_bytes().as_slice(),
            )
            .map_err(db_error)?;
        let mut index = last;
        for row in range.rev() {
            let (key, value) = row.map_err(db_error)?;
            if !visit(&entry_at(index, key.value(), value.value())?) {
                return Ok(());
            }
            index = index.wrapping_sub(1);
        }
        if index.wrapping_add(1) != disk.first_index {
            return Err(RaftError::Storage(format!(
                "missing retained log entry {index}"
            )));
        }
        Ok(())
    }

    /// Inherent wrapper around `<Self as raft::Storage>::initial_state`
    /// so callers that don't already have the trait in scope can read
    /// the persisted `(HardState, ConfState)` pair directly off the
    /// storage handle.  Used by `nexusd-cluster doctor` to audit a
    /// stopped daemon's per-zone state without spinning up the raft
    /// driver.
    pub fn initial_state_impl(&self) -> Result<raft::RaftState> {
        <Self as raft::Storage>::initial_state(self)
            .map_err(|e| RaftError::Storage(format!("initial_state: {e}")))
    }

    fn stored_snapshot(&self) -> Result<Option<Snapshot>> {
        self.state
            .get(KEY_SNAPSHOT)?
            .map(|bytes| {
                protobuf::Message::parse_from_bytes(&bytes)
                    .map_err(|e| RaftError::Serialization(format!("decode stored snapshot: {e}")))
            })
            .transpose()
    }

    pub(super) fn recovery_snapshot(&self) -> Result<Option<Snapshot>> {
        let image = self.stored_snapshot()?;
        let index = image.as_ref().map_or(0, |s| s.get_metadata().index);
        let boundary = self.first_index_impl()?.saturating_sub(1);
        if index < boundary {
            return Err(RaftError::InvalidState(format!(
                "snapshot index {index} precedes compacted log boundary {boundary}"
            )));
        }
        let commit = self.initial_state_impl()?.hard_state.commit;
        if index > commit {
            return Err(RaftError::InvalidState(format!(
                "snapshot index {index} exceeds durable commit {commit}"
            )));
        }
        let last = self.last_index_impl()?;
        if last == u64::MAX {
            return Err(RaftError::InvalidState(
                "retained log index is exhausted".into(),
            ));
        }
        if commit > last {
            return Err(RaftError::InvalidState(format!(
                "durable commit {commit} exceeds last retained index {last} after snapshot {index}"
            )));
        }
        Ok(image)
    }

    /// Get the first index in the log.
    pub fn first_index_impl(&self) -> Result<u64> {
        Ok(reader_format::LogBoundary::decode(self.state.get(KEY_FIRST_INDEX)?.as_deref())?.index)
    }

    /// Get the last index in the log.
    pub fn last_index_impl(&self) -> Result<u64> {
        let first = self.first_index_impl()?;
        let last = self.entries.last_key()?;
        last_entry_index(first, last.as_deref())
    }

    pub(super) fn membership_origin(&self) -> Result<Option<ConfState>> {
        self.state
            .get(KEY_MEMBERSHIP_ORIGIN)?
            .map(|data| {
                protobuf::Message::parse_from_bytes(&data)
                    .map_err(|e| RaftError::Serialization(e.to_string()))
            })
            .transpose()
    }

    pub(super) fn remember_membership_origin(&self, state: &ConfState) -> Result<()> {
        let data = protobuf::Message::write_to_bytes(state)
            .map_err(|e| RaftError::Serialization(e.to_string()))?;
        if let Err(existing) =
            self.state
                .compare_and_swap(KEY_MEMBERSHIP_ORIGIN, None, Some(&data))?
        {
            let previous =
                protobuf::Message::parse_from_bytes(existing.as_deref().unwrap_or_default())
                    .map_err(|error| RaftError::Serialization(error.to_string()))?;
            if !raft_proto::conf_state_eq(state, &previous) {
                return Err(RaftError::InvalidState(
                    "original voter configuration changed".into(),
                ));
            }
        }
        Ok(())
    }

    /// Read the persisted `ConfState` — the membership SSOT `initial_state`
    /// returns. Every applied `ConfChange` writes it, so at snapshot-create
    /// time (right after applying up to the applied index) it reflects the
    /// membership as of that index — exactly what a snapshot's
    /// `metadata.conf_state` must carry.
    pub fn conf_state(&self) -> Result<ConfState> {
        match self.state.get(KEY_CONF_STATE)? {
            Some(bytes) => protobuf::Message::parse_from_bytes(&bytes)
                .map_err(|e| RaftError::Serialization(e.to_string())),
            None => Ok(ConfState::default()),
        }
    }

    /// Apply a snapshot (receiver side — clears log and updates state).
    ///
    /// All five operations are performed in a **single redb WriteTransaction**
    /// so an abrupt termination (Ctrl+C, OOM kill, power loss, SIGKILL)
    /// cannot leave storage internally inconsistent:
    ///
    ///   1. Update `first_index` to `snapshot.metadata.index + 1`.
    ///   2. Save the snapshot bytes.
    ///   3. Save the snapshot's `ConfState`.
    ///   4. Clear the entries table.
    ///   5. Advance `HardState.commit` to at least `snapshot.metadata.index`
    ///      and `HardState.term` to at least `snapshot.metadata.term`.
    ///
    /// Step 5 is critical for the raft-rs protocol invariant that
    /// `hs.commit >= snapshot.metadata.index` after a snapshot install:
    /// a snapshot captures committed state by definition, so `commit`
    /// must not lag the snapshot index across a restart.  Without this
    /// atomic write, raft-rs panics on the next boot at
    /// `RaftLog::commit_to` with `hs.commit X is out of range [first, last]`.
    /// The Ready that carries the snapshot writes its own hard state in a
    /// later transaction; this one leaves the store openable at every point
    /// between the two.
    ///
    /// `HardState.vote` is preserved verbatim — a snapshot carries no
    /// vote information.
    pub fn apply_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        let meta = snapshot.get_metadata();

        // Serialize before opening the transaction
        let snapshot_bytes = protobuf::Message::write_to_bytes(snapshot)
            .map_err(|e| RaftError::Serialization(e.to_string()))?;
        let conf_state_bytes = protobuf::Message::write_to_bytes(meta.get_conf_state())
            .map_err(|e| RaftError::Serialization(e.to_string()))?;
        let new_first = meta.index + 1;

        // Single atomic transaction across both tables
        let db = self.state.raw_db();
        let state_def = redb::TableDefinition::<&[u8], &[u8]>::new(self.state.name());
        let entries_def = redb::TableDefinition::<&[u8], &[u8]>::new(self.entries.name());

        let write_txn = db
            .begin_write()
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        {
            // Update first_index and save snapshot + conf state
            let mut state_table = write_txn
                .open_table(state_def)
                .map_err(|e| RaftError::Storage(e.to_string()))?;
            let first_bytes = self.first_index_bytes(
                state_table
                    .get(KEY_FIRST_INDEX)
                    .map_err(|e| RaftError::Storage(e.to_string()))?
                    .as_ref()
                    .map(|value| value.value()),
                new_first,
            )?;
            state_table
                .insert(KEY_FIRST_INDEX, first_bytes.as_slice())
                .map_err(|e| RaftError::Storage(e.to_string()))?;
            state_table
                .insert(KEY_SNAPSHOT, snapshot_bytes.as_slice())
                .map_err(|e| RaftError::Storage(e.to_string()))?;
            state_table
                .insert(KEY_CONF_STATE, conf_state_bytes.as_slice())
                .map_err(|e| RaftError::Storage(e.to_string()))?;

            // Read current HardState (within this same txn so we see the
            // most recently committed value, not a stale snapshot from
            // before the txn opened), advance term + commit to at least
            // the snapshot's, and write back atomically.
            let mut hs: HardState = match state_table
                .get(KEY_HARD_STATE)
                .map_err(|e| RaftError::Storage(e.to_string()))?
            {
                Some(bytes) => protobuf::Message::parse_from_bytes(bytes.value())
                    .map_err(|e| RaftError::Serialization(e.to_string()))?,
                None => HardState::default(),
            };
            if hs.commit < meta.index {
                hs.commit = meta.index;
            }
            if hs.term < meta.term {
                hs.term = meta.term;
            }
            let hs_bytes = protobuf::Message::write_to_bytes(&hs)
                .map_err(|e| RaftError::Serialization(e.to_string()))?;
            state_table
                .insert(KEY_HARD_STATE, hs_bytes.as_slice())
                .map_err(|e| RaftError::Storage(e.to_string()))?;

            // Clear old entries: delete and recreate the entries table
            drop(state_table);
            write_txn
                .delete_table(entries_def)
                .map_err(|e| RaftError::Storage(e.to_string()))?;
            write_txn
                .open_table(entries_def)
                .map_err(|e| RaftError::Storage(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| RaftError::Storage(e.to_string()))?;

        Ok(())
    }

    /// Flush all data to disk.
    pub fn flush(&self) -> Result<()> {
        self.store.flush()?;
        Ok(())
    }

    /// Visit one contiguous inclusive log range with one read transaction.
    pub(super) fn visit_entries(
        &self,
        first: u64,
        last: u64,
        mut visit: impl FnMut(&Entry) -> Result<()>,
    ) -> Result<()> {
        if first > last {
            return Ok(());
        }
        let txn = self
            .entries
            .raw_db()
            .begin_read()
            .map_err(crate::storage::StorageError::from)?;
        let table = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TREE_ENTRIES))
            .map_err(crate::storage::StorageError::from)?;
        let range = table
            .range::<&[u8]>(first.to_be_bytes().as_slice()..=last.to_be_bytes().as_slice())
            .map_err(crate::storage::StorageError::from)?;
        let end = last
            .checked_add(1)
            .ok_or_else(|| RaftError::InvalidState("retained log index is exhausted".into()))?;
        let mut next = first;
        for row in range {
            let (key, value) = row.map_err(crate::storage::StorageError::from)?;
            visit(&entry_at(next, key.value(), value.value())?)?;
            next += 1;
        }
        if next != end {
            return Err(RaftError::Storage(format!(
                "missing retained log entry {next}"
            )));
        }
        Ok(())
    }

    pub(super) fn get_entry(&self, index: u64) -> Result<Option<Entry>> {
        match self.entries.get(&index.to_be_bytes())? {
            Some(bytes) => {
                let entry: Entry = protobuf::Message::parse_from_bytes(&bytes)
                    .map_err(|e| RaftError::Serialization(e.to_string()))?;
                Ok(Some(entry))
            }
            None => Ok(None),
        }
    }
}

mod append;
mod reader_format;
pub use append::LogWrite;

impl Storage for RaftStorage {
    fn initial_state(&self) -> raft::Result<RaftState> {
        let hard = self.state.get(KEY_HARD_STATE).map_err(to_raft_error)?;
        let conf = self.state.get(KEY_CONF_STATE).map_err(to_raft_error)?;
        decode_raft_state(hard.as_deref(), conf.as_deref()).map_err(to_raft_error)
    }

    fn entries(
        &self,
        low: u64,
        high: u64,
        max_size: impl Into<Option<u64>>,
        _context: raft::GetEntriesContext,
    ) -> raft::Result<Vec<Entry>> {
        let first = self.first_index_impl().map_err(to_raft_error)?;
        let last = self.last_index_impl().map_err(to_raft_error)?;

        if low < first {
            return Err(RaftCoreError::Store(RaftStorageError::Compacted));
        }

        if high > last + 1 {
            return Err(RaftCoreError::Store(RaftStorageError::Unavailable));
        }

        let max_size = max_size.into().unwrap_or(u64::MAX);
        let mut entries = Vec::new();
        let mut size: u64 = 0;

        for idx in low..high {
            if let Some(entry) = self.get_entry(idx).map_err(to_raft_error)? {
                let entry_size = protobuf::Message::compute_size(&entry) as u64;

                // Always include at least one entry
                if !entries.is_empty() && size + entry_size > max_size {
                    break;
                }

                size += entry_size;
                entries.push(entry);
            } else {
                return Err(RaftCoreError::Store(RaftStorageError::Unavailable));
            }
        }

        Ok(entries)
    }

    fn term(&self, idx: u64) -> raft::Result<u64> {
        let first = self.first_index_impl().map_err(to_raft_error)?;

        if idx < first {
            // The entry just before the log: its term is kept by `compact`.
            if idx + 1 == first {
                if let Some(record) = self
                    .state
                    .get(KEY_LOG_BOUNDARY_TERM)
                    .map_err(to_raft_error)?
                {
                    if let Ok(record) = <[u8; 16]>::try_from(record.as_slice()) {
                        let index = u64::from_be_bytes(record[..8].try_into().expect("8 bytes"));
                        if index == idx {
                            return Ok(u64::from_be_bytes(
                                record[8..].try_into().expect("8 bytes"),
                            ));
                        }
                    }
                }
            }
            // Check if it matches snapshot
            if let Ok(snap) = self.snapshot(0, 0) {
                if snap.get_metadata().index == idx {
                    return Ok(snap.get_metadata().term);
                }
            }
            return Err(RaftCoreError::Store(RaftStorageError::Compacted));
        }

        match self
            .entries
            .read(&idx.to_be_bytes(), entry_term)
            .map_err(to_raft_error)?
        {
            Some(term) => term.map_err(to_raft_error),
            None => Err(RaftCoreError::Store(RaftStorageError::Unavailable)),
        }
    }

    fn first_index(&self) -> raft::Result<u64> {
        self.first_index_impl().map_err(to_raft_error)
    }

    fn last_index(&self) -> raft::Result<u64> {
        self.last_index_impl().map_err(to_raft_error)
    }

    fn snapshot(&self, request_index: u64, _to: u64) -> raft::Result<Snapshot> {
        match self.stored_snapshot().map_err(to_raft_error)? {
            Some(snapshot) => {
                // raft-rs contract: the returned snapshot MUST cover at least
                // `request_index` (the leader is catching a follower up to it).
                // A stored snapshot that under-covers is not usable yet — report
                // it temporarily unavailable so raft-rs retries after we've
                // snapshotted far enough, rather than shipping a snapshot that
                // leaves the follower short. Before P2 nothing stored a snapshot,
                // so this path never fired; once the ready loop snapshots+compacts
                // it is the leader's catch-up path for a lagging / joining peer.
                if snapshot.get_metadata().index < request_index {
                    return Err(RaftCoreError::Store(
                        RaftStorageError::SnapshotTemporarilyUnavailable,
                    ));
                }
                Ok(snapshot)
            }
            // No snapshot stored yet: an empty (index 0) snapshot satisfies only a
            // request for index 0 (e.g. `term`'s `snapshot(0, 0)` probe); a higher
            // request is temporarily unavailable.
            None => {
                if request_index == 0 {
                    Ok(Snapshot::default())
                } else {
                    Err(RaftCoreError::Store(
                        RaftStorageError::SnapshotTemporarilyUnavailable,
                    ))
                }
            }
        }
    }
}

/// Convert our error to raft error.
fn to_raft_error(e: impl std::error::Error + Send + Sync + 'static) -> RaftCoreError {
    RaftCoreError::Store(RaftStorageError::Other(Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn create_test_storage() -> (RaftStorage, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        (storage, dir)
    }

    #[test]
    fn founding_namespace_metadata_is_staged_once_and_committed_by_election() {
        use crate::raft::Command;
        let (store, directory) = create_test_storage();
        let root = |image: &[u8]| Some(("/".to_owned(), image.to_vec()));
        let volume = VolumeIdentity::Identified([17; 16]);
        store
            .bootstrap_empty_store(41, Some(volume), root(b"original"))
            .unwrap();
        drop(store);
        let store = RaftStorage::open(directory.path()).unwrap();
        store
            .bootstrap_empty_store(42, None, root(b"replacement"))
            .unwrap();
        let state = store.initial_state().unwrap();
        assert_eq!(state.hard_state.commit, 1);
        assert_eq!(state.conf_state.voters, [41]);
        assert_eq!(store.last_index().unwrap(), 3);
        let entry = store.get_entry(3).unwrap().unwrap();
        assert!(matches!(Command::from_log_data(&entry.data).unwrap().1,
            Command::SetMetadata { key, value } if key == "/" && value == b"original"));
        assert_eq!(store.member_reader_mask().unwrap(), 0);
    }

    #[test]
    fn only_a_fresh_founder_can_stage_a_mount_identity_before_election() {
        use crate::raft::{mount_references::Operation, Command};
        let (store, directory) = create_test_storage();
        let original = [13; 16];
        store
            .bootstrap_empty_store(41, Some(VolumeIdentity::MountTarget(original)), None)
            .unwrap();
        drop(store);

        let store = RaftStorage::open(directory.path()).unwrap();
        store
            .bootstrap_empty_store(42, Some(VolumeIdentity::MountTarget([27; 16])), None)
            .unwrap();
        let state = store.initial_state().unwrap();
        assert_eq!(state.hard_state.commit, 1);
        assert_eq!(state.conf_state.voters, vec![41]);
        assert_eq!(store.last_index().unwrap(), 2);
        assert!(store.mount_reference_reader_required().unwrap());
        let entry = store.get_entry(2).unwrap().unwrap();
        assert_eq!((entry.term, entry.index), (1, 2));
        assert!(matches!(Command::from_log_data(&entry.data).unwrap().1,
            Command::MountReference(Operation::Found { target }) if target == original));

        let (legacy, _directory) = create_test_storage();
        legacy.bootstrap_empty_store(41, None, None).unwrap();
        legacy
            .bootstrap_empty_store(41, Some(VolumeIdentity::MountTarget(original)), None)
            .unwrap();
        assert_eq!(legacy.last_index().unwrap(), 1);
        assert!(!legacy.mount_reference_reader_required().unwrap());
    }

    #[test]
    fn test_initial_state() {
        let (storage, _dir) = create_test_storage();

        let state = storage.initial_state().unwrap();
        assert_eq!(state.hard_state, HardState::default());
        assert_eq!(state.conf_state, ConfState::default());
    }

    #[test]
    fn test_first_last_index_empty() {
        let (storage, _dir) = create_test_storage();

        assert_eq!(storage.first_index().unwrap(), 1);
        assert_eq!(storage.last_index().unwrap(), 0);
    }

    #[test]
    fn test_append_and_retrieve() {
        let (storage, _dir) = create_test_storage();

        // Create entries
        let mut entries = vec![];
        for i in 1..=5 {
            let entry = Entry {
                index: i,
                term: 1,
                data: format!("data-{}", i).into_bytes().into(),
                ..Default::default()
            };
            entries.push(entry);
        }

        // Append
        storage.write(LogWrite::entries(&entries)).unwrap();

        // Check indices
        assert_eq!(storage.first_index().unwrap(), 1);
        assert_eq!(storage.last_index().unwrap(), 5);

        // Retrieve entries
        let retrieved = storage
            .entries(1, 6, None, raft::GetEntriesContext::empty(false))
            .unwrap();
        assert_eq!(retrieved.len(), 5);
        assert_eq!(retrieved[0].index, 1);
        assert_eq!(retrieved[4].index, 5);
    }

    #[cfg(all(feature = "grpc", has_protos))]
    #[test]
    fn committed_entries_are_visited_from_the_last_back_and_a_gap_is_an_error() {
        let log = || {
            let (storage, dir) = create_test_storage();
            let entries: Vec<_> = (1..=5)
                .map(|index| Entry {
                    index,
                    term: 1,
                    ..Default::default()
                })
                .collect();
            storage.write(LogWrite::entries(&entries)).unwrap();
            let hard = HardState {
                term: 1,
                commit: 4,
                ..Default::default()
            };
            storage.write(LogWrite::hard_state(&hard)).unwrap();
            (storage, dir)
        };
        // The indices visited when the visitor asks on down to `until`.
        let visited = |storage: &RaftStorage, until: u64| {
            let txn = storage.state.raw_db().begin_read().unwrap();
            let disk = RaftStorage::inspect_transaction(&txn).unwrap();
            let mut seen = Vec::new();
            RaftStorage::visit_committed_back(&txn, &disk, |entry| {
                seen.push(entry.index);
                entry.index > until
            })
            .map(|()| seen)
        };
        let remove = |storage: &RaftStorage, index: u64| {
            let txn = storage.state.raw_db().begin_write().unwrap();
            txn.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TREE_ENTRIES))
                .unwrap()
                .remove(index.to_be_bytes().as_slice())
                .unwrap();
            txn.commit().unwrap();
        };

        let (storage, _dir) = log();
        assert_eq!(visited(&storage, 3).unwrap(), [4, 3]);
        assert_eq!(visited(&storage, 0).unwrap(), [4, 3, 2, 1]);
        remove(&storage, 3);
        assert_eq!(visited(&storage, 4).unwrap(), [4]);
        let error = visited(&storage, 0).unwrap_err().to_string();
        assert!(error.contains("noncontiguous retained log at 3"), "{error}");
        remove(&storage, 2);
        remove(&storage, 1);
        let error = visited(&storage, 0).unwrap_err().to_string();
        assert!(error.contains("missing retained log entry 3"), "{error}");

        // A log compacted through its commit retains no committed entry.
        let (storage, _dir) = log();
        storage.compact(&make_snapshot(5, 1, &[1]), 6).unwrap();
        assert!(visited(&storage, 0).unwrap().is_empty());
    }

    fn encoded(entry: &Entry) -> Vec<u8> {
        protobuf::Message::write_to_bytes(entry).unwrap()
    }

    #[test]
    fn a_term_is_the_one_the_decoded_entry_carries() {
        use raft::eraftpb::EntryType;
        for entry_type in [
            EntryType::EntryNormal,
            EntryType::EntryConfChange,
            EntryType::EntryConfChangeV2,
        ] {
            for term in [0, 1, 300, u64::MAX] {
                for index in [0, 7] {
                    for data in [0, 3, 70_000] {
                        for context in [0, 5] {
                            for sync_log in [false, true] {
                                let entry = Entry {
                                    entry_type,
                                    term,
                                    index,
                                    data: vec![0xff; data].into(),
                                    context: vec![0x10; context].into(),
                                    sync_log,
                                    ..Default::default()
                                };
                                let bytes = encoded(&entry);
                                let decoded: Entry =
                                    protobuf::Message::parse_from_bytes(&bytes).unwrap();
                                assert_eq!(decoded.term, term);
                                assert_eq!(entry_term(&bytes).unwrap(), term, "{entry:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_term_is_read_without_the_data_that_follows_it() {
        let entry = Entry {
            term: 9,
            index: 4,
            data: vec![7; 4096].into(),
            ..Default::default()
        };
        let bytes = encoded(&entry);
        // The tag and value of the term, with the rest of the entry cut off.
        assert_eq!(entry_term(&bytes[..2]).unwrap(), 9);
        // An encoding may carry its fields in any order.
        let mut data_first = vec![0x22, 3, b'a', b'b', b'c'];
        data_first.extend_from_slice(&[0x10, 9]);
        let decoded: Entry = protobuf::Message::parse_from_bytes(&data_first).unwrap();
        assert_eq!(decoded.term, 9);
        assert_eq!(&decoded.data[..], b"abc");
        assert_eq!(entry_term(&data_first).unwrap(), 9);
    }

    #[test]
    fn a_term_cut_short_is_an_error() {
        // The term's tag without its value, a field that ends early, and a
        // term that is not a varint.
        for bytes in [vec![0x10], vec![0x22, 3, b'a'], vec![0x12, 1, 9]] {
            assert!(<Entry as protobuf::Message>::parse_from_bytes(&bytes).is_err());
            assert!(
                matches!(entry_term(&bytes), Err(RaftError::Serialization(_))),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn the_store_answers_the_terms_of_its_entries() {
        let (storage, _dir) = create_test_storage();
        let entries: Vec<Entry> = [(1, 1), (2, 1), (3, 4), (4, 4), (5, 9)]
            .into_iter()
            .map(|(index, term)| Entry {
                index,
                term,
                data: vec![index as u8; 100_000].into(),
                ..Default::default()
            })
            .collect();
        storage.write(LogWrite::entries(&entries)).unwrap();
        for entry in &entries {
            assert_eq!(storage.term(entry.index).unwrap(), entry.term);
        }
        assert_eq!(storage.last_index().unwrap(), 5);
        assert_eq!(
            storage.term(6),
            Err(RaftCoreError::Store(RaftStorageError::Unavailable))
        );
    }

    #[test]
    fn test_hard_state() {
        let (storage, _dir) = create_test_storage();

        let hs = HardState {
            term: 5,
            vote: 2,
            commit: 10,
            ..Default::default()
        };

        storage.write(LogWrite::hard_state(&hs)).unwrap();

        let state = storage.initial_state().unwrap();
        assert_eq!(state.hard_state.term, 5);
        assert_eq!(state.hard_state.vote, 2);
        assert_eq!(state.hard_state.commit, 10);
    }

    #[test]
    fn test_compact() {
        let (storage, _dir) = create_test_storage();

        // Append entries
        let mut entries = vec![];
        for i in 1..=10 {
            let entry = Entry {
                index: i,
                term: 1,
                ..Default::default()
            };
            entries.push(entry);
        }
        storage.write(LogWrite::entries(&entries)).unwrap();

        // Compact up to index 5
        storage.compact(&make_snapshot(4, 1, &[1]), 5).unwrap();

        // First index should now be 5
        assert_eq!(storage.first_index().unwrap(), 5);

        // Entries 1-4 should be compacted
        let result = storage.entries(1, 5, None, raft::GetEntriesContext::empty(false));
        assert!(matches!(
            result,
            Err(RaftCoreError::Store(RaftStorageError::Compacted))
        ));

        // Entries 5-10 should still be available
        let entries = storage
            .entries(5, 11, None, raft::GetEntriesContext::empty(false))
            .unwrap();
        assert_eq!(entries.len(), 6);
    }

    // ---------------------------------------------------------------
    // P2: snapshot() contract + snapshot-then-compact log bounding
    // ---------------------------------------------------------------

    /// `Storage::snapshot(request_index, _)` must return the stored snapshot
    /// only when it covers `request_index`, else `SnapshotTemporarilyUnavailable`
    /// — so the leader never ships an under-covering snapshot to a lagging peer.
    #[test]
    fn snapshot_contract_honors_request_index() {
        let (storage, _dir) = create_test_storage();
        // Nothing stored: index-0 probe (used by `term`) → empty; higher → unavailable.
        assert_eq!(storage.snapshot(0, 0).unwrap().get_metadata().index, 0);
        assert!(matches!(
            storage.snapshot(5, 0),
            Err(RaftCoreError::Store(
                RaftStorageError::SnapshotTemporarilyUnavailable
            ))
        ));
        // Store a snapshot at index 10.
        storage
            .compact(&make_snapshot(10, 3, &[1, 2, 3]), 0)
            .unwrap();
        assert_eq!(storage.snapshot(0, 0).unwrap().get_metadata().index, 10);
        assert_eq!(storage.snapshot(10, 0).unwrap().get_metadata().index, 10);
        // Under-covered request → temporarily unavailable (raft-rs retries later).
        assert!(matches!(
            storage.snapshot(11, 0),
            Err(RaftCoreError::Store(
                RaftStorageError::SnapshotTemporarilyUnavailable
            ))
        ));
    }

    /// The exact P2 ready-loop sequence — snapshot at N, then `compact(N+1)` —
    /// bounds the log AND preserves `term(N)` via the snapshot, the invariant
    /// raft-rs needs (`term(first_index-1)`) to keep appending after compaction.
    #[test]
    fn snapshot_then_compact_bounds_log_and_preserves_boundary_term() {
        let (storage, _dir) = create_test_storage();
        let entries: Vec<Entry> = (1..=20)
            .map(|i| Entry {
                index: i,
                term: 4,
                ..Default::default()
            })
            .collect();
        storage.write(LogWrite::entries(&entries)).unwrap();

        storage.compact(&make_snapshot(15, 4, &[1]), 16).unwrap();

        // Log bounded: first advanced, pre-16 entries gone, 16..=20 kept.
        assert_eq!(storage.first_index().unwrap(), 16);
        assert_eq!(storage.last_index().unwrap(), 20);
        assert!(matches!(
            storage.entries(10, 16, None, raft::GetEntriesContext::empty(false)),
            Err(RaftCoreError::Store(RaftStorageError::Compacted))
        ));
        assert_eq!(
            storage
                .entries(16, 21, None, raft::GetEntriesContext::empty(false))
                .unwrap()
                .len(),
            5
        );
        // term(first-1) resolves via the snapshot even though the entry is gone.
        assert_eq!(storage.term(15).unwrap(), 4);
        // Anything older than the snapshot is genuinely compacted.
        assert!(matches!(
            storage.term(14),
            Err(RaftCoreError::Store(RaftStorageError::Compacted))
        ));
    }

    /// A compaction that keeps entries below the snapshot (a leader keeping a
    /// lagging peer's entries) still answers `term(first_index - 1)`. A
    /// boundary record that a later compaction did not refresh (an older
    /// binary's) is never consulted.
    #[test]
    fn compact_below_the_snapshot_keeps_the_boundary_term() {
        let (storage, _dir) = create_test_storage();
        let entries: Vec<Entry> = (1..=20)
            .map(|i| Entry {
                index: i,
                term: if i <= 12 { 3 } else { 4 },
                ..Default::default()
            })
            .collect();
        storage.write(LogWrite::entries(&entries)).unwrap();

        storage.compact(&make_snapshot(18, 4, &[1]), 13).unwrap();

        assert_eq!(storage.first_index().unwrap(), 13);
        assert_eq!(storage.last_index().unwrap(), 20);
        assert_eq!(
            storage.term(12).unwrap(),
            3,
            "the boundary keeps its own term"
        );
        assert_eq!(storage.term(18).unwrap(), 4);
        assert!(matches!(
            storage.term(11),
            Err(RaftCoreError::Store(RaftStorageError::Compacted))
        ));

        // An older binary's compaction moves first_index without the record.
        let boundary = storage.state.get(KEY_FIRST_INDEX).unwrap();
        let moved = storage.first_index_bytes(boundary.as_deref(), 16).unwrap();
        storage.state.set(KEY_FIRST_INDEX, &moved).unwrap();
        assert!(
            matches!(
                storage.term(15),
                Err(RaftCoreError::Store(RaftStorageError::Compacted))
            ),
            "a stale boundary record is not consulted"
        );
    }

    /// `conf_state()` round-trips the persisted membership.
    #[test]
    fn conf_state_getter_roundtrips() {
        let (storage, _dir) = create_test_storage();
        assert_eq!(storage.conf_state().unwrap(), ConfState::default());
        let cs = ConfState {
            voters: vec![1, 2, 3],
            learners: vec![4],
            ..Default::default()
        };
        storage.write(LogWrite::conf_state(&cs)).unwrap();
        assert_eq!(storage.conf_state().unwrap(), cs);
    }

    // ---------------------------------------------------------------
    // Snapshot apply tests
    // ---------------------------------------------------------------

    fn make_snapshot(index: u64, term: u64, voters: &[u64]) -> Snapshot {
        let mut snap = Snapshot::default();
        let meta = snap.mut_metadata();
        meta.index = index;
        meta.term = term;
        let cs = meta.mut_conf_state();
        cs.voters = voters.to_vec();
        snap.data = format!("snapshot-at-{}", index).into_bytes().into();
        snap
    }

    #[test]
    fn test_apply_snapshot_basic() {
        let (storage, _dir) = create_test_storage();

        let snap = make_snapshot(10, 2, &[1, 2, 3]);
        storage.apply_snapshot(&snap).unwrap();

        // Verify first_index updated
        assert_eq!(storage.first_index().unwrap(), 11);

        // Verify snapshot is readable
        let stored = storage.snapshot(0, 0).unwrap();
        assert_eq!(stored.get_metadata().index, 10);
        assert_eq!(stored.get_metadata().term, 2);

        // Verify conf state updated
        let state = storage.initial_state().unwrap();
        assert_eq!(state.conf_state.voters, vec![1, 2, 3]);
    }

    #[test]
    fn test_apply_snapshot_clears_existing_entries() {
        let (storage, _dir) = create_test_storage();

        // Append some entries first
        let mut entries = vec![];
        for i in 1..=5 {
            let entry = Entry {
                index: i,
                term: 1,
                data: format!("data-{}", i).into_bytes().into(),
                ..Default::default()
            };
            entries.push(entry);
        }
        storage.write(LogWrite::entries(&entries)).unwrap();
        assert_eq!(storage.last_index().unwrap(), 5);

        // Apply snapshot at index 10 — should clear all entries
        let snap = make_snapshot(10, 2, &[1, 2]);
        storage.apply_snapshot(&snap).unwrap();

        // Old entries should be gone (first_index = 11, last_index = 10 i.e. empty)
        assert_eq!(storage.first_index().unwrap(), 11);
        let result = storage.entries(1, 6, None, raft::GetEntriesContext::empty(false));
        assert!(result.is_err());
    }

    #[test]
    fn test_apply_snapshot_overwrites_previous_snapshot() {
        let (storage, _dir) = create_test_storage();

        // Apply first snapshot
        let snap1 = make_snapshot(5, 1, &[1, 2]);
        storage.apply_snapshot(&snap1).unwrap();
        assert_eq!(storage.first_index().unwrap(), 6);

        // Apply second snapshot at higher index
        let snap2 = make_snapshot(15, 3, &[1, 2, 3, 4]);
        storage.apply_snapshot(&snap2).unwrap();

        // Verify second snapshot overwrites first
        assert_eq!(storage.first_index().unwrap(), 16);
        let stored = storage.snapshot(0, 0).unwrap();
        assert_eq!(stored.get_metadata().index, 15);
        assert_eq!(stored.get_metadata().term, 3);
        let state = storage.initial_state().unwrap();
        assert_eq!(state.conf_state.voters, vec![1, 2, 3, 4]);
    }

    // ---------------------------------------------------------------
    // commit_to safety on empty follower storage (pre-flight for the
    // hostname-deterministic-id contract).
    //
    // Pinned contract: after a wipe-rejoin where the follower keeps its
    // OLD hostname-derived id, the leader's first heartbeat lands with
    // `m.commit = min(pr.matched_for_old_id, leader.committed)`.  raft-rs
    // 0.7's `Raft::handle_heartbeat` routes this directly into
    // `RaftLog::commit_to(m.commit)` *without* clamping to the follower's
    // `last_index`.  When the follower is freshly wiped (last_index=0)
    // and `m.commit > 0`, the function `fatal!`s with
    // "to_commit X out of range [last_index 0]" — the exact panic the
    // original `ReplaceVoterByHostname` rotation existed to avoid.
    //
    // This test is the empirical contract pin: if a future raft-rs bump
    // adds clamping, we can simplify the bootstrap path; until then the
    // wipe-rejoin path must continue to either rotate ids OR ensure the
    // leader's progress for the rejoining node has been reset to 0
    // before the first heartbeat reaches the wiped follower.
    // ---------------------------------------------------------------
    #[test]
    fn test_handle_heartbeat_on_empty_follower_with_stale_commit_panics() {
        use raft::eraftpb::{ConfState, Message, MessageType};
        use raft::{Config, RawNode};
        use slog::{o, Logger};

        let (storage, _dir) = create_test_storage();

        // Bootstrap a 2-voter ConfState — the wiped follower's storage
        // would carry this from `create_zone`'s NEXUS_PEERS-derived
        // bootstrap.
        let cs = ConfState {
            voters: vec![1, 2],
            ..Default::default()
        };
        storage.write(LogWrite::conf_state(&cs)).unwrap();

        let cfg = Config {
            id: 1,
            election_tick: 10,
            heartbeat_tick: 3,
            max_size_per_msg: 1024,
            max_inflight_msgs: 256,
            ..Default::default()
        };

        let logger = Logger::root(slog::Discard, o!());
        let mut node = RawNode::new(&cfg, storage, &logger).unwrap();

        // Stale heartbeat: leader at term 5 thinks follower has matched
        // up to index 100, sends `m.commit = 100` to a fresh follower
        // whose `last_index = 0`.
        let mut msg = Message::default();
        msg.set_msg_type(MessageType::MsgHeartbeat);
        msg.from = 2;
        msg.to = 1;
        msg.term = 5;
        msg.commit = 100;

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = node.step(msg);
        }));

        // Pin: if this assertion ever flips (raft-rs starts clamping),
        // delete this test AND simplify the bootstrap path — the wipe-
        // rejoin scenario becomes safe under hostname-deterministic ids
        // without rotation.
        assert!(
            outcome.is_err(),
            "raft-rs commit_to no longer panics on stale heartbeat against empty \
             follower; bootstrap simplification can drop the heartbeat-pre-empt \
             workaround.  Re-evaluate the static-bootstrap contract.",
        );
    }

    #[test]
    fn test_apply_snapshot_persists_across_reopen() {
        let dir = TempDir::new().unwrap();

        // Apply snapshot and drop storage.  Note: the `RaftStorage`
        // drop *does not* call `flush()` — that mirrors the production
        // abrupt-termination path (Ctrl+C / OOM kill / power loss /
        // SIGKILL).  Any invariant we rely on must therefore survive
        // a redb commit alone, without depending on a clean shutdown.
        {
            let storage = RaftStorage::open(dir.path()).unwrap();
            let snap = make_snapshot(20, 5, &[1, 2, 3]);
            storage.apply_snapshot(&snap).unwrap();
        }

        // Reopen and verify all fields persisted atomically — including
        // the raft-rs protocol invariant `hs.commit >= snapshot.index`,
        // which `apply_snapshot` now enforces inside the same redb
        // WriteTransaction.  Pre-fix, the driver's `set_hard_state`
        // ran in a *separate* txn, so an abrupt kill between the two
        // commits stranded storage with an advanced snapshot index
        // but a stale HardState, panicking raft-rs at next boot
        // with `hs.commit X is out of range [first, last]`.
        {
            let storage = RaftStorage::open(dir.path()).unwrap();
            assert_eq!(storage.first_index().unwrap(), 21);

            let stored = storage.snapshot(0, 0).unwrap();
            assert_eq!(stored.get_metadata().index, 20);
            assert_eq!(stored.get_metadata().term, 5);

            let state = storage.initial_state().unwrap();
            assert_eq!(state.conf_state.voters, vec![1, 2, 3]);

            // The crash-safety invariant: HardState must already
            // reflect the snapshot's `commit` / `term` at this point,
            // before the driver gets a chance to run its own
            // `set_hard_state`.  raft-rs's `RaftLog::commit_to` fatals
            // when this invariant is violated.
            assert!(
                state.hard_state.commit >= 20,
                "hs.commit ({}) must be >= snapshot.index (20) after apply_snapshot",
                state.hard_state.commit,
            );
            assert!(
                state.hard_state.term >= 5,
                "hs.term ({}) must be >= snapshot.term (5) after apply_snapshot",
                state.hard_state.term,
            );
        }
    }

    #[test]
    fn test_store_snapshot_persists_hardstate_advance_across_reopen() {
        // Sender-side companion to `test_apply_snapshot_persists_across_reopen`.
        //
        // Pins the raft protocol invariant that `HardState.commit >=
        // snapshot.metadata.index` holds **even when the leader writes
        // its own snapshot** via `store_snapshot` (post-AddNode catch-
        // up snapshot for a new follower) — not just when receiving
        // one via `apply_snapshot`.
        //
        // Pre-F8 (PR following #4215), `store_snapshot` wrote only
        // `KEY_SNAPSHOT` and left `HardState` to the driver's separate
        // `set_hard_state` in the same Ready iteration.  An abrupt
        // termination between the two writes stranded storage with a
        // persisted snapshot at index N but a `HardState.commit < N`,
        // panicking raft-rs at next boot.  Surfaced today as Win's
        // `sharedzone` reopen failing with `hs.commit 0 is out of
        // range [5, 6]` after the leader had stored an index-6 snapshot
        // for the newly joined Learner.
        //
        // Test drops `RaftStorage` without `flush()` to mirror the
        // abrupt-termination path — any invariant we rely on must
        // survive the redb commit alone.
        let dir = TempDir::new().unwrap();
        {
            let storage = RaftStorage::open(dir.path()).unwrap();
            // Seed log entries so the leader-style store_snapshot scenario
            // is realistic: log [1..=6] with snapshot at index=6 term=2.
            let entries: Vec<Entry> = (1..=6)
                .map(|i| Entry {
                    index: i,
                    term: 2,
                    ..Default::default()
                })
                .collect();
            storage.write(LogWrite::entries(&entries)).unwrap();
            let snap = make_snapshot(6, 2, &[100]);
            storage.compact(&snap, 0).unwrap();
        }

        {
            let storage = RaftStorage::open(dir.path()).unwrap();
            let stored = storage.snapshot(0, 0).unwrap();
            assert_eq!(stored.get_metadata().index, 6);
            assert_eq!(stored.get_metadata().term, 2);

            // The crash-safety invariant — without this, the next
            // raft-rs init would panic at RaftLog::commit_to.
            let state = storage.initial_state().unwrap();
            assert!(
                state.hard_state.commit >= 6,
                "hs.commit ({}) must be >= store_snapshot index (6) — F8 invariant",
                state.hard_state.commit,
            );
            assert!(
                state.hard_state.term >= 2,
                "hs.term ({}) must be >= store_snapshot term (2) — F8 invariant",
                state.hard_state.term,
            );
        }
    }
}
