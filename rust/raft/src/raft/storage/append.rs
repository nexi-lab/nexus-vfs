//! Each write of the log store is one transaction: what a round owes it, and a
//! compaction with the snapshot that covers it.

use super::*;

fn storage_error(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("write Raft log store: {error}"))
}

fn encode(message: &impl protobuf::Message) -> Result<Vec<u8>> {
    message
        .write_to_bytes()
        .map_err(|error| RaftError::Serialization(error.to_string()))
}

fn decode_index(bytes: &[u8]) -> Result<u64> {
    bytes
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| storage_error("invalid stored index"))
}

/// What a round writes to the log store at one of its steps: entries that
/// replace the log from their first index on, the hard state, the
/// configuration state. Any subset.
#[derive(Clone, Copy, Default)]
pub struct LogWrite<'a> {
    pub entries: &'a [Entry],
    pub hard_state: Option<&'a HardState>,
    pub conf_state: Option<&'a ConfState>,
}

impl<'a> LogWrite<'a> {
    pub fn entries(entries: &'a [Entry]) -> Self {
        Self {
            entries,
            ..Default::default()
        }
    }

    pub fn hard_state(hard_state: &'a HardState) -> Self {
        Self {
            hard_state: Some(hard_state),
            ..Default::default()
        }
    }

    pub fn conf_state(conf_state: &'a ConfState) -> Self {
        Self {
            conf_state: Some(conf_state),
            ..Default::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.hard_state.is_none() && self.conf_state.is_none()
    }
}

impl RaftStorage {
    /// Publish the founding voter, indexed entry and durable commit together.
    /// Any existing Raft history or explicitly configured seed owns this store.
    pub(in crate::raft) fn bootstrap_empty_store(
        &self,
        id: u64,
        volume: Option<VolumeIdentity>,
        initial_metadata: Option<(String, Vec<u8>)>,
    ) -> Result<()> {
        use protobuf::Message as _;
        use raft::eraftpb::{ConfChange, ConfChangeType, EntryType};
        let txn = self.state.raw_db().begin_write().map_err(storage_error)?;
        {
            let mut state = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TREE_STATE))
                .map_err(storage_error)?;
            let mut entries = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TREE_ENTRIES))
                .map_err(storage_error)?;
            let boundary = state.get(KEY_FIRST_INDEX).map_err(storage_error)?;
            if reader_format::LogBoundary::decode(boundary.as_ref().map(|v| v.value()))?.index != 1
                || entries.first().map_err(storage_error)?.is_some()
            {
                return Ok(());
            }
            drop(boundary);
            for key in [
                KEY_HARD_STATE,
                KEY_CONF_STATE,
                KEY_SNAPSHOT,
                KEY_MEMBERSHIP_ORIGIN,
            ] {
                if state.get(key).map_err(storage_error)?.is_some() {
                    return Ok(());
                }
            }
            let membership = ConfState {
                voters: vec![id],
                ..Default::default()
            };
            let change = ConfChange {
                node_id: id,
                change_type: ConfChangeType::AddNode,
                ..Default::default()
            };
            let entry = Entry {
                index: 1,
                term: 1,
                entry_type: EntryType::EntryConfChange,
                data: change.write_to_bytes().map_err(storage_error)?.into(),
                ..Default::default()
            };
            let hard = HardState {
                term: 1,
                commit: 1,
                ..Default::default()
            };
            entries
                .insert(
                    1u64.to_be_bytes().as_slice(),
                    entry.write_to_bytes().map_err(storage_error)?.as_slice(),
                )
                .map_err(storage_error)?;
            // The first elected leader commits these initial rows through its current-term entry.
            // A physical volume identity, if any, occupies index two.
            let identity = volume.map(|volume| match volume {
                VolumeIdentity::Identified(id) => {
                    crate::raft::state_machine::volume_identity::found(id)
                }
                VolumeIdentity::MountTarget(target) => crate::raft::Command::MountReference(
                    crate::raft::mount_references::Operation::Found { target },
                ),
            });
            let metadata = initial_metadata
                .map(|(key, value)| crate::raft::Command::SetMetadata { key, value });
            for (index, command) in (2u64..).zip(identity.into_iter().chain(metadata)) {
                let proposal = Entry {
                    index,
                    term: 1,
                    data: crate::raft::Command::frame_log_data(0, &bincode::serialize(&command)?)
                        .into(),
                    ..Default::default()
                };
                entries
                    .insert(
                        index.to_be_bytes().as_slice(),
                        proposal.write_to_bytes().map_err(storage_error)?.as_slice(),
                    )
                    .map_err(storage_error)?;
            }
            if matches!(volume, Some(VolumeIdentity::MountTarget(_))) {
                if !self.upgrade.is_allowed() {
                    return Err(RaftError::StorageUpgradeNotAllowed);
                }
                let boundary = reader_format::LogBoundary::decode(
                    state
                        .get(KEY_FIRST_INDEX)
                        .map_err(storage_error)?
                        .as_ref()
                        .map(|v| v.value()),
                )?
                .with_reader(crate::raft::MemberReader::MountReferences);
                state
                    .insert(KEY_FIRST_INDEX, boundary.as_slice())
                    .map_err(storage_error)?;
            }
            state
                .insert(
                    KEY_CONF_STATE,
                    membership
                        .write_to_bytes()
                        .map_err(storage_error)?
                        .as_slice(),
                )
                .map_err(storage_error)?;
            state
                .insert(
                    KEY_HARD_STATE,
                    hard.write_to_bytes().map_err(storage_error)?.as_slice(),
                )
                .map_err(storage_error)?;
        }
        txn.commit().map_err(storage_error)
    }

    /// Commit `write` in one transaction; an empty write commits nothing.
    ///
    /// Entries replace the log from their first index on. The committed
    /// prefix is the one named by the hard state stored before this write,
    /// and entries inside it must equal what the log already holds.
    pub fn write(&self, write: LogWrite<'_>) -> Result<()> {
        let LogWrite {
            entries,
            hard_state,
            conf_state,
        } = write;
        if write.is_empty() {
            return Ok(());
        }
        if entries
            .windows(2)
            .any(|pair| pair[0].index.checked_add(1) != Some(pair[1].index))
        {
            return Err(storage_error("entries must have contiguous indices"));
        }

        let txn = self.state.raw_db().begin_write().map_err(storage_error)?;
        {
            let mut state = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                    self.state.name(),
                ))
                .map_err(storage_error)?;
            if let (Some(head), Some(tail)) = (entries.first(), entries.last()) {
                let first = reader_format::LogBoundary::decode(
                    state
                        .get(KEY_FIRST_INDEX)
                        .map_err(storage_error)?
                        .as_ref()
                        .map(|value| value.value()),
                )?
                .index;
                if head.index < first {
                    return Err(storage_error("append would overwrite compacted entries"));
                }
                let committed = state
                    .get(KEY_HARD_STATE)
                    .map_err(storage_error)?
                    .map(|value| <HardState as protobuf::Message>::parse_from_bytes(value.value()))
                    .transpose()
                    .map_err(storage_error)?
                    .unwrap_or_default()
                    .commit;
                let mut table = txn
                    .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                        self.entries.name(),
                    ))
                    .map_err(storage_error)?;
                let last = table
                    .last()
                    .map_err(storage_error)?
                    .map(|(key, _)| decode_index(key.value()))
                    .transpose()?
                    .unwrap_or(first.saturating_sub(1));
                if head.index > last.saturating_add(1) {
                    return Err(storage_error("append would leave a gap"));
                }
                if tail.index < committed {
                    return Err(storage_error("append would truncate committed entries"));
                }
                for entry in entries.iter().take_while(|entry| entry.index <= committed) {
                    let existing = table
                        .get(entry.index.to_be_bytes().as_slice())
                        .map_err(storage_error)?
                        .ok_or_else(|| storage_error("committed entry is absent"))?;
                    let previous: Entry = protobuf::Message::parse_from_bytes(existing.value())
                        .map_err(storage_error)?;
                    if previous != *entry {
                        return Err(storage_error("append would replace a committed entry"));
                    }
                }

                // A shorter replacement must remove the old tail. Otherwise a
                // restart advertises entries the current leader already discarded.
                let start = head.index.to_be_bytes();
                table
                    .retain_in(start.as_slice().., |_, _| false)
                    .map_err(storage_error)?;
                for entry in entries {
                    let bytes = protobuf::Message::write_to_bytes(entry).map_err(storage_error)?;
                    table
                        .insert(entry.index.to_be_bytes().as_slice(), bytes.as_slice())
                        .map_err(storage_error)?;
                }
            }
            if let Some(hard_state) = hard_state {
                state
                    .insert(KEY_HARD_STATE, encode(hard_state)?.as_slice())
                    .map_err(storage_error)?;
            }
            if let Some(conf_state) = conf_state {
                state
                    .insert(KEY_CONF_STATE, encode(conf_state)?.as_slice())
                    .map_err(storage_error)?;
            }
        }
        txn.commit().map_err(storage_error)
    }

    /// Store `snapshot`, raise the hard state to cover it and start the log
    /// at `keep_from`, in one transaction. The term of the entry before
    /// `keep_from` stays answerable. A `keep_from` at or before the log's
    /// first index removes nothing.
    ///
    /// The hard state keeps its vote: a snapshot carries none.
    pub fn compact(&self, snapshot: &Snapshot, keep_from: u64) -> Result<()> {
        let meta = snapshot.get_metadata();
        let image = encode(snapshot)?;
        let failed =
            |error: &dyn std::fmt::Display| RaftError::Storage(format!("compact: {error}"));

        let txn = self.state.raw_db().begin_write().map_err(|e| failed(&e))?;
        {
            let mut state = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                    self.state.name(),
                ))
                .map_err(|e| failed(&e))?;
            state
                .insert(KEY_SNAPSHOT, image.as_slice())
                .map_err(|e| failed(&e))?;

            // A snapshot is committed state: a hard state behind it would
            // make raft-rs refuse the store at the next start.
            let mut hard: HardState = state
                .get(KEY_HARD_STATE)
                .map_err(|e| failed(&e))?
                .map(|value| protobuf::Message::parse_from_bytes(value.value()))
                .transpose()
                .map_err(|e| failed(&e))?
                .unwrap_or_default();
            hard.commit = hard.commit.max(meta.index);
            hard.term = hard.term.max(meta.term);
            state
                .insert(KEY_HARD_STATE, encode(&hard)?.as_slice())
                .map_err(|e| failed(&e))?;

            let boundary = state
                .get(KEY_FIRST_INDEX)
                .map_err(|e| failed(&e))?
                .map(|value| value.value().to_vec());
            let first = reader_format::LogBoundary::decode(boundary.as_deref())?.index;
            if keep_from > first {
                let mut entries = txn
                    .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                        self.entries.name(),
                    ))
                    .map_err(|e| failed(&e))?;
                let before = keep_from - 1;
                let term = entries
                    .get(before.to_be_bytes().as_slice())
                    .map_err(|e| failed(&e))?
                    .map(|value| <Entry as protobuf::Message>::parse_from_bytes(value.value()))
                    .transpose()
                    .map_err(|e| failed(&e))?
                    .ok_or_else(|| failed(&format_args!("entry {before} is absent")))?
                    .term;
                let mut record = [0u8; 16];
                record[..8].copy_from_slice(&before.to_be_bytes());
                record[8..].copy_from_slice(&term.to_be_bytes());
                state
                    .insert(KEY_LOG_BOUNDARY_TERM, record.as_slice())
                    .map_err(|e| failed(&e))?;
                let (from, to) = (first.to_be_bytes(), keep_from.to_be_bytes());
                entries
                    .retain_in(from.as_slice()..to.as_slice(), |_, _| false)
                    .map_err(|e| failed(&e))?;
                state
                    .insert(
                        KEY_FIRST_INDEX,
                        self.first_index_bytes(boundary.as_deref(), keep_from)?
                            .as_slice(),
                    )
                    .map_err(|e| failed(&e))?;
            }
        }
        txn.commit().map_err(|e| failed(&e))
    }
}

#[cfg(test)]
mod tests;
