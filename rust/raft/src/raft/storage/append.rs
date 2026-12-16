//! Persistent log replacement uses the same transaction for removal and append.

use super::*;

fn storage_error(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("append Raft log: {error}"))
}

fn decode_index(bytes: &[u8]) -> Result<u64> {
    bytes
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| storage_error("invalid stored index"))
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

    pub(super) fn replace_suffix(&self, entries: &[Entry]) -> Result<()> {
        if entries.is_empty() {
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
            let state = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                    self.state.name(),
                ))
                .map_err(storage_error)?;
            let first_record = state.get(KEY_FIRST_INDEX).map_err(storage_error)?;
            let first = reader_format::LogBoundary::decode(
                first_record.as_ref().map(|value| value.value()),
            )?
            .index;
            if entries[0].index < first {
                return Err(storage_error("append would overwrite compacted entries"));
            }
            let hard_state: HardState = state
                .get(KEY_HARD_STATE)
                .map_err(storage_error)?
                .map(|value| protobuf::Message::parse_from_bytes(value.value()))
                .transpose()
                .map_err(storage_error)?
                .unwrap_or_default();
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
            if entries[0].index > last.saturating_add(1) {
                return Err(storage_error("append would leave a gap"));
            }
            let end = entries.last().expect("nonempty retained entries").index;
            if end < hard_state.commit {
                return Err(storage_error("append would truncate committed entries"));
            }
            for entry in entries
                .iter()
                .take_while(|entry| entry.index <= hard_state.commit)
            {
                let existing = table
                    .get(entry.index.to_be_bytes().as_slice())
                    .map_err(storage_error)?
                    .ok_or_else(|| storage_error("committed entry is absent"))?;
                let previous: Entry =
                    protobuf::Message::parse_from_bytes(existing.value()).map_err(storage_error)?;
                if previous != *entry {
                    return Err(storage_error("append would replace a committed entry"));
                }
            }

            // A shorter replacement must remove the old tail. Otherwise a
            // restart advertises entries the current leader already discarded.
            let start = entries[0].index.to_be_bytes();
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
        txn.commit().map_err(storage_error)
    }
}

#[cfg(test)]
mod tests;
