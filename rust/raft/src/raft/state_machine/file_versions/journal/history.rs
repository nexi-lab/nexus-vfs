//! Resolve journal images against their owning file state.
use super::super::{failed, Result, ZONE_PUBLICATION};
use super::{Entry, Id, JournalPosition, VersionImage, VersionSide, ENTRY_PREFIX};
use crate::raft::state_machine::file_format::FileActivation;
use redb::ReadableTable;

fn namespace_lineage(rows: &impl ReadableTable<&'static [u8], &'static [u8]>) -> Result<Id> {
    let row = rows
        .get(ZONE_PUBLICATION)
        .map_err(failed)?
        .ok_or_else(|| failed("file publication is inactive"))?;
    let activation: FileActivation = bincode::deserialize(row.value()).map_err(failed)?;
    Ok(activation.lineage)
}

pub(in crate::raft::state_machine::file_versions) fn recorded_image(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    participant: &Id,
    path: &str,
    position: &JournalPosition,
    side: VersionSide,
) -> Result<Option<VersionImage>> {
    let suffix = position
        .key
        .strip_prefix(ENTRY_PREFIX)
        .and_then(|key| key.strip_prefix(participant.as_slice()));
    if !suffix.is_some_and(|tail| matches!(tail.len(), 8 | 16))
        || position.lineage != namespace_lineage(rows)?
    {
        return Ok(None);
    }
    let Some(value) = rows.get(position.key.as_slice()).map_err(failed)? else {
        return Ok(None);
    };
    let entry: Entry = bincode::deserialize(value.value()).map_err(failed)?;
    if entry.path != path || entry.event != position.event {
        return Ok(None);
    }
    Ok(match side {
        VersionSide::Before => entry.before,
        VersionSide::After => entry.after,
    })
}

#[cfg(any(test, feature = "file-publication-test-support"))]
mod view {
    use super::*;
    use crate::raft::state_machine::file_format::RestoreFile;
    use crate::raft::state_machine::file_versions::{body, journal, FileView, Operation};
    use crate::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    use redb::TableDefinition;

    impl FileView {
        pub fn journal_records(&self, participant: &Id) -> Result<Vec<(JournalPosition, Entry)>> {
            let rows = self
                .txn
                .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
                .map_err(failed)?;
            let lineage = namespace_lineage(&rows)?;
            journal::read_entries(&rows, participant, |key, entry| {
                let position = JournalPosition {
                    lineage,
                    key: key.to_vec(),
                    event: entry.event,
                };
                (position, entry)
            })
        }

        pub fn journal_body(
            &self,
            participant: &Id,
            path: &str,
            position: &JournalPosition,
            side: VersionSide,
        ) -> Result<Option<Vec<u8>>> {
            let rows = self
                .txn
                .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
                .map_err(failed)?;
            let Some(image) = recorded_image(&rows, participant, path, position, side)? else {
                return Ok(None);
            };
            let meta = FileMetadata::decode(&image[..]).map_err(failed)?;
            if meta.entry_type != kernel::meta_store::DT_REG as i32 {
                return Ok(None);
            }
            Self::read_bound(&rows, &meta.content_id, image.imported.as_ref(), 0, None).map(Some)
        }

        /// Compare the live file image at apply, including any native import binding.
        pub fn prepare_body_restore(
            &self,
            path: &str,
            participant: Id,
            position: JournalPosition,
            side: VersionSide,
            modified_at_ms: i64,
        ) -> Result<Option<Operation>> {
            let Some(current) = self.metadata(path)? else {
                return Ok(None);
            };
            let rows = self
                .txn
                .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
                .map_err(failed)?;
            let expected = VersionImage::new(current, body::bound(&rows, path)?);
            Ok(Some(Operation::RestoreJournalBody(Box::new(RestoreFile {
                key: path.to_owned(),
                participant,
                position,
                side,
                expected,
                modified_at_ms,
                change: journal::Change::proposed(None),
            }))))
        }
    }
}
