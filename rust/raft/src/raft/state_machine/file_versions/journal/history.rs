//! Resolve journal images against their owning file state.
use super::super::{failed, FileView, Result, ZONE_PUBLICATION};
use super::{read_record, record_key, Entry, Id, JournalPosition, VersionSide, RECORD_PREFIX};
use crate::raft::state_machine::file_format::FileActivation;
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use redb::{ReadableTable, TableDefinition};
use std::num::NonZeroU8;
use std::ops::Bound;

fn namespace_lineage(rows: &impl ReadableTable<&'static [u8], &'static [u8]>) -> Result<Id> {
    let row = rows
        .get(ZONE_PUBLICATION)
        .map_err(failed)?
        .ok_or_else(|| failed("file publication is inactive"))?;
    let activation: FileActivation = bincode::deserialize(row.value()).map_err(failed)?;
    Ok(activation.lineage)
}

pub(in crate::raft::state_machine::file_versions) struct RecordedFile {
    pub(in crate::raft::state_machine::file_versions) metadata: FileMetadata,
    pub(in crate::raft::state_machine::file_versions) imported: Option<super::super::body::Root>,
}

fn at_position(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    lineage: Id,
    position: &JournalPosition,
) -> Result<Option<Entry>> {
    if position.lineage != lineage {
        return Ok(None);
    }
    Ok(read_record(rows, &position.slot)?.filter(|entry| entry.event == position.event))
}

pub(in crate::raft::state_machine::file_versions) fn recorded_file(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    participant: Option<&Id>,
    path: &str,
    position: &JournalPosition,
    side: VersionSide,
) -> Result<Option<RecordedFile>> {
    let Some(entry) = at_position(rows, namespace_lineage(rows)?, position)? else {
        return Ok(None);
    };
    if entry.path != path
        || participant.is_some_and(|owner| entry.participant.as_ref() != Some(owner))
    {
        return Ok(None);
    }
    let Some(image) = (match side {
        VersionSide::Before => entry.before,
        VersionSide::After => entry.after,
    }) else {
        return Ok(None);
    };
    let metadata = FileMetadata::decode(&image[..]).map_err(failed)?;
    Ok(
        (metadata.path == path && metadata.entry_type == i32::from(kernel::meta_store::DT_REG))
            .then_some(RecordedFile {
                metadata,
                imported: image.imported,
            }),
    )
}

/// A quorum-confirmed, immutable view of a zone's file changes and their retained bytes.
pub struct FileHistory(pub(crate) FileView);

impl FileHistory {
    /// Committed changes after an exclusive cursor, in Raft apply order.
    pub fn changes_after(
        &self,
        after: Option<&JournalPosition>,
        limit: NonZeroU8,
    ) -> Result<Vec<(JournalPosition, Entry)>> {
        let rows = self
            .0
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.0.table_name))
            .map_err(failed)?;
        let lineage = namespace_lineage(&rows)?;
        let lower = match after {
            Some(position) => {
                if at_position(&rows, lineage, position)?.is_none() {
                    return Err(failed(
                        "file history cursor is unavailable in this namespace",
                    ));
                }
                Bound::Excluded(record_key(&position.slot))
            }
            None => Bound::Included(record_key(&[0; 16])),
        };
        let end = record_key(&[255; 16]);
        rows.range::<&[u8]>((
            lower.as_ref().map(Vec::as_slice),
            Bound::Included(end.as_slice()),
        ))
        .map_err(failed)?
        .take(usize::from(limit.get()))
        .map(|row| {
            let (key, value) = row.map_err(failed)?;
            let slot = key.value()[RECORD_PREFIX.len()..]
                .try_into()
                .map_err(failed)?;
            let entry: Entry = bincode::deserialize(value.value()).map_err(failed)?;
            Ok((
                JournalPosition {
                    lineage,
                    slot,
                    event: entry.event,
                },
                entry,
            ))
        })
        .collect()
    }

    /// Read a range from the selected image of the named canonical path.
    pub fn body(
        &self,
        path: &str,
        position: &JournalPosition,
        side: VersionSide,
        offset: u64,
        length: Option<u64>,
    ) -> Result<Option<Vec<u8>>> {
        self.0
            .read_recorded_body(None, path, position, side, offset, length)
    }
}

impl FileView {
    fn read_recorded_body(
        &self,
        participant: Option<&Id>,
        path: &str,
        position: &JournalPosition,
        side: VersionSide,
        offset: u64,
        length: Option<u64>,
    ) -> Result<Option<Vec<u8>>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let Some(file) = recorded_file(&rows, participant, path, position, side)? else {
            return Ok(None);
        };
        Self::read_bound(
            &rows,
            &file.metadata.content_id,
            file.imported.as_ref(),
            offset,
            length,
        )
        .map(Some)
    }
}
#[cfg(any(test, feature = "file-publication-test-support"))]
mod view {
    use super::super::VersionImage;
    use super::*;
    use crate::raft::state_machine::file_format::RestoreFile;
    use crate::raft::state_machine::file_versions::{body, journal, FileView, Operation};

    impl FileView {
        pub fn journal_records(&self, participant: &Id) -> Result<Vec<(JournalPosition, Entry)>> {
            let rows = self
                .txn
                .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
                .map_err(failed)?;
            let lineage = namespace_lineage(&rows)?;
            journal::read_entries(&rows, participant, |slot, entry| {
                let position = JournalPosition {
                    lineage,
                    slot,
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
            self.read_recorded_body(Some(participant), path, position, side, 0, None)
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
