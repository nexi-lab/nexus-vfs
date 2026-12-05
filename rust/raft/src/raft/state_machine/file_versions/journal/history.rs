//! Read one recorded image from the same storage snapshot as its content.

use super::super::{failed, FileView, Result};
use super::{read_entries, Entry, Id, ENTRY_PREFIX};
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use redb::TableDefinition;

/// Identifies one committed record inside its owning zone.
#[derive(Clone, Debug)]
pub struct JournalPosition {
    key: Vec<u8>,
    event: Id,
}

#[derive(Clone, Copy)]
pub enum VersionSide {
    Before,
    After,
}

impl FileView {
    pub fn journal_records(&self, participant: &Id) -> Result<Vec<(JournalPosition, Entry)>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        read_entries(&rows, participant, |key, entry| {
            let position = JournalPosition {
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
        if !position
            .key
            .strip_prefix(ENTRY_PREFIX)
            .is_some_and(|suffix| suffix.starts_with(participant))
        {
            return Ok(None);
        }
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let Some(value) = rows.get(position.key.as_slice()).map_err(failed)? else {
            return Ok(None);
        };
        let entry: Entry = bincode::deserialize(value.value()).map_err(failed)?;
        if entry.path != path || entry.event != position.event {
            return Ok(None);
        }
        let image = match side {
            VersionSide::Before => entry.before,
            VersionSide::After => entry.after,
        };
        let Some(image) = image else { return Ok(None) };
        let meta = FileMetadata::decode(&image[..]).map_err(failed)?;
        if meta.entry_type != kernel::meta_store::DT_REG as i32 {
            return Ok(None);
        }
        Self::read_bound(&rows, &meta.content_id, image.imported.as_ref(), 0, None).map(Some)
    }
}
