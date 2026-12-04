use super::super::metadata_image::replace_fields;
use super::{
    failed, journal, object, refuse, CommandResult, FileAttributePatch, FullStateMachine, Object,
    Result,
};
use crate::metadata_time::format_timestamp_ms;
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use redb::{ReadableTable, Table, TableDefinition, WriteTransaction};

fn update_field<T: PartialEq>(field: &mut T, value: T, tag: u32, changed: &mut Vec<u32>) {
    if *field != value {
        *field = value;
        changed.push(tag);
    }
}

impl FullStateMachine {
    pub(super) fn set_file_attributes_in_txn(
        &self,
        txn: &WriteTransaction,
        rows: &mut Table<'_, &[u8], &[u8]>,
        index: u64,
        patch: &FileAttributePatch,
        change: Option<&journal::Change>,
    ) -> Result<CommandResult> {
        let FileAttributePatch {
            key,
            defaults,
            update,
        } = patch;
        let previous = self.metadata_in_txn(txn, key)?;
        let mut row = match &previous {
            Some(raw) => FileMetadata::decode(raw.as_slice()).map_err(failed)?,
            None => match FileMetadata::decode(defaults.as_slice()) {
                Ok(row) => row,
                Err(_) => return Ok(refuse("invalid file creation attributes")),
            },
        };
        if !key.starts_with('/') || row.path != *key {
            return Ok(refuse("file attribute path does not match the namespace"));
        }
        let existed = previous.is_some();
        if !existed && !self.can_place_entry(txn, key, false)? {
            return Ok(refuse(
                "file attributes conflict with the namespace hierarchy",
            ));
        }
        if !existed
            && (row.entry_type != 0 || row.gen != 0 || !row.content_id.is_empty() || row.size != 0)
        {
            return Ok(refuse("invalid attributes for a new regular file"));
        }
        if update
            .size
            .is_some_and(|v| i64::try_from(v).ok() != Some(row.size))
            || update
                .content_id
                .as_ref()
                .is_some_and(|id| id != &row.content_id)
        {
            return Ok(refuse(
                "file size and content ID must match the current body",
            ));
        }
        let prior_kind = existed.then_some(row.entry_type as u8);
        let receipt = CommandResult::Value(bincode::serialize(&prior_kind).map_err(failed)?);
        let mut changed = Vec::new();
        if let Some(value) = &update.mime_type {
            update_field(&mut row.mime_type, value.clone(), 6, &mut changed);
        }
        if let Some(ms) = update.modified_at_ms {
            let Ok(value) = format_timestamp_ms(Some(ms)) else {
                return Ok(refuse("invalid modification time"));
            };
            update_field(&mut row.modified_at, value, 8, &mut changed);
        }
        if let Some(version) = update.version {
            update_field(&mut row.version, version as i32, 9, &mut changed);
        }
        if let Some(ms) = update.created_at_ms {
            let Ok(value) = format_timestamp_ms(Some(ms)) else {
                return Ok(refuse("invalid creation time"));
            };
            update_field(&mut row.created_at, value, 7, &mut changed);
        }
        if existed && changed.is_empty() {
            return Ok(receipt);
        }
        let recorder = match journal::admit(rows, key, change)? {
            Ok(recorder) => recorder,
            Err(refused) => return Ok(refused),
        };
        let root = super::body::bound(rows, key)?;
        let selected = if let Some(old) = previous.as_deref() {
            if row.entry_type == 0 {
                let descriptor = rows
                    .get(super::body::scoped(&row.content_id, root.as_ref()).as_slice())
                    .map_err(failed)?
                    .map(|v| Object::decode(v.value()))
                    .transpose()?;
                if !matches!(descriptor,Some(Object::Published{size,..}) if i64::try_from(size).ok()==Some(row.size))
                {
                    return Ok(refuse("file body has not finished importing"));
                }
            }
            replace_fields(old, &row.encode_to_vec(), &changed)?
        } else {
            row.content_id = super::available_id(rows, index, index)?;
            rows.insert(
                object(&row.content_id).as_slice(),
                Object::Published {
                    size: 0,
                    stage: index,
                }
                .encode()?
                .as_slice(),
            )
            .map_err(failed)?;
            row.encode_to_vec()
        };
        self.refresh_tracked_version(txn, key)?;
        txn.open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?
            .insert(key.as_bytes(), selected.as_slice())
            .map_err(failed)?;
        if let Some(recorder) = recorder {
            recorder.record(
                rows,
                index,
                previous.as_deref(),
                Some(&selected),
                (root, root),
            )?;
        }
        Ok(receipt)
    }
}
