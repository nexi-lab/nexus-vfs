use super::{failed, object, refuse, CommandResult, FullStateMachine, Object, Result};
use crate::metadata_time::format_timestamp_ms;
use crate::transport::proto::nexus::core::FileMetadata;
use kernel::abc::meta_store::FileAttributeUpdate;
use prost::encoding::{decode_key, skip_field, DecodeContext};
use prost::Message;
use redb::{ReadableTable, Table, TableDefinition, WriteTransaction};

/// Replace selected protobuf fields, retaining unknown fields and their original encoding.
pub(super) fn replace_fields(old: &[u8], new: &[u8], tags: &[u32]) -> Result<Vec<u8>> {
    let mut merged = Vec::with_capacity(old.len().max(new.len()));
    for (data, take_selected) in [(old, false), (new, true)] {
        let mut rest = data;
        while !rest.is_empty() {
            let start = rest;
            let (tag, kind) = decode_key(&mut rest).map_err(failed)?;
            skip_field(kind, tag, &mut rest, DecodeContext::default()).map_err(failed)?;
            if tags.contains(&tag) == take_selected {
                merged.extend_from_slice(&start[..start.len() - rest.len()]);
            }
        }
    }
    Ok(merged)
}

impl FullStateMachine {
    pub(super) fn set_file_attributes_in_txn(
        &self,
        txn: &WriteTransaction,
        rows: &mut Table<'_, &[u8], &[u8]>,
        index: u64,
        key: &str,
        defaults: &[u8],
        update: &FileAttributeUpdate,
    ) -> Result<CommandResult> {
        let previous = self.metadata_in_txn(txn, key)?;
        let mut row = match &previous {
            Some(raw) => FileMetadata::decode(raw.as_slice()).map_err(failed)?,
            None => match FileMetadata::decode(defaults) {
                Ok(row) => row,
                Err(_) => return Ok(refuse("invalid file creation attributes")),
            },
        };
        if !key.starts_with('/') || row.path != key {
            return Ok(refuse("file attribute path does not match the namespace"));
        }
        let existed = previous.is_some();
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
            row.mime_type.clone_from(value);
            changed.push(6);
        }
        if let Some(ms) = update.modified_at_ms {
            let Ok(value) = format_timestamp_ms(Some(ms)) else {
                return Ok(refuse("invalid modification time"));
            };
            row.modified_at = value;
            changed.push(8);
        }
        if let Some(version) = update.version {
            row.version = version as i32;
            changed.push(9);
        }
        if let Some(ms) = update.created_at_ms {
            let Ok(value) = format_timestamp_ms(Some(ms)) else {
                return Ok(refuse("invalid creation time"));
            };
            row.created_at = value;
            changed.push(7);
        }
        let selected = if let Some(old) = previous {
            if changed.is_empty() {
                return Ok(receipt);
            }
            if row.entry_type == 0 {
                let descriptor = rows
                    .get(object(&row.content_id).as_slice())
                    .map_err(failed)?
                    .map(|v| Object::decode(v.value()))
                    .transpose()?;
                if !matches!(descriptor,Some(Object::Published{size,..}) if i64::try_from(size).ok()==Some(row.size))
                {
                    return Ok(refuse("file body has not finished importing"));
                }
            }
            replace_fields(&old, &row.encode_to_vec(), &changed)?
        } else {
            row.content_id = super::available_id(rows, index, index)?;
            rows.insert(
                object(&row.content_id).as_slice(),
                Object::Published {
                    size: 0,
                    stage: index,
                    source_root: None,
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
        Ok(receipt)
    }
}
