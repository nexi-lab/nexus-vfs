use super::{
    failed, object, page, refuse, CommandResult, FullStateMachine, ImportPage, Object, Result, PAGE,
};
use crate::metadata_time::{format_timestamp_ms, parse_timestamp_ms};
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use redb::{ReadableTable, Table, TableDefinition, WriteTransaction};
use sha2::{Digest, Sha256};

impl ImportPage {
    /// Commit to this extent, its position, and the remainder of the source.
    pub fn commitment(offset: u64, next_page_hash: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"nexus.file-import.page.v1")
            .chain_update(offset.to_be_bytes())
            .chain_update(next_page_hash)
            .chain_update(bytes)
            .finalize()
            .into()
    }
}

/// Keep the source wire image, including unknown fields. Only the observed
/// backing-file timestamp can supersede the raw inode's modification time.
pub fn imported_attributes(
    source: &[u8],
    created: Option<i64>,
    modified: Option<i64>,
) -> Result<Vec<u8>> {
    let meta = FileMetadata::decode(source).map_err(failed)?;
    let mut observed = FileMetadata::default();
    let mut tags = Vec::new();
    if let Some(value) = created {
        if meta.created_at.is_empty() {
            observed.created_at = format_timestamp_ms(Some(value)).map_err(failed)?;
            tags.push(7);
        } else if parse_timestamp_ms(&meta.created_at) != Some(value) {
            return Err(failed("source creation time changed"));
        }
    }
    if let Some(value) = modified {
        if parse_timestamp_ms(&meta.modified_at) != Some(value) {
            observed.modified_at = format_timestamp_ms(Some(value)).map_err(failed)?;
            tags.push(8);
        }
    }
    if tags.is_empty() {
        return Ok(source.to_vec());
    }
    super::super::metadata_image::replace_fields(source, &observed.encode_to_vec(), &tags)
}

impl FullStateMachine {
    pub(super) fn import_page(
        &self,
        txn: &WriteTransaction,
        rows: &mut Table<'_, &[u8], &[u8]>,
        index: u64,
        input: &ImportPage,
    ) -> Result<CommandResult> {
        let meta = match FileMetadata::decode(input.attributes.as_slice()) {
            Ok(m)
                if m.path == input.key
                    && m.path.starts_with('/')
                    && m.entry_type == kernel::meta_store::DT_REG as i32
                    && m.size >= 0
                    && !m.content_id.is_empty() =>
            {
                m
            }
            _ => return Ok(refuse("invalid source metadata")),
        };
        let size = meta.size as u64;
        let start = input.offset;
        if start > size
            || (size != 0 && start == size)
            || !start.is_multiple_of(PAGE as u64)
            || input.bytes.len() as u64 != (size - start).min(PAGE as u64)
        {
            return Ok(refuse("invalid source extent"));
        }
        let normalized =
            match imported_attributes(&input.attributes, input.created_at_ms, input.modified_at_ms)
            {
                Ok(attributes) => attributes,
                Err(error) => return Ok(refuse(&error.to_string())),
            };
        let current = self.metadata_in_txn(txn, &input.key)?;
        let supplement_metadata = || -> Result<()> {
            if current.as_deref() != Some(normalized.as_slice()) {
                self.refresh_tracked_version(txn, &input.key)?;
                let mut metadata = txn
                    .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
                    .map_err(failed)?;
                metadata
                    .insert(input.key.as_bytes(), normalized.as_slice())
                    .map_err(failed)?;
            }
            Ok(())
        };
        let end = start + input.bytes.len() as u64;
        let name = object(&meta.content_id);
        let descriptor = rows
            .get(name.as_slice())
            .map_err(failed)?
            .map(|v| Object::decode(v.value()))
            .transpose()?;
        if let Some(Object::Published {
            size: stored,
            stage,
            source_root,
        }) = descriptor
        {
            if (current.as_deref() != Some(normalized.as_slice())
                && current.as_deref() != Some(input.attributes.as_slice()))
                || stored != size
                || source_root != Some(input.source_root)
            {
                return Ok(refuse("published object differs from source"));
            }
            let matches = input.bytes.is_empty()
                || rows
                    .get(page(stage, start).as_slice())
                    .map_err(failed)?
                    .is_some_and(|v| v.value() == input.bytes);
            if !matches {
                return Ok(refuse("source extent changed"));
            }
            if end == size {
                supplement_metadata()?;
            }
            return Ok(CommandResult::Success);
        }
        if current.as_deref() != Some(input.attributes.as_slice()) {
            return Ok(refuse("source metadata changed"));
        }
        let (stage, prefix, expected_page_hash) = match descriptor {
            None => (index, 0, input.source_root),
            Some(Object::Importing {
                stage,
                prefix,
                size: stored,
                source_root,
                next_page_hash,
            }) if stored == size && source_root == input.source_root => {
                (stage, prefix, next_page_hash)
            }
            _ => return Ok(refuse("source body changed")),
        };
        if start < prefix {
            let matches = rows
                .get(page(stage, start).as_slice())
                .map_err(failed)?
                .is_some_and(|v| v.value() == input.bytes);
            return Ok(if matches {
                CommandResult::Success
            } else {
                refuse("source extent changed")
            });
        }
        if start != prefix {
            return Ok(refuse("source extent out of order"));
        }
        let actual = ImportPage::commitment(start, &input.next_page_hash, &input.bytes);
        if expected_page_hash != actual || (end == size && input.next_page_hash != [0; 32]) {
            return Ok(refuse("source page commitment mismatch"));
        }
        let next = if end == size {
            supplement_metadata()?;
            Object::Published {
                size,
                stage,
                source_root: Some(input.source_root),
            }
        } else {
            Object::Importing {
                size,
                stage,
                prefix: end,
                source_root: input.source_root,
                next_page_hash: input.next_page_hash,
            }
        };
        if !input.bytes.is_empty() {
            rows.insert(page(stage, start).as_slice(), input.bytes.as_slice())
                .map_err(failed)?;
        }
        rows.insert(name.as_slice(), next.encode()?.as_slice())
            .map_err(failed)?;
        Ok(CommandResult::Success)
    }
}

#[cfg(test)]
mod tests;
