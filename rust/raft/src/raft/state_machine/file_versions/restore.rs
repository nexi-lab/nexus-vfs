use super::super::{file_format::RestoreFile, metadata_image::replace_fields};
use super::{
    advance_file_version, body, failed, journal, refuse, CommandResult, FileSelection,
    FullStateMachine, Object, Receipt, Result,
};
use crate::metadata_time::format_timestamp_ms;
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use redb::{ReadableTable, Table, WriteTransaction};

impl FullStateMachine {
    pub(super) fn restore_journal_body(
        &self,
        txn: &WriteTransaction,
        rows: &mut Table<'_, &[u8], &[u8]>,
        index: u64,
        restore: &RestoreFile,
    ) -> Result<CommandResult> {
        let key = &restore.key;
        let Some(previous) = self.metadata_in_txn(txn, key)? else {
            return Ok(refuse("restore target is absent"));
        };
        let previous_root = body::bound(rows, key)?;
        if previous.as_slice() != &restore.expected[..]
            || previous_root != restore.expected.imported
        {
            return Ok(refuse("restore target changed"));
        }
        let current = FileMetadata::decode(previous.as_slice()).map_err(failed)?;
        if !key.starts_with('/')
            || current.path != *key
            || current.entry_type != kernel::meta_store::DT_REG as i32
        {
            return Ok(refuse("restore target is not a regular file"));
        }
        let Some(image) = journal::recorded_image(
            rows,
            &restore.participant,
            key,
            &restore.position,
            restore.side,
        )?
        else {
            return Ok(refuse("recorded file image is absent"));
        };
        let old = FileMetadata::decode(&image[..]).map_err(failed)?;
        if old.path != *key || old.entry_type != kernel::meta_store::DT_REG as i32 {
            return Ok(refuse("recorded image is not the target file"));
        }
        let object_key = body::scoped(&old.content_id, image.imported.as_ref());
        let descriptor = rows
            .get(object_key.as_slice())
            .map_err(failed)?
            .map(|row| Object::decode(row.value()))
            .transpose()?;
        if !matches!(descriptor, Some(Object::Published {size, ..}) if i64::try_from(size).ok() == Some(old.size))
        {
            return Ok(refuse("recorded file body is unavailable"));
        }
        let Ok(modified_at) = format_timestamp_ms(Some(restore.modified_at_ms)) else {
            return Ok(refuse("invalid restore time"));
        };
        let recorder = match journal::admit(rows, key, Some(&restore.change))? {
            Ok(recorder) => recorder,
            Err(refused) => return Ok(refused),
        };
        let mut selected = FileMetadata {
            size: old.size,
            content_id: old.content_id,
            mime_type: old.mime_type,
            last_writer_address: old.last_writer_address,
            modified_at,
            ..Default::default()
        };
        if let Err(refused) = advance_file_version(&mut selected, Some(&current)) {
            return Ok(refused);
        }
        // Keep the current namespace attributes and unknown fields, including the owner.
        let selected = replace_fields(
            &previous,
            &selected.encode_to_vec(),
            &[4, 5, 6, 8, 9, 16, 18],
        )?;
        self.commit_file_selection(
            txn,
            rows,
            index,
            key,
            FileSelection {
                receipt: Receipt {
                    previous: Some(previous),
                    selected,
                },
                previous_root,
                selected_root: image.imported,
            },
            recorder,
        )
    }
}
