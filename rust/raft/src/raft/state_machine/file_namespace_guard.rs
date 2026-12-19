//! Guard namespace mutations when a zone has selected replicated file publication.
use super::file_format::{failed, ZONE_PUBLICATION};
use super::{Command, FullStateMachine, GuardedRecordMutation};
use crate::raft::Result;
use redb::{ReadableTable, TableDefinition};

impl Command {
    pub(super) fn namespace_image_change(&self) -> Option<(&str, Option<&[u8]>)> {
        match self {
            Command::SetMetadata { key, value }
            | Command::CreateMetadata { key, value }
            | Command::CasSetMetadata { key, value, .. }
            | Command::WriteVersionedMetadata { key, value, .. }
            | Command::RetireRecordGuard { key, value, .. }
            | Command::GuardedRecord {
                mutation: GuardedRecordMutation::ReplaceMetadata { key, value, .. },
                ..
            } => Some((key, Some(value))),
            Command::DeleteMetadata { key } => Some((key, None)),
            _ => None,
        }
    }
}

impl FullStateMachine {
    pub(super) fn requires_file_publisher(
        &self,
        txn: &redb::WriteTransaction,
        cmd: &Command,
    ) -> Result<bool> {
        let image = cmd
            .namespace_image_change()
            .filter(|(key, _)| key.starts_with('/'));
        let changes_address = matches!(cmd, Command::RenameMetadata { .. })
            || matches!(cmd,Command::AdjustCounter { key, .. } if key.starts_with('/'));
        if image.is_none() && !changes_address {
            return Ok(false);
        }
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        if rows.get(ZONE_PUBLICATION).map_err(failed)?.is_none() {
            return Ok(false);
        }
        if changes_address {
            return Ok(true);
        }
        let (key, value) = image.expect("metadata image change selected");
        #[cfg(all(feature = "grpc", has_protos))]
        {
            use super::file_versions::{journal, namespace};
            use crate::transport::proto::nexus::core::FileMetadata;
            use prost::Message;
            let regular = |bytes: &[u8]| {
                FileMetadata::decode(bytes)
                    .map(|m| m.entry_type == kernel::meta_store::DT_REG as i32)
                    .unwrap_or(true)
            };
            if let Some(bytes) = value {
                let Ok(metadata) = FileMetadata::decode(bytes) else {
                    return Ok(true);
                };
                if metadata.entry_type == kernel::meta_store::DT_REG as i32
                    || !self.can_place_entry(
                        txn,
                        key,
                        namespace::can_have_children(metadata.entry_type),
                    )?
                {
                    return Ok(true);
                }
            }
            Ok(self
                .metadata_in_txn(txn, key)?
                .as_deref()
                .is_some_and(regular)
                || journal::overlaps_binding(&rows, key)?)
        }
        #[cfg(not(all(feature = "grpc", has_protos)))]
        {
            let _ = (key, value);
            Ok(true)
        }
    }
}
