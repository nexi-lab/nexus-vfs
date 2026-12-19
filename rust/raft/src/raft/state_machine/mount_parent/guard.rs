//! Namespace writes and parent reservations are checked at the same serialization point.
use super::slot_key;
use crate::raft::state_machine::{file_format, mount_rows::failed, table_has_prefix};
use crate::raft::{Command, FullStateMachine, Result};
use redb::{ReadOnlyTable, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};

pub(super) fn overlaps_slot(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    path: &str,
) -> Result<bool> {
    let mut key = slot_key(path);
    let prefix_len = key.len() - path.len();
    for (end, _) in path.match_indices('/').skip(1) {
        if rows
            .get(&key[..prefix_len + end])
            .map_err(failed)?
            .is_some()
        {
            return Ok(true);
        }
    }
    if rows.get(key.as_slice()).map_err(failed)?.is_some() {
        return Ok(true);
    }
    key.truncate(prefix_len + path.trim_end_matches('/').len());
    key.push(b'/');
    table_has_prefix(rows, &key)
}

pub(crate) struct MountInventory(ReadOnlyTable<&'static [u8], &'static [u8]>);

impl MountInventory {
    pub(super) fn open(txn: &redb::ReadTransaction) -> Result<Self> {
        let rows = txn
            .open_table(TableDefinition::new(super::super::TREE_METADATA))
            .map_err(failed)?;
        Ok(Self(rows))
    }

    pub(crate) fn is_mount_at(&self, path: &str) -> Result<bool> {
        let Some(value) = self.0.get(path.as_bytes()).map_err(failed)? else {
            return Ok(false);
        };
        let row = crate::zone_manager::decode_file_metadata(value.value()).map_err(failed)?;
        Ok(row.entry_type == crate::zone_manager::DT_MOUNT)
    }

    pub(crate) fn first_mount_path(&self) -> Result<Option<String>> {
        Ok(first_mount(&self.0)?.map(|key| String::from_utf8_lossy(key.value()).into_owned()))
    }
}

fn first_mount<'a>(
    rows: &'a impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<Option<redb::AccessGuard<'a, &'static [u8]>>> {
    for row in rows.range(&b"/"[..]..).map_err(failed)? {
        let (key, value) = row.map_err(failed)?;
        if !key.value().starts_with(b"/") {
            break;
        }
        if crate::zone_manager::decode_file_metadata(value.value())
            .ok()
            .is_some_and(|m| m.entry_type == crate::zone_manager::DT_MOUNT)
        {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

impl Command {
    fn parent_paths(&self) -> Option<(&str, Option<&str>)> {
        use file_format::Operation as File;
        let paths: Option<(&str, Option<&str>)> = match self {
            Self::RenameMetadata {
                old_key, new_key, ..
            } => Some((old_key, Some(new_key))),
            Self::FileVersion(File::Rename { from, to, .. }) => Some((from, Some(to))),
            Self::FileVersion(
                File::SelectNativeExport { export, .. }
                | File::ReclaimNative(export)
                | File::ObserveNative { export, .. },
            ) => Some((&export.root, None)),
            Self::AdoptProtectedMetadata { key, .. }
            | Self::BindRecordGuard { key, .. }
            | Self::AdmitRecordIoOwner { key, .. } => Some((key, None)),
            _ => self
                .namespace_image_change()
                .map(|(key, _)| (key, None))
                .or_else(|| self.ordinary_metadata_key().map(|key| (key, None))),
        };
        paths.filter(|(path, other)| {
            path.starts_with('/') || other.is_some_and(|p| p.starts_with('/'))
        })
    }

    fn conflicts_with_parent(
        &self,
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        paths: (&str, Option<&str>),
    ) -> Result<bool> {
        if let Some((_, Some(value))) = self.namespace_image_change() {
            if crate::zone_manager::decode_file_metadata(value)
                .ok()
                .is_some_and(|m| m.entry_type == crate::zone_manager::DT_MOUNT)
            {
                return Ok(true);
            }
        }
        Ok(overlaps_slot(rows, paths.0)?
            || match paths.1 {
                Some(path) => overlaps_slot(rows, path)?,
                None => false,
            })
    }
}

impl FullStateMachine {
    pub(in crate::raft::state_machine) fn exclude_reserved_mount_paths(
        &self,
        txn: &redb::ReadTransaction,
        excluded: &mut std::collections::HashSet<String>,
    ) -> Result<()> {
        if !self
            .mount_parent_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.control_state.name(),
            ))
            .map_err(failed)?;
        let prefix = slot_key("");
        for row in rows.range(prefix.as_slice()..).map_err(failed)? {
            let (key, _) = row.map_err(failed)?;
            let Some(path) = key.value().strip_prefix(prefix.as_slice()) else {
                break;
            };
            excluded.insert(std::str::from_utf8(path).map_err(failed)?.to_owned());
        }
        Ok(())
    }

    pub(in crate::raft::state_machine) fn has_existing_mount_in(
        &self,
        txn: &WriteTransaction,
    ) -> Result<bool> {
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        let occupied = first_mount(&rows)?.is_some();
        Ok(occupied)
    }

    pub(crate) fn mount_inventory(&self) -> Result<MountInventory> {
        let txn = self.metadata.raw_db().begin_read().map_err(failed)?;
        MountInventory::open(&txn)
    }

    pub(in crate::raft::state_machine) fn refuses_parent_namespace_write(
        &self,
        txn: &WriteTransaction,
        cmd: &Command,
    ) -> Result<bool> {
        if !self
            .mount_parent_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(false);
        }
        let Some(paths) = cmd.parent_paths() else {
            return Ok(false);
        };
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        cmd.conflicts_with_parent(&rows, paths)
    }

    pub(in crate::raft::state_machine) fn ec_requires_mount_parent(
        &self,
        cmd: &Command,
    ) -> Result<bool> {
        if !self
            .mount_parent_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(false);
        }
        let Some(paths) = cmd.parent_paths() else {
            return Ok(false);
        };
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        cmd.conflicts_with_parent(&rows, paths)
    }
}
