//! A single applied image of namespace rows and their physical mount selections.
use super::{FullStateMachine, TREE_METADATA};
use crate::raft::{RaftError, Result};
use crate::zone_manager::{decode_file_metadata, DT_DIR, DT_MOUNT};
use redb::{ReadOnlyTable, ReadTransaction, ReadableDatabase, TableDefinition};

fn failed(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("read namespace: {error}"))
}

pub(crate) struct NamespaceView {
    txn: ReadTransaction,
    metadata: ReadOnlyTable<&'static [u8], &'static [u8]>,
}

impl FullStateMachine {
    pub(crate) fn namespace_view(&self) -> Result<NamespaceView> {
        let txn = self.metadata.raw_db().begin_read().map_err(failed)?;
        NamespaceView::open(txn)
    }
}

impl NamespaceView {
    pub(super) fn open(txn: ReadTransaction) -> Result<Self> {
        let metadata = txn
            .open_table(TableDefinition::new(TREE_METADATA))
            .map_err(failed)?;
        Ok(Self { txn, metadata })
    }

    pub(super) fn transaction(&self) -> &ReadTransaction {
        &self.txn
    }

    pub(crate) fn directory_exists(&self, path: &str) -> Result<bool> {
        let Some(bytes) = self.metadata.get(path.as_bytes()).map_err(failed)? else {
            return Ok(false);
        };
        let row = decode_file_metadata(bytes.value()).map_err(failed)?;
        if !matches!(row.entry_type, DT_DIR | DT_MOUNT) {
            return Err(RaftError::InvalidState(format!(
                "namespace path '{path}' is not a directory"
            )));
        }
        Ok(true)
    }

    pub(super) fn applied_index(&self) -> Result<u64> {
        let value = self.metadata.get(super::KEY_LAST_APPLIED).map_err(failed)?;
        super::decode_last_applied(value.as_ref().map(|v| v.value()))
    }
    /// Visit the root and its descendants at one applied index. An empty prefix
    /// selects all absolute paths, including the zone root.
    pub(crate) fn visit_subtree(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&str, &[u8]) -> Result<()>,
    ) -> Result<()> {
        if !prefix.is_empty() {
            if let Some(root) = self.metadata.get(prefix.as_bytes()).map_err(failed)? {
                visit(prefix, root.value())?;
            }
        }
        let descendants = format!("{prefix}/");
        for entry in self
            .metadata
            .range::<&[u8]>(descendants.as_bytes()..)
            .map_err(failed)?
        {
            let (key, value) = entry.map_err(failed)?;
            if !key.value().starts_with(descendants.as_bytes()) {
                break;
            }
            let path = std::str::from_utf8(key.value()).map_err(|e| {
                RaftError::Storage(format!("invalid metadata path under '{descendants}': {e}"))
            })?;
            visit(path, value.value())?;
        }
        Ok(())
    }

    pub(crate) fn mount_at(&self, path: &str) -> Result<Option<kernel::vfs_router::AppliedMount>> {
        let Some(bytes) = self.metadata.get(path.as_bytes()).map_err(failed)? else {
            return Ok(None);
        };
        let row = decode_file_metadata(bytes.value()).map_err(failed)?;
        Ok((row.entry_type == DT_MOUNT).then(|| {
            kernel::vfs_router::AppliedMount::from_row(row.target_zone_id, row.target_subtree)
        }))
    }

    pub(crate) fn has_children(&self, path: &str) -> Result<bool> {
        super::table_has_prefix(
            &self.metadata,
            format!("{}/", path.trim_end_matches('/')).as_bytes(),
        )
    }

    pub(crate) fn routed_slot(
        &self,
        zone: &str,
        path: &str,
        expected: Option<(&str, &str)>,
    ) -> Result<Option<super::mount_parent::SelectedMount>> {
        let changed = || RaftError::InvalidState(format!("mount '{zone}:{path}' changed"));
        let bytes = self
            .metadata
            .get(path.as_bytes())
            .map_err(failed)?
            .ok_or_else(changed)?;
        let current = super::mount_projection::decode(bytes.value())
            .map_err(failed)?
            .ok_or_else(changed)?;
        if expected
            .is_some_and(|(zone, subtree)| current.zone != zone || current.subtree() != subtree)
        {
            return Err(changed());
        }
        self.published_slot(zone, path, &current.zone, bytes.value())
    }

    pub(crate) fn needs_copy(&self, path: &str, bytes: &[u8]) -> Result<bool> {
        let Some(current) = self.metadata.get(path.as_bytes()).map_err(failed)? else {
            return Ok(true);
        };
        if current.value() == bytes {
            return Ok(false);
        }
        let existing = decode_file_metadata(current.value()).map_err(|error| {
            RaftError::Storage(format!("decode destination entry '{path}': {error}"))
        })?;
        if existing.entry_type == DT_MOUNT {
            return Err(RaftError::InvalidState(format!(
                "unmount the existing destination at '{path}' before replacing it"
            )));
        }
        Ok(true)
    }
}
