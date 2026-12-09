//! A single applied image of namespace rows and their physical mount selections.
use super::super::{mount_rows::failed, FullStateMachine, TREE_METADATA};
use super::Selection;
use crate::raft::{RaftError, Result};
use crate::zone_manager::{decode_file_metadata, DT_MOUNT};
use redb::{ReadOnlyTable, ReadTransaction, ReadableDatabase, TableDefinition};

pub(crate) struct NamespaceView {
    txn: ReadTransaction,
    metadata: ReadOnlyTable<&'static [u8], &'static [u8]>,
}

impl FullStateMachine {
    pub(crate) fn namespace_view(&self) -> Result<NamespaceView> {
        let txn = self.metadata.raw_db().begin_read().map_err(failed)?;
        let metadata = txn
            .open_table(TableDefinition::new(TREE_METADATA))
            .map_err(failed)?;
        Ok(NamespaceView { txn, metadata })
    }
}

impl NamespaceView {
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

    pub(crate) fn mount_selection(
        &self,
        zone: &str,
        path: &str,
        target: &str,
    ) -> Result<Option<Selection>> {
        Ok(
            FullStateMachine::selected_mount_in(&self.txn, zone, path, Some(target))?
                .map(|slot| slot.target),
        )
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
