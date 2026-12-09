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
    pub(crate) fn entries(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        FullStateMachine::list_metadata_in(&self.txn, TREE_METADATA, prefix)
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
        if decode_file_metadata(current.value()).is_ok_and(|m| m.entry_type == DT_MOUNT) {
            return Err(RaftError::InvalidState(format!(
                "unmount the existing destination at '{path}' before replacing it"
            )));
        }
        Ok(true)
    }
}
