//! A single applied image of namespace rows and their physical mount selections.
use super::super::{mount_rows::failed, FullStateMachine, TREE_METADATA};
use super::SelectedMount;
use crate::raft::{RaftError, Result};
use crate::zone_manager::{decode_file_metadata, encode_mount_metadata, DT_MOUNT};
use redb::{ReadOnlyTable, ReadTransaction, ReadableDatabase, TableDefinition};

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

    pub(super) fn applied_index(&self) -> Result<u64> {
        let value = self
            .metadata
            .get(super::super::KEY_LAST_APPLIED)
            .map_err(failed)?;
        super::super::decode_last_applied(value.as_ref().map(|v| v.value()))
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

    pub(crate) fn routed_slot(
        &self,
        zone: &str,
        path: &str,
        target: &str,
        subtree: &str,
    ) -> Result<Option<SelectedMount>> {
        let changed = || RaftError::InvalidState(format!("mount '{zone}:{path}' changed"));
        let bytes = self
            .metadata
            .get(path.as_bytes())
            .map_err(failed)?
            .ok_or_else(changed)?;
        let current = super::super::mount_projection::decode(bytes.value())
            .map_err(failed)?
            .ok_or_else(changed)?;
        if current.zone != target || current.subtree() != subtree {
            return Err(changed());
        }
        self.published_slot(zone, path, target, bytes.value())
    }

    pub(crate) fn published_slot(
        &self,
        zone: &str,
        path: &str,
        target: &str,
        image: &[u8],
    ) -> Result<Option<SelectedMount>> {
        if target.is_empty() {
            return Err(RaftError::InvalidState(format!(
                "mount '{zone}:{path}' has no target"
            )));
        }
        let selected = FullStateMachine::selected_mount_in(&self.txn, zone, path, Some(target))?;
        if let Some(slot) = &selected {
            if image != encode_mount_metadata(path, zone, &slot.target.zone, &slot.target.subtree) {
                return Err(RaftError::InvalidState(format!(
                    "mount '{zone}:{path}' differs from its selected routing image"
                )));
            }
        }
        Ok(selected)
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
