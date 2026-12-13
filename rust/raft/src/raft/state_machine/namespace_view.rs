//! A single applied image of namespace rows and their physical mount selections.
use super::{FullStateMachine, TREE_METADATA};
use crate::raft::{RaftError, Result};
use crate::zone_manager::{decode_file_metadata, DT_MOUNT};
use redb::{ReadOnlyTable, ReadTransaction, ReadableDatabase, TableDefinition};

fn failed(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("read namespace: {error}"))
}

pub(crate) struct NamespaceEntry<'a> {
    pub(crate) relative_path: &'a str,
    pub(crate) metadata: Option<crate::transport::proto::nexus::core::FileMetadata>,
    pub(crate) has_children: bool,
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

    fn entry_at(
        &self,
        path: &str,
    ) -> Result<Option<crate::transport::proto::nexus::core::FileMetadata>> {
        self.metadata
            .get(path.as_bytes())
            .map_err(failed)?
            .map(|raw| decode_file_metadata(raw.value()))
            .transpose()
            .map_err(failed)
    }

    pub(crate) fn mount_at(&self, path: &str) -> Result<Option<kernel::vfs_router::AppliedMount>> {
        Ok(self
            .entry_at(path)?
            .filter(|row| row.entry_type == DT_MOUNT)
            .map(|row| {
                kernel::vfs_router::AppliedMount::from_row(row.target_zone_id, row.target_subtree)
            }))
    }

    pub(crate) fn mount_grant_at(
        &self,
        zone: &str,
        path: &str,
    ) -> Result<Option<super::mount_parent::SelectedMount>> {
        let Some(raw) = self.metadata.get(path.as_bytes()).map_err(failed)? else {
            return Ok(None);
        };
        let Some(route) = super::mount_projection::decode(raw.value()).map_err(failed)? else {
            return Ok(None);
        };
        if route.is_driver_in(zone) {
            return Ok(None);
        }
        self.published_slot(zone, path, &route.zone, raw.value())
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
        target: &str,
        subtree: &str,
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
        if current.zone != target || current.subtree() != subtree {
            return Err(changed());
        }
        self.published_slot(zone, path, target, bytes.value())
    }

    /// Resolve components below the authorized subtree in one applied image.
    /// Return a boundary to the namespace walker before accessing any hidden rows.
    pub(crate) fn mounted_entry<'a>(
        &self,
        subtree: &str,
        relative: &'a str,
    ) -> Result<NamespaceEntry<'a>> {
        // Borrow prefixes of the same key. Redb probes grow with path depth,
        // including the subtree root when a declaration covers that root.
        let key = crate::zone_meta_store::compose_zone_key("/", subtree, relative);
        let base = key.len() - relative.trim_start_matches('/').len();
        let prefixes = relative
            .match_indices('/')
            .skip(1)
            .map(|(end, _)| &relative[..end]);
        if relative != "/" {
            for prefix in std::iter::once("/").chain(prefixes) {
                let physical = if prefix == "/" {
                    crate::zone_meta_store::subtree_or_whole_zone(subtree)
                } else {
                    &key[..base + prefix.len() - 1]
                };
                if let Some(row) = self.entry_at(physical)? {
                    if row.entry_type != crate::zone_manager::DT_DIR {
                        return Ok(NamespaceEntry {
                            relative_path: prefix,
                            metadata: Some(row),
                            has_children: false,
                        });
                    }
                }
            }
        }
        let metadata = self.entry_at(&key)?;
        Ok(NamespaceEntry {
            relative_path: relative,
            has_children: metadata.is_none() && self.has_children(&key)?,
            metadata,
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{storage::RedbStore, transport::proto::nexus::core::FileMetadata};
    use kernel::meta_store::{DT_LINK, DT_REG};
    use prost::Message;

    #[test]
    fn a_mounted_subtree_stops_at_a_link_and_uses_its_own_directory_prefix() {
        let store = RedbStore::open_temporary().unwrap();
        let sm = FullStateMachine::new(&store).unwrap();
        for (path, kind) in [
            ("/本/notes/今日", DT_REG),
            ("/本/alias", DT_LINK),
            ("/本/alias/hidden", DT_REG),
            ("/本棚/other", DT_REG),
        ] {
            let row = FileMetadata {
                path: path.into(),
                entry_type: i32::from(kind),
                ..Default::default()
            };
            sm.metadata
                .set(path.as_bytes(), &row.encode_to_vec())
                .unwrap();
        }
        let view = sm.namespace_view().unwrap();
        let dir = view.mounted_entry("/本", "/notes").unwrap();
        assert!(dir.metadata.is_none() && dir.has_children);
        let file = view.mounted_entry("/本", "/notes/今日").unwrap();
        assert_eq!(file.metadata.unwrap().path, "/本/notes/今日");
        let covered = view.mounted_entry("/本", "/alias/hidden").unwrap();
        assert_eq!(covered.relative_path, "/alias");
        assert_eq!(covered.metadata.unwrap().entry_type, i32::from(DT_LINK));
        let absent = view.mounted_entry("/本", "/other").unwrap();
        assert!(absent.metadata.is_none() && !absent.has_children);
    }
}
