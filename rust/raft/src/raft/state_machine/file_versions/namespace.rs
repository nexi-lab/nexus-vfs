use super::{failed, FullStateMachine, Result};
use crate::transport::proto::nexus::core::FileMetadata;
use kernel::meta_store::{DT_DIR, DT_EXTERNAL_STORAGE, DT_MOUNT};
use prost::Message;
use redb::{ReadableTable, TableDefinition, WriteTransaction};

pub(in crate::raft::state_machine) fn can_have_children(kind: i32) -> bool {
    [DT_DIR, DT_MOUNT, DT_EXTERNAL_STORAGE]
        .iter()
        .any(|k| i32::from(*k) == kind)
}

/// During an ordered scan, all directory prefixes shared with the previous row have already been checked.
pub(super) fn can_traverse(
    namespace: &impl ReadableTable<&'static [u8], &'static [u8]>,
    path: &str,
    previous: &str,
    includes_parent: impl Fn(&str, &FileMetadata) -> bool,
) -> Result<bool> {
    for (end, _) in path.match_indices('/').skip(1) {
        if previous.starts_with(&path[..=end]) {
            continue;
        }
        if let Some(row) = namespace.get(&path.as_bytes()[..end]).map_err(failed)? {
            let parent = FileMetadata::decode(row.value()).map_err(failed)?;
            if !can_have_children(parent.entry_type) || !includes_parent(&path[..end], &parent) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

impl FullStateMachine {
    pub(in crate::raft::state_machine) fn can_place_entry(
        &self,
        txn: &WriteTransaction,
        path: &str,
        children_allowed: bool,
    ) -> Result<bool> {
        let namespace = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        can_place(&namespace, path, children_allowed, |_, _| true)
    }
}

pub(super) fn can_place(
    namespace: &impl ReadableTable<&'static [u8], &'static [u8]>,
    path: &str,
    children_allowed: bool,
    includes_parent: impl Fn(&str, &FileMetadata) -> bool,
) -> Result<bool> {
    if !can_traverse(namespace, path, "", includes_parent)? {
        return Ok(false);
    }
    if children_allowed {
        return Ok(true);
    }
    Ok(path != "/" && !super::super::table_has_prefix(namespace, format!("{path}/").as_bytes())?)
}
