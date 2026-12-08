//! Locate a boot declaration in the published federation namespace.
use super::{
    bridge_block_on, decode_file_metadata, MountDecl, RaftError, Result, ZoneManager, DT_MOUNT,
};
use crate::zone_meta_store::compose_zone_key;

pub(super) fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').skip(1).map(|(end, _)| &path[..end])
}

impl ZoneManager {
    pub(super) fn static_mount_parent(&self, root: &str, path: &str) -> Result<(String, String)> {
        let mut prefixes = ancestors(path).peekable();
        let mut mount_point = contracts::VFS_ROOT;
        let mut parent = MountDecl::whole_zone(root);
        while prefixes.peek().is_some() {
            let node = self.try_get_node(&parent.zone)?.ok_or_else(|| {
                RaftError::InvalidState(format!("mount parent '{}' is unavailable", parent.zone))
            })?;
            // One quorum read per traversed zone. Consume only the prefixes owned by
            // this zone, since a mount changes where the next component must be read.
            let read = node.read_linearizable(|state| -> Result<_> {
                for prefix in prefixes.by_ref() {
                    let key = compose_zone_key(mount_point, &parent.subtree, prefix);
                    if let Some(bytes) = state.get_metadata(&key)? {
                        let row = decode_file_metadata(&bytes)
                            .map_err(|error| RaftError::Storage(error.to_string()))?;
                        if row.entry_type == DT_MOUNT {
                            return Ok(Some((
                                prefix,
                                MountDecl {
                                    zone: row.target_zone_id,
                                    subtree: row.target_subtree,
                                },
                            )));
                        }
                    }
                }
                Ok(None)
            });
            let result = bridge_block_on(self.rt().handle(), async {
                tokio::time::timeout(crate::raft::REPLICA_READ_BUDGET, read).await
            })
            .map_err(|_| {
                RaftError::Raft(format!(
                    "mount ancestor read timed out in '{}'",
                    parent.zone
                ))
            })?;
            if let Some((prefix, target)) = result?? {
                mount_point = prefix;
                parent = target;
            }
        }
        let key = compose_zone_key(mount_point, &parent.subtree, path);
        Ok((parent.zone, key))
    }
}
