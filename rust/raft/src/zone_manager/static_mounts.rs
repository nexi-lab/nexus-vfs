//! Locate a boot declaration in the published federation namespace.
use super::{
    bridge_block_on, decode_file_metadata, MountDecl, RaftError, Result, ZoneManager, DT_MOUNT,
};
use crate::raft::FullStateMachine;
use crate::zone_meta_store::compose_zone_key;
use std::collections::BTreeMap;

pub(super) fn ancestors(path: &str) -> impl Iterator<Item = &str> + Clone {
    path.match_indices('/').skip(1).map(|(end, _)| &path[..end])
}

fn mount_at(state: &FullStateMachine, key: &str) -> Result<Option<MountDecl>> {
    let Some(bytes) = state.get_metadata(key)? else {
        return Ok(None);
    };
    let row =
        decode_file_metadata(&bytes).map_err(|error| RaftError::Storage(error.to_string()))?;
    Ok((row.entry_type == DT_MOUNT).then_some(MountDecl {
        zone: row.target_zone_id,
        subtree: row.target_subtree,
    }))
}

// A route may revisit a physical slot through a different sequence of mounts.
fn check_location(
    covered: &BTreeMap<&str, (String, String)>,
    path: &str,
    zone: &str,
    key: &str,
) -> Result<()> {
    if let Some((other_zone, other_key)) = covered.get(path) {
        if other_zone != zone || other_key != key {
            return Err(RaftError::InvalidState(format!(
                "mount {path} has conflicting physical slots {other_zone}:{other_key} and {zone}:{key}"
            )));
        }
    }
    Ok(())
}

impl ZoneManager {
    pub(super) fn apply_static_mount(
        &self,
        root: &str,
        path: &str,
        decl: &MountDecl,
        expected: i64,
    ) -> Result<bool> {
        let (zone, key) = self.static_mount_parent(root, path)?;
        let Some(target) = self.try_get_zone(&decl.zone)? else {
            return Ok(false);
        };
        let handle = self.rt().handle();
        let physical = bridge_block_on(
            handle,
            target
                .consensus_node()
                .confirmed_read(FullStateMachine::mount_target_for_declaration),
        )?;
        if let Some((id, open)) = physical {
            let Some(parent) = self.try_get_zone(&zone)? else {
                return Ok(false);
            };
            let selection = crate::raft::mount_parent::Selection {
                target: id,
                zone: decl.zone.clone(),
                subtree: decl.subtree.clone(),
                publication: None,
            };
            if !bridge_block_on(
                handle,
                parent.reconcile_declared_mount(&key, selection, &target, open),
            )? {
                return Ok(false);
            }
        } else {
            self.write_mount_entry(&zone, &key, &decl.zone, &decl.subtree)?;
            self.ensure_links_count(&decl.zone, expected)?;
        }
        if decl.subtree == contracts::VFS_ROOT {
            Ok(true)
        } else {
            self.ensure_dir_entry(&decl.zone, &decl.subtree)
        }
    }

    fn static_mount_parent(&self, root: &str, path: &str) -> Result<(String, String)> {
        let mut prefixes = ancestors(path).peekable();
        let mut mount_point = contracts::VFS_ROOT;
        let mut parent = MountDecl::whole_zone(root);
        let mut covered = BTreeMap::new();
        while prefixes.peek().is_some() {
            let node = self.try_get_node(&parent.zone)?.ok_or_else(|| {
                RaftError::InvalidState(format!("mount parent '{}' is unavailable", parent.zone))
            })?;
            let read = node.read_linearizable(|state| -> Result<_> {
                while let Some(prefix) = prefixes.next() {
                    let key = compose_zone_key(mount_point, &parent.subtree, prefix);
                    check_location(&covered, prefix, &parent.zone, &key)?;
                    if let Some(target) = mount_at(state, &key)? {
                        // A populated physical directory can survive a mount over it.
                        // Inspect only keys on the requested path, in this same quorum read.
                        if state.has_metadata_children(&key)? {
                            for suffix in prefixes.clone().chain([path]) {
                                let key = compose_zone_key(mount_point, &parent.subtree, suffix);
                                if mount_at(state, &key)?.is_some() {
                                    check_location(&covered, suffix, &parent.zone, &key)?;
                                    covered
                                        .entry(suffix)
                                        .or_insert_with(|| (parent.zone.clone(), key));
                                }
                            }
                        }
                        return Ok(Some((prefix, target)));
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
        check_location(&covered, path, &parent.zone, &key)?;
        Ok((parent.zone, key))
    }
}
