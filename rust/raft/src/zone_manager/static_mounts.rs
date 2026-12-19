//! Locate a boot declaration in the published federation namespace.
use super::{bridge_block_on, MountDecl, RaftError, Result, ZoneManager};
use crate::raft::{mount_parent::Status, FullStateMachine};
use crate::zone_meta_store::compose_zone_key;
use std::collections::BTreeMap;

pub(super) fn ancestors(path: &str) -> impl Iterator<Item = &str> + Clone {
    path.match_indices('/').skip(1).map(|(end, _)| &path[..end])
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
        let Some(parent) = self.try_get_zone(&zone)? else {
            return Ok(false);
        };
        match bridge_block_on(
            self.rt().handle(),
            parent.publish_mount(
                &key,
                &target,
                &decl.subtree,
                crate::zone_handle::DeclarationMode::Reconcile,
            ),
        )? {
            Some(Status::Mounted) => {}
            Some(_) => return Ok(false),
            None => {
                if decl.subtree != contracts::VFS_ROOT
                    && !bridge_block_on(self.rt().handle(), target.ensure_directory(&decl.subtree))?
                {
                    return Ok(false);
                }
                self.write_mount_entry(&zone, &key, &decl.zone, &decl.subtree)?;
                self.ensure_links_count(&decl.zone, expected)?;
            }
        }
        Ok(true)
    }

    fn static_mount_parent(&self, root: &str, path: &str) -> Result<(String, String)> {
        let mut prefixes = ancestors(path).peekable();
        if prefixes.peek().is_none() {
            return Ok((
                root.to_owned(),
                compose_zone_key(contracts::VFS_ROOT, contracts::VFS_ROOT, path),
            ));
        }
        let node = |zone: &str| {
            self.try_get_node(zone)?.ok_or_else(|| {
                RaftError::InvalidState(format!("mount parent '{zone}' is unavailable"))
            })
        };
        let rt = self.rt().handle();
        let mut view = bridge_block_on(
            rt,
            node(root)?.confirmed_unless_released(FullStateMachine::namespace_view),
        )?;
        let mut mount_point = contracts::VFS_ROOT;
        let mut parent = MountDecl::whole_zone(root);
        let mut covered = BTreeMap::new();
        while let Some(prefix) = prefixes.next() {
            let key = compose_zone_key(mount_point, &parent.subtree, prefix);
            check_location(&covered, prefix, &parent.zone, &key)?;
            let Some(target) = view.mount_at(&key)? else {
                continue;
            };
            // A populated physical directory can survive a mount over it.
            // Only inspect keys on this path, at the same applied point as the grant.
            if view.has_children(&key)? {
                for suffix in prefixes.clone().chain([path]) {
                    let key = compose_zone_key(mount_point, &parent.subtree, suffix);
                    if view.mount_at(&key)?.is_some() {
                        check_location(&covered, suffix, &parent.zone, &key)?;
                        covered
                            .entry(suffix)
                            .or_insert_with(|| (parent.zone.clone(), key));
                    }
                }
            }
            if !target.is_driver_in(&parent.zone) {
                let slot =
                    view.routed_slot(&parent.zone, &key, Some((&target.zone, target.subtree())))?;
                drop(view);
                view = bridge_block_on(
                    rt,
                    node(&target.zone)?.read_published_mount(
                        &parent.zone,
                        &key,
                        &target.zone,
                        slot.as_ref(),
                        FullStateMachine::namespace_view,
                    ),
                )?;
            }
            mount_point = prefix;
            parent = target.into_target();
        }
        let key = compose_zone_key(mount_point, &parent.subtree, path);
        check_location(&covered, path, &parent.zone, &key)?;
        Ok((parent.zone, key))
    }
}
