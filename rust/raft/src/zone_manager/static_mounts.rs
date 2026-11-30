//! Resolve the complete declaration once so every retry addresses the same zone and key.

use super::{decode_file_metadata, encode_file_metadata, MountDecl, DT_DIR, DT_MOUNT};
use crate::raft::{FullStateMachine, RaftError, Result};
use crate::zone_meta_store::{compose_zone_key, subtree_or_whole_zone};
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Publication {
    Required,
    Installed,
}

pub(super) struct StagedMount {
    pub(super) decl: MountDecl,
    pub(super) parent: Option<String>,
    pub(super) key: String,
    pub(super) expected_links: i64,
}

impl StagedMount {
    pub(super) fn publication(
        &self,
        sm: &FullStateMachine,
        global_path: &str,
        parent_zone: &str,
    ) -> Result<Publication> {
        let existing = sm.get_metadata(&self.key)?;
        if let Some(bytes) = &existing {
            let row = decode_file_metadata(bytes).map_err(|e| {
                RaftError::InvalidState(format!("decode mount point at {}: {e}", self.key))
            })?;
            if row.entry_type == DT_MOUNT
                && row.target_zone_id == self.decl.zone
                && subtree_or_whole_zone(&row.target_subtree) == self.decl.subtree
            {
                return Ok(Publication::Installed);
            }
        }
        if self.parent.is_some() {
            // An interrupted static mount may have left this exact empty
            // directory. Other directory images may carry ACLs or ownership.
            let occupied = existing
                .is_some_and(|row| row != encode_file_metadata(&self.key, DT_DIR, parent_zone, ""));
            if occupied || sm.has_metadata_children(&self.key)? {
                return Err(RaftError::Config(format!(
                    "static mount {global_path} would hide existing entries in {parent_zone} at {}; keep the existing layout until its contents have been transferred and verified in {}",
                    self.key, self.decl.zone
                )));
            }
        }
        Ok(Publication::Required)
    }
}

/// Serialize staging and reconciliation while allowing observers to inspect
/// pending work during a Raft proposal.
#[derive(Default)]
pub(super) struct StaticMounts {
    writer: Mutex<()>,
    pending: RwLock<BTreeMap<String, Arc<StagedMount>>>,
}

impl StaticMounts {
    pub(super) fn replace(&self, declared: BTreeMap<String, MountDecl>) {
        let mut counts = BTreeMap::new();
        for decl in declared.values() {
            *counts.entry(&decl.zone).or_insert(0) += 1;
        }
        let mut pending = BTreeMap::new();
        for (path, decl) in &declared {
            let parent = path.rmatch_indices('/').find_map(|(offset, _)| {
                let prefix = if offset == 0 { "/" } else { &path[..offset] };
                if prefix == path {
                    return None;
                }
                declared.get(prefix).map(|ancestor| (prefix, ancestor))
            });
            let (parent, key) = match parent {
                Some((prefix, ancestor)) => (
                    Some(ancestor.zone.clone()),
                    compose_zone_key(prefix, &ancestor.subtree, path),
                ),
                None => (None, path.clone()),
            };
            pending.insert(
                path.clone(),
                Arc::new(StagedMount {
                    decl: decl.clone(),
                    parent,
                    key,
                    expected_links: counts[&decl.zone],
                }),
            );
        }
        let _writer = self.writer.lock();
        *self.pending.write() = pending;
    }

    pub(super) fn pending(&self) -> BTreeMap<String, MountDecl> {
        self.pending
            .read()
            .iter()
            .map(|(p, m)| (p.clone(), m.decl.clone()))
            .collect()
    }

    pub(super) fn reconcile(
        &self,
        mut inspect: impl FnMut(&str, &StagedMount) -> Result<Option<Publication>>,
        mut apply: impl FnMut(&str, &StagedMount, Publication) -> Result<bool>,
    ) -> Result<bool> {
        let _writer = self.writer.lock();
        let batch = self.pending.read().clone();
        let total = batch.len();
        if total == 0 {
            return Ok(true);
        }
        let mut prepared = Vec::with_capacity(total);
        for (path, mount) in batch {
            let Some(publication) = inspect(&path, &mount)? else {
                return Ok(false);
            };
            prepared.push((path, mount, publication));
        }
        // Publish parents first, after checking the whole pending declaration.
        for (path, mount, publication) in prepared {
            if apply(&path, &mount, publication)? {
                self.pending.write().remove(&path);
            }
        }
        let remaining = self.pending.read().len();
        if remaining == 0 {
            tracing::info!(
                "Static topology applied: {} mounts via raft consensus",
                total
            );
        } else {
            tracing::info!(
                "Topology progress: {}/{} mounts applied, {} pending",
                total - remaining,
                total,
                remaining
            );
        }
        Ok(remaining == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_preserves_the_nearest_ancestor_subtree_and_all_declared_links() {
        let plan = StaticMounts::default();
        plan.replace(BTreeMap::from([
            ("/".into(), MountDecl::whole_zone("top")),
            ("/org".into(), MountDecl::subtree_of("org", "/groups")),
            ("/org/team".into(), MountDecl::whole_zone("team")),
            ("/org-extra".into(), MountDecl::whole_zone("team")),
        ]));
        assert!(!plan
            .reconcile(
                |_, _| Ok(Some(Publication::Required)),
                |path, mount, _| {
                    match path {
                        "/" => assert_eq!(mount.parent, None),
                        "/org-extra" => {
                            assert_eq!(mount.parent.as_deref(), Some("top"));
                            assert_eq!(mount.key, "/org-extra");
                        }
                        _ => {}
                    }
                    Ok(path != "/org/team")
                }
            )
            .unwrap());
        assert!(plan
            .reconcile(
                |_, _| Ok(Some(Publication::Required)),
                |path, mount, _| {
                    assert_eq!(path, "/org/team");
                    assert_eq!(mount.parent.as_deref(), Some("org"));
                    assert_eq!(mount.key, "/groups/team");
                    assert_eq!(mount.expected_links, 2);
                    Ok(true)
                }
            )
            .unwrap());
    }
}
