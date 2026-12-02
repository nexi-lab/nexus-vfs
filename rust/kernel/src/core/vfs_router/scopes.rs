//! Prefix-constrained scans over explicit mounts and applied zone declarations.
use super::{extract_zone_from_canonical, BackendRole, MountNamespace, VFSRouter, ZoneImage};
use contracts::mount::MountDecl;
use std::collections::BTreeSet;

impl VFSRouter {
    /// Visit root-visible mount surfaces that can contain a path with this prefix.
    pub(crate) fn visit_matching_mounts(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&str, Option<&MountDecl>) -> MountScan,
    ) {
        let namespace = self.mount_namespace.get();
        let local: Vec<_> = self
            .entries
            .iter()
            .filter_map(|entry| {
                if namespace.is_some() && entry.backend_role == BackendRole::ContentStorage {
                    return None;
                }
                let (zone, surface) = extract_zone_from_canonical(entry.key());
                (zone == contracts::ROOT_ZONE_ID && scope_intersects(&surface, prefix))
                    .then_some(surface)
            })
            .collect();
        for surface in local {
            if surface != "/" || namespace.is_none() {
                visit(&surface, None);
            }
        }
        if let Some(namespace) = namespace {
            namespace.visit_matching_mounts(prefix, visit);
        }
    }
}

/// The visitor can prove its own domain empty, or skip a whole spelling once its
/// result page is full. A skipped spelling gives no information about other aliases.
pub(crate) enum MountScan {
    Empty,
    MayContainRows,
    SkipSubtree,
}

impl MountNamespace {
    fn visit_matching_mounts(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&str, Option<&MountDecl>) -> MountScan,
    ) {
        type Branch = (String, String, String);
        enum Step {
            Enter(String, MountDecl),
            Leave(Branch),
        }
        let mut pending = vec![Step::Enter(
            "/".into(),
            MountDecl::whole_zone(contracts::ROOT_ZONE_ID),
        )];
        let mut active = BTreeSet::new();
        let mut empty = BTreeSet::new();
        let mut ancestors_empty = vec![true];
        while let Some(step) = pending.pop() {
            let (surface, target) = match step {
                Step::Enter(surface, target) => (surface, target),
                Step::Leave(branch) => {
                    active.remove(&branch);
                    if ancestors_empty.pop() == Some(true) {
                        empty.insert(branch);
                    } else if let Some(parent) = ancestors_empty.last_mut() {
                        *parent = false;
                    }
                    continue;
                }
            };
            let branch = (
                target.zone.clone(),
                target.subtree.clone(),
                prefix.strip_prefix(&surface).unwrap_or("").to_owned(),
            );
            if empty.contains(&branch) {
                continue;
            }
            let parent = ancestors_empty.last_mut().expect("root scan frame");
            if active.contains(&branch) {
                *parent = false;
                continue;
            }
            let vacant = match visit(&surface, Some(&target)) {
                MountScan::Empty => true,
                MountScan::MayContainRows => false,
                MountScan::SkipSubtree => {
                    *parent = false;
                    continue;
                }
            };
            let image = match (self.open_zone)(&target.zone, true) {
                Ok(ZoneImage::Ready(image)) => image,
                result => {
                    if let Err(error) = result {
                        tracing::warn!(%error, zone = %target.zone, "mount enumeration incomplete");
                    }
                    *parent = false;
                    continue;
                }
            };
            let guard = image.rows.read();
            let Some(rows) = guard.as_ref() else {
                *parent = false;
                continue;
            };
            active.insert(branch.clone());
            ancestors_empty.push(vacant);
            pending.push(Step::Leave(branch));
            for (mount, child) in rows.iter().rev() {
                if child.zone == target.zone {
                    continue;
                }
                if let Some(path) = super::project_zone_key(&surface, &target.subtree, mount) {
                    if scope_intersects(&path, prefix) {
                        pending.push(Step::Enter(path, child.clone()));
                    }
                }
            }
        }
    }
}

fn scope_intersects(surface: &str, prefix: &str) -> bool {
    surface == "/"
        || surface.starts_with(prefix)
        || prefix
            .strip_prefix(surface)
            .is_some_and(|s| s.starts_with('/'))
}
