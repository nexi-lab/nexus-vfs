//! Prefix-constrained scans over explicit mounts and applied zone declarations.
use super::{
    canonicalize_mount_path, extract_zone_from_canonical, project_zone_key, MountDeclarations,
    MountNamespace, VFSRouter, ZoneImage,
};
use crate::meta_store::MetaStoreError;
use contracts::mount::MountDecl;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Bound, ControlFlow};
use std::sync::Arc;

type ScopeVisitor<'a> = dyn FnMut(Option<&str>, &str, Option<&MountDecl>) -> MountScan + 'a;

impl VFSRouter {
    pub(crate) fn has_visible_mount(&self, surface: &str, zone: &str) -> bool {
        let Some(namespace) = self.mount_namespace.get() else {
            return self.has(surface, zone);
        };
        if self
            .get(surface, zone)
            .is_some_and(|entry| entry.is_local_binding())
        {
            return true;
        }
        let path = format!("/{}", surface.trim_start_matches('/'));
        namespace
            .declares_mount(&path, zone)
            .unwrap_or_else(|error| {
                tracing::warn!(%error, %zone, %surface, "mount lookup incomplete");
                false
            })
    }

    /// Visit canonical keys without building the expanded mount list. Explicit bindings
    /// retain their lookup zone. A scope can be reached through more than one source.
    pub fn visit_mount_keys(
        &self,
        mut visit: impl FnMut(String) -> ControlFlow<()>,
    ) -> Result<(), MetaStoreError> {
        self.scan_scopes("", &mut |lookup, surface, _| {
            if let Some(zone) = lookup {
                if visit(canonicalize_mount_path(surface, zone)).is_break() {
                    return MountScan::Stop;
                }
            }
            MountScan::MayContainRows
        })
    }

    /// Visit root-visible mount surfaces that can contain a path with this prefix.
    pub(crate) fn visit_matching_mounts(
        &self,
        prefix: &str,
        mut visit: impl FnMut(&str, Option<&MountDecl>) -> MountScan,
    ) {
        if let Err(error) = self.scan_scopes(prefix, &mut |lookup, surface, decl| {
            if lookup.is_none_or(|zone| zone == contracts::ROOT_ZONE_ID) {
                visit(surface, decl)
            } else {
                MountScan::MayContainRows
            }
        }) {
            tracing::warn!(%error, "mount enumeration incomplete");
        }
    }

    // An absent lookup zone denotes the root traversal anchor, which can exist
    // before a host has registered its root driver.
    fn scan_scopes(
        &self,
        prefix: &str,
        visit: &mut ScopeVisitor<'_>,
    ) -> Result<(), MetaStoreError> {
        let revision = self
            .binding_revision
            .load(std::sync::atomic::Ordering::Acquire);
        let namespace = self.mount_namespace.get();
        let local: Vec<_> = self
            .entries
            .iter()
            .filter_map(|entry| {
                if !self.registered(&entry) {
                    return None;
                }
                let (zone, surface) = extract_zone_from_canonical(entry.key());
                scope_intersects(&surface, prefix).then_some((zone, surface))
            })
            .collect();
        for (zone, surface) in local {
            if matches!(visit(Some(&zone), &surface, None), MountScan::Stop) {
                return Ok(());
            }
        }
        if let Some(namespace) = namespace {
            namespace.scan(prefix, visit)?;
        }
        if self
            .binding_revision
            .load(std::sync::atomic::Ordering::Acquire)
            != revision
            || namespace.is_some() != self.mount_namespace.get().is_some()
        {
            return Err(MetaStoreError::Unavailable(
                "mount bindings changed during enumeration".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) enum MountScan {
    Empty,
    MayContainRows,
    SkipSubtree,
    Stop,
}

// Keep one cursor per active owner. A bounded request can stop even inside a very
// wide owner without allocating all its siblings or calling out under its row lock.
struct Children {
    image: Arc<MountDeclarations>,
    surface: String,
    target: MountDecl,
    last: Option<String>,
}

impl Children {
    fn next(
        &mut self,
        prefix: &str,
    ) -> Result<Option<(String, super::AppliedMount)>, MetaStoreError> {
        let guard = self.image.rows.read();
        let rows = guard
            .as_ref()
            .ok_or_else(|| unavailable(&self.target.zone))?;
        let base = if self.target.subtree.is_empty() {
            "/"
        } else {
            &self.target.subtree
        };
        let start = self
            .last
            .as_deref()
            .map_or(Bound::Included(base), Bound::Excluded);
        for (mount, child) in rows.range::<str, _>((start, Bound::Unbounded)) {
            if !mount.starts_with(base) {
                break;
            }
            let Some(path) = project_zone_key(&self.surface, base, mount) else {
                continue;
            };
            if !scope_intersects(&path, prefix) {
                continue;
            }
            // Forward lookup redirects at the first declared path in this subtree.
            let shadowed = mount != base
                && (rows.contains_key(base)
                    || mount.match_indices('/').any(|(index, _)| {
                        index > base.len() && rows.contains_key(&mount[..index])
                    }));
            if !shadowed {
                self.last = Some(mount.clone());
                return Ok(Some((path, child.clone())));
            }
        }
        Ok(None)
    }
}

fn unavailable(zone: &str) -> MetaStoreError {
    MetaStoreError::Unavailable(format!(
        "mount declarations for zone {zone} are unavailable"
    ))
}

/// A complete enumeration must still refer to the same local group instances
/// and applied declarations when its last row is read.
#[derive(Default)]
struct Images(BTreeMap<String, Option<(Arc<MountDeclarations>, u64)>>);

impl Images {
    fn open(
        &mut self,
        ns: &MountNamespace,
        zone: &str,
    ) -> Result<Option<Arc<MountDeclarations>>, MetaStoreError> {
        if let Some(seen) = self.0.get(zone) {
            return Ok(seen.as_ref().map(|(image, _)| image.clone()));
        }
        let image = match (ns.open_zone)(zone, super::ZoneLookup::Open)? {
            ZoneImage::Ready(image) => Some(image),
            ZoneImage::Unhosted | ZoneImage::Remote(_) => None,
            ZoneImage::Cold => return Err(unavailable(zone)),
        };
        self.0.insert(
            zone.to_owned(),
            image
                .as_ref()
                .map(|image| (image.clone(), image.generation())),
        );
        Ok(image)
    }

    fn verify(&self, ns: &MountNamespace) -> Result<(), MetaStoreError> {
        for (zone, seen) in &self.0 {
            match (seen, (ns.open_zone)(zone, super::ZoneLookup::Resident)?) {
                (None, ZoneImage::Unhosted) => {}
                (Some((image, generation)), ZoneImage::Ready(current))
                    if Arc::ptr_eq(image, &current) && image.generation() == *generation => {}
                _ => {
                    return Err(MetaStoreError::Unavailable(format!(
                        "mounts changed in zone {zone} during enumeration"
                    )))
                }
            }
        }
        Ok(())
    }
}

impl MountNamespace {
    fn scan(&self, prefix: &str, visit: &mut ScopeVisitor<'_>) -> Result<(), MetaStoreError> {
        type Branch = (String, String, String);
        enum Step {
            Enter(String, MountDecl),
            Children(Children),
            Leave(Branch),
        }
        let mut pending = vec![Step::Enter(
            "/".into(),
            MountDecl::whole_zone(contracts::ROOT_ZONE_ID),
        )];
        let mut active = BTreeSet::new();
        let mut empty = BTreeSet::new();
        let mut ancestors_empty = vec![true];
        let mut fault = None;
        let mut images = Images::default();
        while let Some(step) = pending.pop() {
            let (surface, target) = match step {
                Step::Enter(surface, target) => (surface, target),
                Step::Children(mut children) => {
                    match children.next(prefix) {
                        Ok(Some((path, child))) => {
                            let driver = child.is_driver_in(&children.target.zone);
                            let child = child.into_target();
                            pending.push(Step::Children(children));
                            if driver {
                                let action = visit(Some(&child.zone), &path, Some(&child));
                                if matches!(action, MountScan::Stop) {
                                    return Ok(());
                                }
                                if !matches!(action, MountScan::Empty) {
                                    *ancestors_empty.last_mut().expect("active mount") = false;
                                }
                            } else {
                                pending.push(Step::Enter(path, child));
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            fault.get_or_insert(error);
                            *ancestors_empty.last_mut().expect("active mount") = false;
                        }
                    }
                    continue;
                }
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
            let lookup = (!active.is_empty()).then_some(contracts::ROOT_ZONE_ID);
            let vacant = match visit(lookup, &surface, Some(&target)) {
                MountScan::Empty => true,
                MountScan::MayContainRows => false,
                MountScan::SkipSubtree => {
                    *parent = false;
                    continue;
                }
                MountScan::Stop => return Ok(()),
            };
            if !active.insert(branch.clone()) {
                fault.get_or_insert_with(|| {
                    MetaStoreError::IOError(format!("mount declaration cycle at {surface}"))
                });
                *parent = false;
                continue;
            }
            let image = match images.open(self, &target.zone) {
                Ok(Some(image)) => image,
                other => {
                    if let Err(error) = other {
                        fault.get_or_insert(error);
                    }
                    *parent = false;
                    active.remove(&branch);
                    continue;
                }
            };
            ancestors_empty.push(vacant);
            pending.push(Step::Leave(branch));
            pending.push(Step::Children(Children {
                image,
                surface,
                target,
                last: None,
            }));
        }
        if let Some(error) = fault {
            return Err(error);
        }
        images.verify(self)
    }
}

fn scope_intersects(surface: &str, prefix: &str) -> bool {
    surface == "/"
        || surface.starts_with(prefix)
        || prefix
            .strip_prefix(surface)
            .is_some_and(|s| s.starts_with('/'))
}
