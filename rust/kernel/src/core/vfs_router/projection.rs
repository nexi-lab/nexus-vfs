//! Reverse lookup over direct declarations of reachable, locally hosted zones.
use super::namespace::{MountNamespace, ZoneImage};
use super::{project_zone_key, RouteResult, VFSRouter};
use crate::meta_store::MetaStoreError;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Default)]
struct CachedProjection {
    revision: u64,
    index: Option<Arc<Index>>,
}

/// Shared by the zone manager's resident images and attached kernel routers.
#[derive(Default)]
pub struct MountProjection(RwLock<CachedProjection>);

impl MountProjection {
    pub fn invalidate(&self) {
        let mut state = self.0.write();
        state.revision = state.revision.saturating_add(1);
        let previous = state.index.take();
        drop(state);
        drop(previous);
    }
}

#[derive(Clone)]
struct Parent {
    owner: String,
    mount: String,
    subtree: String,
}

#[derive(Clone, Default)]
struct Index {
    discovered: BTreeSet<String>,
    parents: BTreeMap<String, Vec<Parent>>,
    cold: BTreeSet<String>,
}

impl Index {
    fn read(namespace: &MountNamespace) -> Result<Self, MetaStoreError> {
        let mut index = Self::default();
        index.explore(namespace, contracts::ROOT_ZONE_ID.to_owned(), false)?;
        Ok(index)
    }

    /// Inspect each known owner once. Only a requested frontier owner may open.
    fn explore(
        &mut self,
        namespace: &MountNamespace,
        start: String,
        open_start: bool,
    ) -> Result<bool, MetaStoreError> {
        let mut pending = vec![(start, open_start)];
        let mut added = false;
        while let Some((owner, open)) = pending.pop() {
            if !self.discovered.insert(owner.clone()) {
                continue;
            }
            let state = (namespace.open_zone)(
                &owner,
                if open {
                    super::ZoneLookup::Open
                } else {
                    super::ZoneLookup::Resident
                },
            )?;
            let guard = match &state {
                ZoneImage::Unhosted | ZoneImage::Remote(_) => continue,
                ZoneImage::Ready(image) => Some(image.rows.read()),
                ZoneImage::Cold => None,
            };
            let Some(rows) = guard.as_deref().and_then(Option::as_ref) else {
                if open {
                    return Err(MetaStoreError::Unavailable(format!(
                        "mount declarations for zone {owner} are initializing"
                    )));
                }
                self.cold.insert(owner);
                continue;
            };
            for (mount, target) in rows {
                if target.is_driver_in(&owner) {
                    continue;
                }
                self.parents
                    .entry(target.zone.clone())
                    .or_default()
                    .push(Parent {
                        owner: owner.clone(),
                        mount: mount.clone(),
                        subtree: target.subtree().to_owned(),
                    });
                pending.push((target.zone.clone(), false));
                added = true;
            }
        }
        Ok(added)
    }
}

/// Each frame represents the owner path produced by a direct mount on this branch.
struct Frame {
    zone: String,
    path: String,
    mount: Option<String>,
    next_parent: usize,
}

struct VisiblePaths {
    index: Arc<Index>,
    frames: Vec<Frame>,
}

impl VisiblePaths {
    fn new(index: Arc<Index>, zone: &str, key: &str) -> Self {
        Self {
            index,
            frames: vec![Frame {
                zone: zone.into(),
                path: key.into(),
                mount: None,
                next_parent: 0,
            }],
        }
    }
}

impl Iterator for VisiblePaths {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        loop {
            let frame = self.frames.last_mut()?;
            if frame.zone == contracts::ROOT_ZONE_ID {
                return self.frames.pop().map(|f| f.path);
            }
            let Some(parent) = self
                .index
                .parents
                .get(&frame.zone)
                .and_then(|parents| parents.get(frame.next_parent))
            else {
                self.frames.pop();
                continue;
            };
            frame.next_parent += 1;
            let Some(path) = project_zone_key(&parent.mount, &parent.subtree, &frame.path) else {
                continue;
            };
            if self
                .frames
                .iter()
                .any(|f| f.zone == parent.owner && f.mount.as_ref() == Some(&parent.mount))
            {
                continue;
            }
            self.frames.push(Frame {
                zone: parent.owner.clone(),
                mount: Some(parent.mount.clone()),
                path,
                next_parent: 0,
            });
        }
    }
}

impl MountNamespace {
    fn resident_index(&self) -> Result<Arc<Index>, MetaStoreError> {
        let revision = {
            let state = self.projection.0.read();
            if let Some(index) = &state.index {
                return Ok(index.clone());
            }
            state.revision
        };
        // Looking up a resident image takes a registry guard. Keep that outside
        // the projection lock, including while another thread is retiring a group.
        let index = Arc::new(Index::read(self)?);
        let mut state = self.projection.0.write();
        if revision != u64::MAX && state.revision == revision {
            state.index = Some(index.clone());
        }
        Ok(index)
    }
}

pub(crate) struct ProjectedRoute {
    pub lookup_zone: String,
    pub visible: String,
    pub route: RouteResult,
}

/// Produces usable local spellings first. Cold owners are opened on demand,
/// after the caller has consumed the available candidates.
pub(crate) struct ZoneRoutes<'a> {
    router: &'a VFSRouter,
    zone: &'a str,
    key: &'a str,
    pending: BTreeSet<(String, String)>,
    visited: BTreeSet<(String, String)>,
    paths: Option<VisiblePaths>,
    fault: Option<MetaStoreError>,
}

impl<'a> ZoneRoutes<'a> {
    pub(super) fn new(router: &'a VFSRouter, zone: &'a str, key: &'a str) -> Self {
        let mut search = Self {
            router,
            zone,
            key,
            pending: router.driver_paths(zone, key),
            visited: Default::default(),
            paths: None,
            fault: None,
        };
        if let Some(ns) = router.mount_namespace.get() {
            match ns.resident_index() {
                Ok(index) => search.paths = Some(VisiblePaths::new(index, zone, key)),
                Err(error) => search.fault = Some(error),
            }
        }
        search
    }
}

impl Iterator for ZoneRoutes<'_> {
    type Item = Result<ProjectedRoute, MetaStoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            while let Some((lookup_zone, visible)) = self.pending.pop_first().or_else(|| {
                self.paths
                    .as_mut()?
                    .next()
                    .map(|p| (contracts::ROOT_ZONE_ID.to_owned(), p))
            }) {
                if !self.visited.insert((lookup_zone.clone(), visible.clone())) {
                    continue;
                }
                match self.router.try_route(&visible, &lookup_zone) {
                    Ok(Some(route))
                        if route.zone_id == self.zone
                            && route.logical_path(&visible) == self.key =>
                    {
                        return Some(Ok(ProjectedRoute {
                            lookup_zone,
                            visible,
                            route,
                        }))
                    }
                    Err(error) => {
                        self.fault = Some(error);
                    }
                    _ => {}
                }
            }
            let (Some(paths), Some(namespace)) =
                (&mut self.paths, self.router.mount_namespace.get())
            else {
                return self.fault.take().map(Err);
            };
            if paths.index.cold.is_empty() {
                return self.fault.take().map(Err);
            }
            // A reader extends a private copy as groups open. A newly applied image
            // invalidates the shared cache; this evolving snapshot stays local.
            let index = Arc::make_mut(&mut paths.index);
            let owner = index.cold.pop_first().expect("non-empty frontier");
            index.discovered.remove(&owner);
            match index.explore(namespace, owner, true) {
                Ok(true) => paths.frames.push(Frame {
                    zone: self.zone.to_owned(),
                    path: self.key.to_owned(),
                    mount: None,
                    next_parent: 0,
                }),
                Ok(false) => {}
                Err(error) => self.fault = Some(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::meta_store::LocalMetaStore;
    use crate::core::vfs_router::MountDeclarations;
    use crate::vfs_router::AppliedMount;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    struct Fixture {
        router: VFSRouter,
        images: BTreeMap<String, Arc<MountDeclarations>>,
        probes: Arc<AtomicUsize>,
        opens: Arc<AtomicUsize>,
    }

    fn fixture(
        rows: BTreeMap<String, BTreeMap<String, AppliedMount>>,
        cold: BTreeSet<String>,
    ) -> Fixture {
        let projection = Arc::new(MountProjection::default());
        let store = Arc::new(LocalMetaStore::in_memory().unwrap());
        let images: BTreeMap<_, _> = rows
            .into_iter()
            .map(|(zone, rows)| {
                let store = store.clone();
                let image = Arc::new(MountDeclarations::for_store(
                    projection.clone(),
                    None,
                    Box::new(move |_, _| {
                        Ok(super::super::MountedStorage {
                            metadata: store.clone(),
                            publisher: None,
                        })
                    }),
                ));
                image.replace(rows);
                (zone, image)
            })
            .collect();
        let local = images.clone();
        let probes = Arc::new(AtomicUsize::new(0));
        let opens = Arc::new(AtomicUsize::new(0));
        let count = probes.clone();
        let opened = opens.clone();
        let revisions = projection.clone();
        let cold = parking_lot::Mutex::new(cold);
        let ns = MountNamespace::new(
            projection,
            Box::new(move |zone, lookup| {
                let open = !matches!(lookup, crate::vfs_router::ZoneLookup::Resident);
                count.fetch_add(1, Ordering::Relaxed);
                let Some(image) = local.get(zone) else {
                    return Ok(ZoneImage::Unhosted);
                };
                let mut cold = cold.lock();
                if cold.contains(zone) {
                    if !open {
                        return Ok(ZoneImage::Cold);
                    }
                    cold.remove(zone);
                    revisions.invalidate();
                    opened.fetch_add(1, Ordering::Relaxed);
                }
                Ok(ZoneImage::Ready(image.clone()))
            }),
        );
        let router = VFSRouter::new();
        assert!(router.mount_namespace.set(Arc::new(ns)).is_ok());
        Fixture {
            router,
            images,
            probes,
            opens,
        }
    }

    fn mount(zone: &str, subtree: &str) -> AppliedMount {
        AppliedMount::from_row(zone.into(), subtree.into())
    }

    #[test]
    fn surviving_subtree_aliases_exclude_shadowed_paths_and_reflect_replacement() {
        let rows = BTreeMap::from([
            (
                "root".into(),
                BTreeMap::from([
                    ("/guide".into(), mount("books", "/ed")),
                    ("/manual".into(), mount("books", "/ed")),
                    ("/guide/hidden".into(), mount("notes", "/2026")),
                ]),
            ),
            (
                "books".into(),
                BTreeMap::from([("/ed/ch".into(), mount("notes", "/2026"))]),
            ),
            ("notes".into(), BTreeMap::new()),
        ]);
        let f = fixture(rows, BTreeSet::new());
        let paths = |p| {
            f.router
                .project_zone_path("notes", p)
                .into_iter()
                .map(|(_, p)| p)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paths("/2026/title"),
            ["/guide/ch/title", "/manual/ch/title"]
        );
        assert!(paths("/20260/title").is_empty());
        let root = &f.images["root"];
        root.update("/guide", None);
        assert_eq!(
            paths("/2026/title"),
            ["/guide/hidden/title", "/manual/ch/title"]
        );
        root.replace(BTreeMap::from([("/new".into(), mount("books", "/ed"))]));
        assert_eq!(paths("/2026/title"), ["/new/ch/title"]);
    }

    fn diamond(depth: usize) -> (Fixture, String) {
        let mut rows = BTreeMap::new();
        let mut owner = "root".to_owned();
        for level in 0..depth {
            let child = format!("books{level}");
            rows.insert(
                owner,
                BTreeMap::from([
                    ("/a".into(), mount(&child, "/")),
                    ("/b".into(), mount(&child, "/")),
                ]),
            );
            owner = child;
        }
        rows.insert(owner.clone(), BTreeMap::new());
        (fixture(rows, BTreeSet::new()), owner)
    }

    #[test]
    fn first_addressed_read_walks_one_branch_of_a_million_path_diamond() {
        let depth = 20;
        let (f, owner) = diamond(depth);
        let start = Instant::now();
        let hit = f
            .router
            .zone_routes(&owner, "/title")
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(hit.visible, format!("{}/title", "/a".repeat(depth)));
        let first = f.probes.load(Ordering::Relaxed);
        let warm = f
            .router
            .zone_routes(&owner, "/title")
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(warm.visible, hit.visible);
        let next = f.probes.load(Ordering::Relaxed) - first;
        assert!(first <= 2 * (depth + 1) && next <= depth + 1);
        println!(
            "diamond paths={} first_probes={first} warm_probes={next} total_us={}",
            1 << depth,
            start.elapsed().as_micros()
        );
    }

    #[test]
    fn a_registry_walk_reports_a_mount_image_replaced_during_enumeration() {
        let f = fixture(
            BTreeMap::from([(
                "root".into(),
                BTreeMap::from([
                    ("/a".into(), mount("first", "/")),
                    ("/b".into(), mount("second", "/")),
                ]),
            )]),
            BTreeSet::new(),
        );
        let mut seen = Vec::new();
        let listing = f.router.visit_mount_keys(|name| {
            if name == "/root/a" {
                f.images["root"].replace(BTreeMap::from([("/c".into(), mount("third", "/"))]));
            }
            seen.push(name);
            std::ops::ControlFlow::Continue(())
        });
        assert!(
            matches!(listing, Err(MetaStoreError::Unavailable(_))),
            "{listing:?}: {seen:?}"
        );
        assert_eq!(f.router.canonical_keys(), ["/root/c"]);
    }

    #[test]
    fn registry_uses_the_first_mount_boundary_and_driver_lookup_zone() {
        let f = fixture(
            BTreeMap::from([
                (
                    "root".into(),
                    BTreeMap::from([
                        ("/guide".into(), mount("library", "/books")),
                        ("/guide/hidden".into(), mount("former", "/")),
                    ]),
                ),
                (
                    "library".into(),
                    BTreeMap::from([
                        ("/books/disk".into(), mount("library", "")),
                        ("/books/disk/hidden".into(), mount("former", "/")),
                        ("/books/remote".into(), mount("elsewhere", "/")),
                        ("/bookshelf".into(), mount("unrelated", "/")),
                    ]),
                ),
            ]),
            BTreeSet::new(),
        );
        f.router.add_mount("/disk", "desktop", None, false);
        assert_eq!(
            f.router.canonical_keys(),
            [
                "/desktop/disk",
                "/library/guide/disk",
                "/root/guide",
                "/root/guide/remote",
            ]
        );
        assert!(f.router.has_visible_mount("/guide/disk", "library"));
        assert!(!f.router.has_visible_mount("/guide/disk", "root"));
        assert!(f.router.has_visible_mount("/guide/remote", "root"));
        assert!(!f.router.has_visible_mount("/guide/hidden", "root"));
    }

    #[test]
    fn stopping_the_registry_visitor_leaves_unvisited_aliases_unopened() {
        let (f, _) = diamond(20);
        let mut emitted = 0;
        f.router
            .visit_mount_keys(|_| {
                emitted += 1;
                if emitted == 32 {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .unwrap();
        let probes = f.probes.load(Ordering::Relaxed);
        assert_eq!(emitted, 32);
        assert!(probes <= 21, "{probes}");
    }

    #[test]
    fn replacing_an_explicit_binding_reports_an_incomplete_inventory() {
        let router = VFSRouter::new();
        router.add_mount("/old", "desktop", None, false);
        let result = router.visit_mount_keys(|_| {
            router.remove("/old", "desktop");
            router.add_mount("/new", "desktop", None, false);
            std::ops::ControlFlow::Continue(())
        });
        assert!(matches!(result, Err(MetaStoreError::Unavailable(_))));
        assert_eq!(router.canonical_keys(), ["/desktop/new"]);
    }

    #[test]
    fn an_empty_mount_scan_reuses_equivalent_subtrees() {
        let depth = 14;
        let (f, _) = diamond(depth);
        let mut scopes = 0;
        f.router.visit_matching_mounts("", |_, _| {
            scopes += 1;
            super::super::MountScan::Empty
        });
        println!("empty_mount_scan depth={depth} scopes={scopes}");
        assert!(scopes <= 2 * depth + 1);
    }

    #[test]
    fn known_spelling_does_not_open_unrelated_cold_owners() {
        let mut roots = BTreeMap::new();
        let mut rows = BTreeMap::new();
        let mut cold = BTreeSet::new();
        let target = "manuals";
        for i in 0..128 {
            let zone = format!("books{i:03}");
            roots.insert(format!("/{zone}"), mount(&zone, "/"));
            let children = if i == 127 {
                BTreeMap::from([("/handbook".into(), mount(target, "/"))])
            } else {
                BTreeMap::new()
            };
            rows.insert(zone.clone(), children);
            cold.insert(zone);
        }
        roots.insert("/current".into(), mount(target, "/"));
        rows.insert("root".into(), roots);
        rows.insert(target.into(), BTreeMap::new());
        let f = fixture(rows, cold);
        let hit = f
            .router
            .zone_routes(target, "/title")
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(hit.visible, "/current/title");
        assert_eq!(f.opens.load(Ordering::Relaxed), 0);
        f.images["root"].update("/current", None);
        let before = f.probes.load(Ordering::Relaxed);
        let hit = f
            .router
            .zone_routes(target, "/title")
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(hit.visible, "/books127/handbook/title");
        let probes = f.probes.load(Ordering::Relaxed) - before;
        assert!(
            probes <= 3 * 128 + 10,
            "cold owners were scanned repeatedly: {probes}"
        );
        println!(
            "cold_recovery sibling_owners=128 opened={} probes={probes}",
            f.opens.load(Ordering::Relaxed)
        );
    }
}
