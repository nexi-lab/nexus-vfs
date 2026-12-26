use super::drivers::{DriverHost, DriverSite, ZoneDrivers};
use crate::meta_store::{MetaStore, MetaStoreError};
use contracts::mount::MountDecl;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Target fields from an applied DT_MOUNT row. A driver installed in its owning
/// zone has no declared subtree. A published redirect can explicitly target "/".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedMount {
    pub zone: String,
    subtree: Option<String>,
}

impl AppliedMount {
    pub fn from_row(zone: String, subtree: String) -> Self {
        Self {
            zone,
            subtree: (!subtree.is_empty()).then_some(subtree),
        }
    }

    pub fn subtree(&self) -> &str {
        self.subtree.as_deref().unwrap_or(contracts::VFS_ROOT)
    }

    pub fn into_target(self) -> MountDecl {
        MountDecl {
            zone: self.zone,
            subtree: self
                .subtree
                .unwrap_or_else(|| contracts::VFS_ROOT.to_owned()),
        }
    }

    /// Whether the durable row declares a driver in this zone without redirecting to a subtree.
    pub fn is_driver_in(&self, owner: &str) -> bool {
        self.zone == owner && self.subtree.is_none()
    }
}

type Declarations = BTreeMap<String, AppliedMount>;
pub(super) type MountRows<'a> = parking_lot::RwLockReadGuard<'a, Option<Declarations>>;
/// The metadata and optional file publisher bound to the same mounted zone view.
pub struct MountedStorage {
    pub metadata: Arc<dyn MetaStore>,
    pub publisher: Option<Arc<dyn crate::abc::object_store::FilePublisher>>,
}

type OpenStorage = dyn Fn(&str, &str) -> Result<MountedStorage, MetaStoreError> + Send + Sync;

/// Physical mount selected by the parent at this point in a path walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountBinding {
    pub parent_id: [u8; 16],
    pub generation: u64,
    pub target_id: [u8; 16],
}

/// Continue a path walk in the exported subtree of the selected volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteMountPath {
    pub binding: MountBinding,
    pub parent_zone: String,
    pub slot: String,
    pub target_zone: String,
    pub surface: String,
    pub relative: String,
}

impl RemoteMountPath {
    pub fn visible_path(&self) -> String {
        if self.relative.is_empty() {
            self.surface.clone()
        } else {
            format!("{}/{}", self.surface.trim_end_matches('/'), self.relative)
        }
    }

    /// The zone that owns the path, where the parent's mount row names it:
    /// at the mount point. Below it the mounted zone may mount another, and
    /// only a member that holds the mounted zone resolves that.
    pub fn owner_at_mount_point(&self) -> Option<&str> {
        self.relative
            .is_empty()
            .then_some(self.target_zone.as_str())
    }

    /// The answer to an operation that needs the route of this mount on a
    /// member that does not serve it.
    pub fn not_served_here(&self) -> MetaStoreError {
        MetaStoreError::Unavailable(format!(
            "mount '{}:{}' selects remote volume '{}'",
            self.parent_zone, self.slot, self.target_zone
        ))
    }
}

pub enum ZoneImage {
    Ready(Arc<MountDeclarations>),
    Cold,
    Unhosted,
    Remote(MountBinding),
}
/// The parent instance and row through which the target was selected.
pub struct MountSource<'a> {
    pub zone: &'a str,
    pub image: &'a MountDeclarations,
    pub path: &'a str,
    pub subtree: &'a str,
}
/// The operations available to a namespace walker at this lookup.
pub enum ZoneLookup<'a> {
    Resident,
    Open,
    Through(MountSource<'a>),
}

type LookupResult = Result<ZoneImage, MetaStoreError>;
type OpenZone = dyn Fn(&str, ZoneLookup<'_>) -> LookupResult + Send + Sync;
type RouteReader = dyn FnMut(&str, ZoneLookup<'_>) -> LookupResult;

/// A projection of the applied mount rows of one live zone instance.
pub struct MountDeclarations {
    pub(super) rows: RwLock<Option<Declarations>>,
    pub(super) drivers: ZoneDrivers,
    pub(super) exports: super::exports::Exports,
    pub(super) store_identity: Option<usize>,
    open_storage: Box<OpenStorage>,
    generation: AtomicU64,
    projection: Arc<super::MountProjection>,
}

impl Default for MountDeclarations {
    fn default() -> Self {
        Self::for_store(
            Default::default(),
            None,
            Box::new(|_, _| {
                Err(MetaStoreError::Unavailable(
                    "mount storage is unavailable".into(),
                ))
            }),
        )
    }
}

impl MountDeclarations {
    /// Bind the applied declarations and storage adapters to one resident store.
    pub fn for_store(
        projection: Arc<super::MountProjection>,
        identity: Option<usize>,
        open_storage: Box<OpenStorage>,
    ) -> Self {
        Self {
            projection,
            store_identity: identity,
            open_storage,
            rows: Default::default(),
            drivers: Default::default(),
            exports: Default::default(),
            generation: Default::default(),
        }
    }

    pub(super) fn storage(
        &self,
        surface: &str,
        subtree: &str,
    ) -> Result<MountedStorage, MetaStoreError> {
        (self.open_storage)(surface, subtree)
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Whether a complete applied image has been published for this store.
    pub fn has_image(&self) -> bool {
        self.rows.read().is_some()
    }

    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Release);
        self.projection.invalidate();
    }

    pub fn retired(&self) {
        let mut guard = self.rows.write();
        let retired = guard.take();
        let bindings = self.drivers.take();
        let exports = self.exports.take();
        self.changed();
        drop(guard);
        drop((retired, bindings, exports));
    }

    pub fn replace(&self, rows: Declarations) {
        let mut guard = self.rows.write();
        let bindings = self.drivers.remove_changed(guard.as_ref(), &rows);
        let retired = guard.replace(rows);
        self.changed();
        drop(guard);
        drop((retired, bindings));
    }

    /// Returns whether this committed row changed the mount set.
    pub fn update(&self, path: &str, target: Option<&AppliedMount>) -> bool {
        if self.rows.read().as_ref().and_then(|rows| rows.get(path)) == target {
            return false;
        }
        let mut guard = self.rows.write();
        let Some(rows) = guard.as_mut() else {
            return false;
        };
        let previous = match target {
            Some(decl) => rows.insert(path.to_owned(), decl.clone()),
            None => rows.remove(path),
        };
        let changed = previous.as_ref() != target;
        if changed {
            let bindings = self.drivers.remove(path, previous.as_ref());
            self.changed();
            drop(guard);
            drop(bindings);
        }
        changed
    }
}

pub struct MountNamespace {
    pub(super) host: Arc<DriverHost>,
    pub(super) open_zone: Box<OpenZone>,
    begin_route: Box<dyn Fn() -> Box<RouteReader> + Send + Sync>,
    pub(super) projection: Arc<super::MountProjection>,
}

pub(super) enum Resolution {
    Remote(RemoteMountPath),
    Local,
    Driver(DriverSite),
    Federation {
        surface: String,
        target: MountDecl,
        image: Arc<MountDeclarations>,
        export: Option<super::exports::MountedExport>,
    },
}

impl MountNamespace {
    pub fn new(projection: Arc<super::MountProjection>, open_zone: Box<OpenZone>) -> Self {
        Self::with_route_reader(projection, move |_: &mut (), name, lookup| {
            open_zone(name, lookup)
        })
    }

    /// Each path walk owns its reader until it returns. Individual lookups start fresh.
    pub fn with_route_reader<S: Default + 'static>(
        projection: Arc<super::MountProjection>,
        read: impl Fn(&mut S, &str, ZoneLookup<'_>) -> LookupResult + Send + Sync + 'static,
    ) -> Self {
        let read = Arc::new(read);
        let once = read.clone();
        Self {
            projection,
            host: Default::default(),
            open_zone: Box::new(move |zone, lookup| once(&mut S::default(), zone, lookup)),
            begin_route: Box::new(move || {
                let read = read.clone();
                let mut state = S::default();
                Box::new(move |zone, lookup| read(&mut state, zone, lookup))
            }),
        }
    }

    pub(super) fn resolve(
        &self,
        path: &str,
        allow_open: bool,
    ) -> Result<Resolution, MetaStoreError> {
        self.walk_path(path, allow_open, |_, _| false)
    }

    pub(crate) fn root_declaration_store(
        &self,
        path: &str,
        installing_zone: Option<&str>,
    ) -> Result<Option<Arc<dyn MetaStore>>, MetaStoreError> {
        let root = contracts::ROOT_ZONE_ID;
        let ZoneImage::Ready(image) = (self.open_zone)(root, ZoneLookup::Open)? else {
            return Err(MetaStoreError::Unavailable(
                "root mount declarations are unavailable".into(),
            ));
        };
        if !installing_zone.is_some_and(|zone| zone != root) {
            let guard = image.rows.read();
            let rows = guard.as_ref().ok_or_else(|| {
                MetaStoreError::Unavailable("root mount declarations are unavailable".into())
            })?;
            if !rows.contains_key(path) {
                return Ok(None);
            }
        }
        Ok(Some(image.storage("/", "/")?.metadata))
    }

    pub(super) fn declares_mount(
        &self,
        path: &str,
        lookup_zone: &str,
    ) -> Result<bool, MetaStoreError> {
        let mut found = false;
        self.walk_path(path, true, |surface, scope| {
            found = surface == path && scope == lookup_zone;
            found
        })?;
        Ok(found)
    }

    fn walk_path(
        &self,
        path: &str,
        allow_open: bool,
        mut found: impl FnMut(&str, &str) -> bool,
    ) -> Result<Resolution, MetaStoreError> {
        self.walk_from(path, allow_open, None, &mut found)
    }

    pub(super) fn resume(
        &self,
        path: &RemoteMountPath,
        subtree: &str,
        storage_identity: usize,
    ) -> Result<Resolution, MetaStoreError> {
        let ZoneImage::Ready(image) = (self.open_zone)(&path.target_zone, ZoneLookup::Open)? else {
            return Err(MetaStoreError::Unavailable(
                "target mount image unavailable".into(),
            ));
        };
        if image.store_identity != Some(storage_identity) {
            return Err(MetaStoreError::Unavailable(
                "target mount instance changed".into(),
            ));
        }
        let target = MountDecl {
            zone: path.target_zone.clone(),
            subtree: subtree.into(),
        };
        self.walk_from(
            &path.relative,
            true,
            Some((&path.surface, target, image)),
            &mut |_, _| false,
        )
    }

    fn walk_from(
        &self,
        path: &str,
        allow_open: bool,
        start: Option<(&str, MountDecl, Arc<MountDeclarations>)>,
        found: &mut impl FnMut(&str, &str) -> bool,
    ) -> Result<Resolution, MetaStoreError> {
        let (mut zone, mut key, mut visible, mut selection, mut current) = match start {
            Some((surface, target, image)) => (
                target.zone.clone(),
                target.subtree.clone(),
                surface.trim_end_matches('/').to_string(),
                Some((surface.to_string(), target)),
                ZoneImage::Ready(image),
            ),
            None => {
                let root = contracts::ROOT_ZONE_ID;
                let lookup = if allow_open {
                    ZoneLookup::Open
                } else {
                    ZoneLookup::Resident
                };
                (
                    root.into(),
                    "/".into(),
                    String::new(),
                    None,
                    (self.open_zone)(root, lookup)?,
                )
            }
        };
        let mut components = path.split('/').filter(|c| !c.is_empty());
        let mut redirects = BTreeSet::new();
        let mut reader = None;
        loop {
            let ZoneImage::Ready(image) = current else {
                return Err(MetaStoreError::Unavailable(format!(
                    "mount declarations for zone {zone} are unavailable"
                )));
            };
            let guard = image.rows.read();
            let rows = guard.as_ref().ok_or_else(|| {
                MetaStoreError::Unavailable(format!(
                    "mount declarations for zone {zone} are unavailable"
                ))
            })?;
            loop {
                if let Some(target) = rows.get(&key) {
                    let surface = if visible.is_empty() { "/" } else { &visible };
                    let lookup_zone = if target.is_driver_in(&zone) {
                        &zone
                    } else {
                        contracts::ROOT_ZONE_ID
                    };
                    if found(surface, lookup_zone) {
                        return Ok(Resolution::Local);
                    }
                    if target.is_driver_in(&zone) {
                        return Ok(Resolution::Driver(DriverSite {
                            zone,
                            key,
                            surface: surface.to_owned(),
                            image: image.clone(),
                        }));
                    }
                    if !redirects.insert((zone.clone(), key.clone())) {
                        return Err(MetaStoreError::IOError(
                            "mount declarations contain a subtree cycle".into(),
                        ));
                    }
                    let target = target.clone().into_target();
                    drop(guard);
                    let source = MountSource {
                        zone: &zone,
                        image: &image,
                        path: &key,
                        subtree: &target.subtree,
                    };
                    current = if allow_open {
                        let read = reader.get_or_insert_with(|| (self.begin_route)());
                        read(&target.zone, ZoneLookup::Through(source))?
                    } else {
                        (self.open_zone)(&target.zone, ZoneLookup::Resident)?
                    };
                    if let ZoneImage::Remote(binding) = current {
                        return Ok(Resolution::Remote(RemoteMountPath {
                            binding,
                            parent_zone: zone,
                            slot: key,
                            target_zone: target.zone,
                            surface: surface.into(),
                            relative: components.collect::<Vec<_>>().join("/"),
                        }));
                    }
                    zone.clone_from(&target.zone);
                    key.clone_from(&target.subtree);
                    selection = Some((surface.to_owned(), target));
                    break;
                }
                let Some(component) = components.next() else {
                    return Ok(match selection {
                        Some((surface, target)) => {
                            let export = image.exports.find(&self.host, &key);
                            drop(guard);
                            Resolution::Federation {
                                surface,
                                target,
                                export,
                                image,
                            }
                        }
                        None => Resolution::Local,
                    });
                };
                redirects.clear();
                visible.push('/');
                visible.push_str(component);
                if key != "/" {
                    key.push('/');
                }
                key.push_str(component);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta_store::LocalMetaStore;
    use crate::vfs_router::VFSRouter;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn ordinary_routes_bind_storage_at_target_selection() {
        let projection = Arc::default();
        let root = Arc::new(MountDeclarations::default());
        root.replace(BTreeMap::from([(
            "/shelf".into(),
            AppliedMount::from_row("library".into(), "/editions".into()),
        )]));
        let stores: [Arc<dyn MetaStore>; 2] = std::array::from_fn(|_| {
            Arc::new(LocalMetaStore::in_memory().unwrap()) as Arc<dyn MetaStore>
        });
        let images = stores.each_ref().map(|store| {
            let store = store.clone();
            let image = Arc::new(MountDeclarations::for_store(
                Arc::clone(&projection),
                None,
                Box::new(move |surface, subtree| {
                    assert_eq!((surface, subtree), ("/shelf", "/editions"));
                    Ok(MountedStorage {
                        metadata: store.clone(),
                        publisher: None,
                    })
                }),
            ));
            image.replace(BTreeMap::new());
            image
        });
        let selections = Arc::new(AtomicUsize::new(0));
        // Each lookup returns the current instance and makes the next one visible.
        let selected = selections.clone();
        let namespace = MountNamespace::new(
            projection,
            Box::new(move |zone, _| {
                let image = match zone {
                    contracts::ROOT_ZONE_ID => &root,
                    "library" => &images[selected.fetch_add(1, Ordering::SeqCst).min(1)],
                    _ => return Ok(ZoneImage::Unhosted),
                };
                Ok(ZoneImage::Ready(image.clone()))
            }),
        );
        let router = VFSRouter::new();
        assert!(router.mount_namespace.set(Arc::new(namespace)).is_ok());
        for (index, (scope, expected)) in [contracts::ROOT_ZONE_ID, "library"]
            .into_iter()
            .zip(&stores)
            .enumerate()
        {
            let route = router.try_route("/shelf/title", scope).unwrap().unwrap();
            assert!(Arc::ptr_eq(&route.metastore.unwrap(), expected));
            assert_eq!(selections.load(Ordering::SeqCst), index + 1);
        }
    }

    #[test]
    fn a_nested_route_checks_each_parent_before_opening_its_child() {
        let root = Arc::new(MountDeclarations::default());
        let catalog = Arc::new(MountDeclarations::default());
        root.replace(BTreeMap::from([(
            "/public".into(),
            AppliedMount::from_row("catalog".into(), "/volumes".into()),
        )]));
        catalog.replace(BTreeMap::from([(
            "/volumes/shelf".into(),
            AppliedMount::from_row("library".into(), String::new()),
        )]));
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let namespace = MountNamespace::with_route_reader(
            Default::default(),
            move |previous: &mut Option<&'static str>, zone, lookup| match (zone, lookup) {
                ("root", ZoneLookup::Open) => Ok(ZoneImage::Ready(root.clone())),
                ("catalog", ZoneLookup::Through(source)) => {
                    assert!(previous.replace("catalog").is_none());
                    assert!(std::ptr::eq(source.image, root.as_ref()));
                    assert_eq!(
                        (source.zone, source.path, source.subtree),
                        ("root", "/public", "/volumes")
                    );
                    assert!(source.image.rows.try_write().is_some());
                    seen.fetch_add(1, Ordering::SeqCst);
                    Ok(ZoneImage::Ready(catalog.clone()))
                }
                ("library", ZoneLookup::Through(source)) => {
                    assert_eq!(previous.take(), Some("catalog"));
                    assert!(std::ptr::eq(source.image, catalog.as_ref()));
                    assert_eq!(
                        (source.zone, source.path, source.subtree),
                        ("catalog", "/volumes/shelf", "/")
                    );
                    assert!(source.image.rows.try_write().is_some());
                    seen.fetch_add(1, Ordering::SeqCst);
                    Err(MetaStoreError::Unavailable("target is catching up".into()))
                }
                _ => panic!("unexpected lookup for {zone}"),
            },
        );
        let router = VFSRouter::new();
        assert!(router.mount_namespace.set(Arc::new(namespace)).is_ok());
        router.add_mount("/private", "desktop", None, false);
        assert!(router
            .try_route("/private/title", "desktop")
            .unwrap()
            .is_some());
        for scope in [contracts::ROOT_ZONE_ID, "library"] {
            assert!(matches!(router.try_route("/public/shelf/title", scope),
                Err(MetaStoreError::Unavailable(message)) if message == "target is catching up"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }
}
