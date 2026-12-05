use super::drivers::{DriverHost, DriverSite, ZoneDrivers};
use crate::meta_store::{MetaStore, MetaStoreError};
use contracts::mount::MountDecl;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

type Declarations = BTreeMap<String, MountDecl>;
pub(super) type MountRows<'a> = parking_lot::RwLockReadGuard<'a, Option<Declarations>>;
/// The metadata and optional file publisher bound to the same mounted zone view.
pub struct MountedStorage {
    pub metadata: Arc<dyn MetaStore>,
    pub publisher: Option<Arc<dyn crate::abc::object_store::FilePublisher>>,
}

type OpenStorage = dyn Fn(&str, &str, &str) -> Result<MountedStorage, MetaStoreError> + Send + Sync;

pub enum ZoneImage {
    Ready(Arc<MountDeclarations>),
    Cold,
    Unhosted,
}
type OpenZone = dyn Fn(&str, bool) -> Result<ZoneImage, MetaStoreError> + Send + Sync;

/// A projection of the applied mount rows of one live zone instance.
#[derive(Default)]
pub struct MountDeclarations {
    pub(super) rows: RwLock<Option<Declarations>>,
    pub(super) drivers: ZoneDrivers,
    pub(super) exports: super::exports::Exports,
    pub(super) store_identity: Option<usize>,
    generation: AtomicU64,
    projection: Arc<super::MountProjection>,
}

impl MountDeclarations {
    pub fn new(projection: Arc<super::MountProjection>) -> Self {
        Self {
            rows: Default::default(),
            drivers: Default::default(),
            exports: Default::default(),
            store_identity: None,
            generation: Default::default(),
            projection,
        }
    }
    pub fn for_store(projection: Arc<super::MountProjection>, identity: usize) -> Self {
        Self {
            store_identity: Some(identity),
            ..Self::new(projection)
        }
    }

    pub fn store_identity(&self) -> Option<usize> {
        self.store_identity
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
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
    pub fn update(&self, path: &str, target: Option<&MountDecl>) -> bool {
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
    pub(super) install_export: parking_lot::Mutex<()>,
    pub(super) open_zone: Box<OpenZone>,
    pub(super) projection: Arc<super::MountProjection>,
    pub(super) open_storage: Box<OpenStorage>,
}

pub(super) enum Resolution {
    Local,
    Driver(DriverSite),
    Federation {
        surface: String,
        target: MountDecl,
        export: Option<super::exports::MountedExport>,
    },
}

impl MountNamespace {
    pub fn new(
        projection: Arc<super::MountProjection>,
        open_zone: Box<OpenZone>,
        open_storage: Box<OpenStorage>,
    ) -> Self {
        Self {
            projection,
            host: Default::default(),
            install_export: Default::default(),
            open_zone,
            open_storage,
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
        if !installing_zone.is_some_and(|zone| zone != root) {
            let ZoneImage::Ready(image) = (self.open_zone)(root, true)? else {
                return Err(MetaStoreError::Unavailable(
                    "root mount declarations are unavailable".into(),
                ));
            };
            let guard = image.rows.read();
            let rows = guard.as_ref().ok_or_else(|| {
                MetaStoreError::Unavailable("root mount declarations are unavailable".into())
            })?;
            if !rows.contains_key(path) {
                return Ok(None);
            }
        }
        Ok(Some((self.open_storage)(root, "/", "/")?.metadata))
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
        let mut zone = contracts::ROOT_ZONE_ID.to_owned();
        let mut key = String::from("/");
        let mut visible = String::new();
        let mut selection = None;
        let mut components = path.split('/').filter(|c| !c.is_empty());
        let mut redirects = BTreeSet::new();
        loop {
            let ZoneImage::Ready(image) = (self.open_zone)(&zone, allow_open)? else {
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
                    let lookup_zone = if target.zone == zone {
                        &zone
                    } else {
                        contracts::ROOT_ZONE_ID
                    };
                    if found(surface, lookup_zone) {
                        return Ok(Resolution::Local);
                    }
                    if target.zone == zone {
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
                    zone.clone_from(&target.zone);
                    key.clone_from(&target.subtree);
                    selection = Some((surface.to_owned(), target.clone()));
                    break;
                }
                let Some(component) = components.next() else {
                    return Ok(match selection {
                        Some((surface, target)) => Resolution::Federation {
                            surface,
                            target,
                            export: image.exports.find(&self.host, &key, image.store_identity),
                        },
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
