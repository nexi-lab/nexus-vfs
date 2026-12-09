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

type OpenStorage = dyn Fn(&str, &str) -> Result<MountedStorage, MetaStoreError> + Send + Sync;

pub enum ZoneImage {
    Ready(Arc<MountDeclarations>),
    Cold,
    Unhosted,
}
type OpenZone = dyn Fn(&str, bool) -> Result<ZoneImage, MetaStoreError> + Send + Sync;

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
    pub(super) open_zone: Box<OpenZone>,
    pub(super) projection: Arc<super::MountProjection>,
}

pub(super) enum Resolution {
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
        Self {
            projection,
            host: Default::default(),
            open_zone,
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
        let ZoneImage::Ready(image) = (self.open_zone)(root, true)? else {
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
            MountDecl::subtree_of("library", "/editions"),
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
        for (index, expected) in stores.iter().enumerate() {
            let route = router
                .try_route("/shelf/title", contracts::ROOT_ZONE_ID)
                .unwrap()
                .unwrap();
            assert!(Arc::ptr_eq(&route.metastore.unwrap(), expected));
            assert_eq!(selections.load(Ordering::SeqCst), index + 1);
        }
    }
}
