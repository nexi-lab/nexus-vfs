use crate::meta_store::{MetaStore, MetaStoreError};
use contracts::mount::MountDecl;
use parking_lot::RwLock;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

type Declarations = BTreeMap<String, MountDecl>;
type OpenStore =
    dyn Fn(&str, &str, &str) -> Result<Arc<dyn MetaStore>, MetaStoreError> + Send + Sync;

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
    generation: AtomicU64,
    projection: Arc<super::MountProjection>,
}

impl MountDeclarations {
    pub fn new(projection: Arc<super::MountProjection>) -> Self {
        Self {
            rows: Default::default(),
            generation: Default::default(),
            projection,
        }
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Release);
        self.projection.invalidate();
    }

    pub fn retired(&self) {
        self.changed();
    }

    pub fn replace(&self, rows: Declarations) {
        let mut guard = self.rows.write();
        let retired = guard.replace(rows);
        self.changed();
        drop(guard);
        drop(retired);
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
        let changed = match target {
            Some(decl) => rows.insert(path.to_owned(), decl.clone()).as_ref() != target,
            None => rows.remove(path).is_some(),
        };
        if changed {
            self.changed();
        }
        changed
    }
}

pub struct MountNamespace {
    pub(super) open_zone: Box<OpenZone>,
    pub(super) projection: Arc<super::MountProjection>,
    pub(super) open_store: Box<OpenStore>,
}

pub(super) enum Resolution {
    Local,
    Driver,
    Federation { surface: String, target: MountDecl },
}

impl MountNamespace {
    pub fn new(
        projection: Arc<super::MountProjection>,
        open_zone: Box<OpenZone>,
        open_store: Box<OpenStore>,
    ) -> Self {
        Self {
            projection,
            open_zone,
            open_store,
        }
    }

    pub(super) fn resolve(
        &self,
        path: &str,
        allow_open: bool,
    ) -> Result<Resolution, MetaStoreError> {
        self.walk_path(path, allow_open, |_, _| false)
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
        let mut selection = Resolution::Local;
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
                        return Ok(selection);
                    }
                    if target.zone == zone {
                        return Ok(Resolution::Driver);
                    }
                    if !redirects.insert((zone.clone(), key.clone())) {
                        return Err(MetaStoreError::IOError(
                            "mount declarations contain a subtree cycle".into(),
                        ));
                    }
                    zone.clone_from(&target.zone);
                    key.clone_from(&target.subtree);
                    selection = Resolution::Federation {
                        surface: surface.to_owned(),
                        target: target.clone(),
                    };
                    break;
                }
                let Some(component) = components.next() else {
                    return Ok(selection);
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
