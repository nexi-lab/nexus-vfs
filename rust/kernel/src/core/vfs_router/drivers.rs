//! Physical attachments owned by the applied mount declaration and its local host.
use super::{
    canonicalize_mount_path, zone_relative_path, BackendRole, MountDeclarations, MountEntry,
    MountNamespace, RouteResult, VFSRouter, ZoneImage,
};
use crate::meta_store::MetaStoreError;
use contracts::mount::MountDecl;
use parking_lot::{Condvar, Mutex};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

#[derive(Default)]
pub(super) struct DriverHost {
    declarations: Mutex<Vec<Weak<MountDeclarations>>>,
    installing_exports: Mutex<BTreeSet<String>>,
    export_finished: Condvar,
}

impl DriverHost {
    /// Serialize potentially overlapping physical exports within one target zone.
    fn begin_export(&self, zone: &str) {
        let mut installing = self.installing_exports.lock();
        self.export_finished
            .wait_while(&mut installing, |zones| zones.contains(zone));
        installing.insert(zone.to_owned());
    }

    fn end_export(&self, zone: &str) {
        self.installing_exports.lock().remove(zone);
        self.export_finished.notify_all();
    }
}

impl Drop for DriverHost {
    fn drop(&mut self) {
        let host = self as *const Self;
        for zone in self
            .declarations
            .get_mut()
            .drain(..)
            .filter_map(|zone| zone.upgrade())
        {
            let mut detached = Vec::new();
            zone.drivers.bindings.lock().retain(|_, bindings| {
                detached.extend(bindings.extract_if(.., |binding| binding.host.as_ptr() == host));
                !bindings.is_empty()
            });
        }
    }
}

pub(super) struct Binding {
    host: Weak<DriverHost>,
    attachment: Attachment,
}

enum Attachment {
    Local(InstalledDriver),
    Export(super::exports::Export),
}

impl Binding {
    fn local(&self) -> Option<&Arc<DriverStorage>> {
        match &self.attachment {
            Attachment::Local(driver) => Some(&driver.storage),
            Attachment::Export(_) => None,
        }
    }
}

/// The installed slot alone owns discovery. Concurrent reads share the storage
/// and may finish after the slot has been replaced or withdrawn.
pub(super) struct InstalledDriver {
    _observer: super::MountObserver,
    pub(super) storage: Arc<DriverStorage>,
}

pub(super) struct DriverStorage {
    pub(super) observer: super::MountObserverRef,
    pub(super) backend: Option<Arc<dyn super::ObjectStore>>,
    metastore: Option<Arc<dyn crate::meta_store::MetaStore>>,
    pub(super) is_external: bool,
    pub(super) is_cas: bool,
}

impl InstalledDriver {
    fn new(entry: MountEntry, scope: NativeMountScope) -> Self {
        let observer = super::MountObserver::within(scope);
        let storage = Arc::new(DriverStorage {
            observer: observer.reference(),
            backend: entry.backend,
            metastore: entry.metastore,
            is_external: entry.is_external,
            is_cas: entry.is_cas,
        });
        Self {
            _observer: observer,
            storage,
        }
    }
}

#[derive(Default)]
pub(super) struct ZoneDrivers {
    bindings: Mutex<BTreeMap<String, Vec<Binding>>>,
    /// Sites whose host-side open has started but has not yet installed a driver.
    opening: Mutex<Vec<Weak<DriverSite>>>,
}

impl ZoneDrivers {
    pub(super) fn take(&self) -> BTreeMap<String, Vec<Binding>> {
        self.opening.lock().clear();
        std::mem::take(&mut *self.bindings.lock())
    }

    pub(super) fn remove(&self, key: &str, previous: Option<&MountDecl>) -> Option<Vec<Binding>> {
        if let Some(previous) = previous {
            self.opening.lock().retain(|opening| {
                opening
                    .upgrade()
                    .is_some_and(|site| site.key != key || site.zone != previous.zone)
            });
        }
        self.bindings.lock().remove(key)
    }

    pub(super) fn remove_changed(
        &self,
        old: Option<&BTreeMap<String, MountDecl>>,
        next: &BTreeMap<String, MountDecl>,
    ) -> Vec<Vec<Binding>> {
        // A replacement image may skip a withdrawal and recreation of an identical row.
        self.opening.lock().clear();
        self.bindings
            .lock()
            .extract_if(.., |key, _| {
                old.and_then(|old| old.get(key)) != next.get(key)
            })
            .map(|(_, bindings)| bindings)
            .collect()
    }
}

/// The keys on this disk that have no intervening durable mount.
pub(crate) struct NativeMountScope {
    image: Weak<MountDeclarations>,
    root: String,
    local_declaration: bool,
}

impl NativeMountScope {
    pub(crate) fn contains(&self, zone: &str, relative: &str) -> bool {
        let Some(image) = self.image.upgrade() else {
            return false;
        };
        let guard = image.rows.read();
        let Some(rows) = guard.as_ref() else {
            return false;
        };
        if self.local_declaration && rows.get(&self.root).is_none_or(|decl| decl.zone != zone) {
            return false;
        }
        if !self.local_declaration && rows.contains_key(&self.root) {
            return false;
        }
        let mut key = self.root.trim_end_matches('/').to_owned();
        for component in relative.split('/').filter(|c| !c.is_empty()) {
            key.push('/');
            key.push_str(component);
            if rows.contains_key(&key) {
                return false;
            }
        }
        true
    }
}

pub(crate) struct DriverSite {
    pub(super) image: Arc<MountDeclarations>,
    pub(super) zone: String,
    pub(super) key: String,
    pub(super) surface: String,
}

impl DriverSite {
    fn changed(&self) -> MetaStoreError {
        MetaStoreError::Unavailable(format!(
            "driver mount changed at {} in {}",
            self.key, self.zone
        ))
    }

    fn check_row(&self) -> Result<super::namespace::MountRows<'_>, MetaStoreError> {
        let rows = self.image.rows.read();
        if rows
            .as_ref()
            .and_then(|rows| rows.get(&self.key))
            .is_some_and(|decl| decl.zone == self.zone)
        {
            Ok(rows)
        } else {
            Err(self.changed())
        }
    }

    #[cfg(test)]
    fn bind(&self, namespace: &MountNamespace, entry: MountEntry) -> Result<(), MetaStoreError> {
        self.bind_at(namespace, entry, None, "/")
    }

    #[cfg(test)]
    fn bind_at(
        &self,
        namespace: &MountNamespace,
        entry: MountEntry,
        target: Option<&Arc<MountDeclarations>>,
        subtree: &str,
    ) -> Result<(), MetaStoreError> {
        self.bind_with_rows(self.check_row()?, namespace, entry, target, subtree)
    }

    fn bind_with_rows(
        &self,
        rows: super::namespace::MountRows<'_>,
        namespace: &MountNamespace,
        entry: MountEntry,
        target: Option<&Arc<MountDeclarations>>,
        subtree: &str,
    ) -> Result<(), MetaStoreError> {
        if rows.as_ref().expect("checked image")[&self.key].subtree != subtree {
            return Err(self.changed());
        }
        let driver = InstalledDriver::new(
            entry,
            NativeMountScope {
                image: Arc::downgrade(target.unwrap_or(&self.image)),
                root: if target.is_some() {
                    subtree.to_owned()
                } else {
                    self.key.clone()
                },
                local_declaration: target.is_none(),
            },
        );
        let mut zones = namespace.host.declarations.lock();
        zones.retain(|zone| zone.strong_count() > 0);
        let zone = Arc::downgrade(&self.image);
        if !zones.iter().any(|existing| existing.ptr_eq(&zone)) {
            zones.push(zone);
        }
        let host = Arc::downgrade(&namespace.host);
        let mut table = self.image.drivers.bindings.lock();
        let at = table.entry(self.key.clone()).or_default();
        let previous = at.iter_mut().find(|bound| bound.host.ptr_eq(&host));
        let (attachment, retired) = match target {
            Some(image) => {
                let previous = previous.as_ref().and_then(|bound| match &bound.attachment {
                    Attachment::Export(export) => Some(&export.entry),
                    Attachment::Local(_) => None,
                });
                let (export, retired) = super::exports::Export::install(
                    image,
                    &namespace.host,
                    subtree,
                    driver,
                    previous,
                )?;
                (Attachment::Export(export), retired)
            }
            None => (Attachment::Local(driver), None),
        };
        let entry = Binding { host, attachment };
        let old = if let Some(bound) = previous {
            Some(std::mem::replace(bound, entry))
        } else {
            at.push(entry);
            None
        };
        drop(table);
        drop(zones);
        drop(rows);
        drop((old, retired));
        Ok(())
    }

    pub(super) fn route(
        &self,
        router: &VFSRouter,
        namespace: &MountNamespace,
        path: &str,
    ) -> Result<RouteResult, MetaStoreError> {
        let rows = self.check_row()?;
        let binding = self
            .image
            .drivers
            .bindings
            .lock()
            .get(&self.key)
            .and_then(|bindings| {
                bindings
                    .iter()
                    .find(|b| b.host.as_ptr() == Arc::as_ptr(&namespace.host))
            })
            .and_then(Binding::local)
            .cloned();
        drop(rows);
        // Standalone host mounts can be installed before the group publishes its declarations.
        if binding.is_none() {
            if let Some(route) = router.route_matching(path, &self.zone, true) {
                if route.mount_point == canonicalize_mount_path(&self.surface, &self.zone) {
                    return Ok(route);
                }
            }
        }
        let metadata = match binding.as_ref().and_then(|entry| entry.metastore.clone()) {
            Some(store) => store,
            None => {
                let store =
                    (namespace.open_storage)(&self.zone, &self.surface, &self.key)?.metadata;
                if self.image.store_identity.is_some()
                    && store.coherence_key() != self.image.store_identity
                {
                    return Err(self.changed());
                }
                store
            }
        };
        Ok(RouteResult {
            observer: binding
                .as_ref()
                .map(|entry| entry.observer.clone())
                .unwrap_or_default(),
            file_publication: None,
            driver_zone_path: Some(format!(
                "/{}",
                zone_relative_path(path, &self.surface, Some(&self.key))
            )),
            backend_role: BackendRole::MountedFilesystem,
            mount_point: canonicalize_mount_path(&self.surface, &self.zone),
            backend_path: zone_relative_path(path, &self.surface, None),
            zone_id: self.zone.clone(),
            is_external: binding.as_ref().is_some_and(|entry| entry.is_external),
            is_cas: binding.as_ref().is_some_and(|entry| entry.is_cas),
            metastore: Some(metadata),
            backend: binding.as_ref().and_then(|entry| entry.backend.clone()),
            target_zone_id: binding.is_none().then(|| self.zone.clone()),
        })
    }
}

pub(crate) struct DriverRegistration<'a> {
    namespace: &'a MountNamespace,
    site: Arc<DriverSite>,
    target: Option<Arc<MountDeclarations>>,
}

impl Drop for DriverRegistration<'_> {
    fn drop(&mut self) {
        self.site
            .image
            .drivers
            .opening
            .lock()
            .retain(|site| site.as_ptr() != Arc::as_ptr(&self.site));
        if self.target.is_some() {
            self.namespace.host.end_export(&self.site.zone);
        }
    }
}

impl<'a> DriverRegistration<'a> {
    fn new(
        namespace: &'a MountNamespace,
        site: DriverSite,
        target: Option<Arc<MountDeclarations>>,
    ) -> Self {
        if target.is_some() {
            namespace.host.begin_export(&site.zone);
        }
        let site = Arc::new(site);
        site.image
            .drivers
            .opening
            .lock()
            .push(Arc::downgrade(&site));
        Self {
            namespace,
            site,
            target,
        }
    }

    pub(crate) fn check_new_declaration(&self) -> Result<(), MetaStoreError> {
        if let Some(image) = &self.target {
            super::exports::Exports::check_new(image, &self.namespace.host)?;
        }
        Ok(())
    }

    pub(crate) fn bind(self, entry: MountEntry, subtree: &str) -> Result<(), MetaStoreError> {
        let rows = self.site.check_row()?;
        if !self
            .site
            .image
            .drivers
            .opening
            .lock()
            .iter()
            .any(|site| site.as_ptr() == Arc::as_ptr(&self.site))
        {
            return Err(self.site.changed());
        }
        self.site
            .bind_with_rows(rows, self.namespace, entry, self.target.as_ref(), subtree)
    }
}

impl MountNamespace {
    pub(crate) fn driver_registration(
        &self,
        parent: &RouteResult,
        path: &str,
        zone: &str,
    ) -> Result<Option<DriverRegistration<'_>>, MetaStoreError> {
        let Some(site) = self.driver_site(parent, path, zone)? else {
            if parent.zone_id != zone && path != "/" {
                return Err(MetaStoreError::Unavailable(format!(
                    "the parent of {path} has no applied mount declarations for a cross-zone disk"
                )));
            }
            return Ok(None);
        };
        let target = if zone != parent.zone_id {
            let ZoneImage::Ready(image) = (self.open_zone)(zone, true)? else {
                return Err(MetaStoreError::Unavailable(format!(
                    "driver target {zone} is unavailable"
                )));
            };
            Some(image)
        } else {
            None
        };
        Ok(Some(DriverRegistration::new(self, site, target)))
    }

    fn driver_site(
        &self,
        parent: &RouteResult,
        path: &str,
        zone: &str,
    ) -> Result<Option<DriverSite>, MetaStoreError> {
        if path == "/" {
            return Ok(None);
        }
        let Some(store) = &parent.metastore else {
            return Ok(None);
        };
        if store.coherence_key().is_none() {
            return Ok(None);
        }
        let ZoneImage::Ready(image) = (self.open_zone)(&parent.zone_id, true)? else {
            return Err(MetaStoreError::Unavailable(format!(
                "driver parent {} is unavailable",
                parent.zone_id
            )));
        };
        if image.store_identity != store.coherence_key() {
            return Err(MetaStoreError::Unavailable(format!(
                "driver parent {} changed during registration",
                parent.zone_id
            )));
        }
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = parent.logical_path(if dir.is_empty() { "/" } else { dir });
        let key = format!("{}/{name}", dir.trim_end_matches('/'));
        Ok(Some(DriverSite {
            image,
            zone: zone.into(),
            key,
            surface: path.into(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_lifetime_follows_the_applied_row_and_the_host() {
        let image = Arc::new(MountDeclarations::default());
        let row = BTreeMap::from([("/shelf".into(), MountDecl::whole_zone("library"))]);
        image.replace(row.clone());
        let site = DriverSite {
            image: image.clone(),
            zone: "library".into(),
            key: "/shelf".into(),
            surface: "/current/shelf".into(),
        };
        let host = MountNamespace::new(
            Default::default(),
            Box::new(|_, _| unreachable!()),
            Box::new(|_, _, _| unreachable!()),
        );
        let attach = || {
            site.bind(&host, MountEntry::new(None)).unwrap();
            Arc::downgrade(image.drivers.bindings.lock()["/shelf"][0].local().unwrap())
        };
        let initial = attach();
        image.replace(row.clone());
        assert!(initial.upgrade().is_some());
        image.replace(BTreeMap::from([(
            "/shelf".into(),
            MountDecl::whole_zone("other"),
        )]));
        assert!(initial.upgrade().is_none());
        assert!(site.bind(&host, MountEntry::new(None)).is_err());
        image.replace(row.clone());
        let next = attach();
        image.retired();
        assert!(next.upgrade().is_none());
        assert!(site.bind(&host, MountEntry::new(None)).is_err());
    }

    #[test]
    fn a_cross_zone_disk_retires_with_either_image_and_checks_the_exact_subtree() {
        let parent = Arc::new(MountDeclarations::default());
        let data = Arc::new(MountDeclarations::default());
        let host = MountNamespace::new(
            Default::default(),
            Box::new(|_, _| unreachable!()),
            Box::new(|_, _, _| unreachable!()),
        );
        let at = |path: &str| DriverSite {
            image: parent.clone(),
            zone: "library".into(),
            key: path.into(),
            surface: path.into(),
        };
        parent.replace(BTreeMap::from([
            ("/shelf".into(), MountDecl::subtree_of("library", "/vol/a")),
            ("/other".into(), MountDecl::subtree_of("library", "/vol/a")),
            (
                "/inside".into(),
                MountDecl::subtree_of("library", "/vol/a/b"),
            ),
            (
                "/second".into(),
                MountDecl::subtree_of("library", "/vol/ab"),
            ),
        ]));
        data.replace(Default::default());
        let bind =
            |path, subtree| at(path).bind_at(&host, MountEntry::new(None), Some(&data), subtree);
        let captured = |key| {
            data.exports
                .find(&host.host, key, None)
                .map(|disk| Arc::downgrade(&disk.entry))
        };
        assert!(bind("/shelf", "/changed").is_err());
        bind("/shelf", "/vol/a").unwrap();
        let old = captured("/vol/a/file").unwrap();
        assert!(bind("/other", "/vol/a").is_err());
        assert!(bind("/inside", "/vol/a/b").is_err());
        bind("/second", "/vol/ab").unwrap();
        let sibling = captured("/vol/ab/file").unwrap();
        bind("/shelf", "/vol/a").unwrap();
        assert!(old.upgrade().is_none());
        let current = captured("/vol/a/file").unwrap();
        parent.update("/shelf", None);
        assert!(current.upgrade().is_none());
        assert!(captured("/vol/a/file").is_none());
        assert!(sibling.upgrade().is_some());
        data.retired();
        assert!(sibling.upgrade().is_none());
        assert!(bind("/second", "/vol/ab").is_err());
    }

    #[test]
    fn dropping_one_host_releases_only_its_attachments() {
        let image = Arc::new(MountDeclarations::default());
        image.replace(BTreeMap::from([(
            "/shelf".into(),
            MountDecl::whole_zone("library"),
        )]));
        let site = DriverSite {
            image: image.clone(),
            zone: "library".into(),
            key: "/shelf".into(),
            surface: "/current/shelf".into(),
        };
        let new_host = || {
            MountNamespace::new(
                Default::default(),
                Box::new(|_, _| unreachable!()),
                Box::new(|_, _, _| unreachable!()),
            )
        };
        let first = new_host();
        let last = new_host();
        site.bind(&first, MountEntry::new(None)).unwrap();
        site.bind(&last, MountEntry::new(None)).unwrap();
        let weak = Arc::downgrade(image.drivers.bindings.lock()["/shelf"][0].local().unwrap());
        drop(first);
        assert!(weak.upgrade().is_none());
        assert_eq!(image.drivers.bindings.lock()["/shelf"].len(), 1);
        drop(last);
        assert!(image.drivers.bindings.lock().is_empty());
    }
}

#[cfg(test)]
mod retirement_tests;
