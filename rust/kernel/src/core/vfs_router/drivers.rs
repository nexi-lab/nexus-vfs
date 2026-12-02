//! Local driver attachments to same-zone mount declarations.
use super::{
    canonicalize_mount_path, zone_relative_path, BackendRole, MountDeclarations, MountEntry,
    MountNamespace, RouteResult, VFSRouter, ZoneImage,
};
use crate::meta_store::MetaStoreError;
use contracts::mount::MountDecl;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

#[derive(Default)]
pub(super) struct DriverHost(Mutex<Vec<Weak<MountDeclarations>>>);

impl Drop for DriverHost {
    fn drop(&mut self) {
        let host = self as *const Self;
        for zone in self.0.get_mut().drain(..).filter_map(|zone| zone.upgrade()) {
            let mut detached = Vec::new();
            zone.drivers.0.lock().retain(|_, bindings| {
                detached.extend(bindings.extract_if(.., |binding| binding.host.as_ptr() == host));
                !bindings.is_empty()
            });
        }
    }
}

pub(super) struct Binding {
    host: Weak<DriverHost>,
    entry: Arc<MountEntry>,
}

#[derive(Default)]
pub(super) struct ZoneDrivers(Mutex<BTreeMap<String, Vec<Binding>>>);

impl ZoneDrivers {
    pub(super) fn take(&self) -> BTreeMap<String, Vec<Binding>> {
        std::mem::take(&mut *self.0.lock())
    }

    pub(super) fn remove(&self, key: &str) -> Option<Vec<Binding>> {
        self.0.lock().remove(key)
    }

    pub(super) fn remove_changed(
        &self,
        old: Option<&BTreeMap<String, MountDecl>>,
        next: &BTreeMap<String, MountDecl>,
    ) -> Vec<Vec<Binding>> {
        self.0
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
        if rows.get(&self.root).is_none_or(|decl| decl.zone != zone) {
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

    pub(crate) fn bind(
        &self,
        namespace: &MountNamespace,
        mut entry: MountEntry,
    ) -> Result<(), MetaStoreError> {
        let rows = self.check_row()?;
        entry.observer = super::MountObserver::within(NativeMountScope {
            image: Arc::downgrade(&self.image),
            root: self.key.clone(),
        });
        let mut zones = namespace.host.0.lock();
        zones.retain(|zone| zone.strong_count() > 0);
        let zone = Arc::downgrade(&self.image);
        if !zones.iter().any(|existing| existing.ptr_eq(&zone)) {
            zones.push(zone);
        }
        let host = Arc::downgrade(&namespace.host);
        let mut table = self.image.drivers.0.lock();
        let at = table.entry(self.key.clone()).or_default();
        let entry = Binding {
            host,
            entry: Arc::new(entry),
        };
        let old = if let Some(bound) = at.iter_mut().find(|bound| bound.host.ptr_eq(&entry.host)) {
            Some(std::mem::replace(bound, entry))
        } else {
            at.push(entry);
            None
        };
        drop(table);
        drop(zones);
        drop(rows);
        drop(old);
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
            .0
            .lock()
            .get(&self.key)
            .and_then(|bindings| {
                bindings
                    .iter()
                    .find(|b| b.host.as_ptr() == Arc::as_ptr(&namespace.host))
            })
            .map(|b| Arc::clone(&b.entry));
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
                .map(|entry| entry.observer.reference())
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

impl MountNamespace {
    pub(crate) fn driver_site(
        &self,
        parent: &RouteResult,
        path: &str,
        zone: &str,
    ) -> Result<Option<DriverSite>, MetaStoreError> {
        if path == "/" || parent.zone_id != zone {
            return Ok(None);
        }
        let Some(store) = &parent.metastore else {
            return Ok(None);
        };
        if store.coherence_key().is_none() {
            return Ok(None);
        }
        let ZoneImage::Ready(image) = (self.open_zone)(zone, true)? else {
            return Err(MetaStoreError::Unavailable(format!(
                "driver parent {zone} is unavailable"
            )));
        };
        if image.store_identity != store.coherence_key() {
            return Err(MetaStoreError::Unavailable(format!(
                "driver parent {zone} changed during registration"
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
            Arc::downgrade(&image.drivers.0.lock()["/shelf"][0].entry)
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
        let weak = Arc::downgrade(&image.drivers.0.lock()["/shelf"][0].entry);
        drop(first);
        assert!(weak.upgrade().is_none());
        assert_eq!(image.drivers.0.lock()["/shelf"].len(), 1);
        drop(last);
        assert!(image.drivers.0.lock().is_empty());
    }
}
