//! Local filesystems exposed through a declaration in another zone.
//! The declaring row owns the binding. The target image indexes it by data path.
use super::drivers::DriverHost;
use super::{
    canonicalize_mount_path, project_zone_key, BackendRole, MountDeclarations, MountEntry,
    MountNamespace, RouteResult,
};
use crate::meta_store::MetaStoreError;
use contracts::mount::MountDecl;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, Weak};

type Disks = BTreeMap<String, Arc<MountEntry>>;
#[derive(Default)]
pub(super) struct Exports(OnceLock<RwLock<BTreeMap<usize, Disks>>>);

pub(super) struct Export {
    image: Weak<MountDeclarations>,
    host: usize,
    subtree: String,
    pub(super) entry: Weak<MountEntry>,
}

impl Export {
    pub(super) fn install(
        image: &Arc<MountDeclarations>,
        host: &Arc<DriverHost>,
        subtree: &str,
        entry: &Arc<MountEntry>,
        previous: Option<&Weak<MountEntry>>,
    ) -> Result<Self, MetaStoreError> {
        let host = Arc::as_ptr(host) as usize;
        image
            .exports
            .with_slot(image, host, subtree, previous, |disks| {
                disks.insert(subtree.to_owned(), Arc::clone(entry))
            })?;
        let entry = Arc::downgrade(entry);
        Ok(Self {
            image: Arc::downgrade(image),
            host,
            subtree: subtree.to_owned(),
            entry,
        })
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        let Some(image) = self.image.upgrade() else {
            return;
        };
        let Some(table) = image.exports.0.get() else {
            return;
        };
        let mut index = table.write();
        let Some(disks) = index.get_mut(&self.host) else {
            return;
        };
        let removed = if disks
            .get(&self.subtree)
            .is_some_and(|entry| Arc::as_ptr(entry) == self.entry.as_ptr())
        {
            disks.remove(&self.subtree)
        } else {
            None
        };
        if disks.is_empty() {
            index.remove(&self.host);
        }
        drop(index);
        drop(removed);
    }
}

impl Exports {
    fn with_slot(
        &self,
        image: &MountDeclarations,
        host: usize,
        subtree: &str,
        previous: Option<&Weak<MountEntry>>,
        write: impl FnOnce(&mut Disks) -> Option<Arc<MountEntry>>,
    ) -> Result<(), MetaStoreError> {
        // Another mount may be attaching the reverse pair of zones. Never wait
        // for a second image lock while registering in the declaring image.
        let guard = image
            .rows
            .try_read()
            .ok_or_else(|| MetaStoreError::Unavailable("target mounts are changing".into()))?;
        let rows = guard
            .as_ref()
            .ok_or_else(|| MetaStoreError::Unavailable("target zone retired".into()))?;
        if rows.contains_key(subtree) {
            return Err(MetaStoreError::IOError(format!(
                "target subtree {subtree} redirects to another mount"
            )));
        }
        let mut index = self.0.get_or_init(Default::default).write();
        let disks = index.entry(host).or_default();
        for (root, current) in disks.iter() {
            if (project_zone_key("/", root, subtree).is_some()
                || project_zone_key("/", subtree, root).is_some())
                && !previous.is_some_and(|old| old.as_ptr() == Arc::as_ptr(current))
            {
                return Err(MetaStoreError::IOError(format!(
                    "local filesystem at {root} already covers part of {subtree}"
                )));
            }
        }
        let old = write(disks);
        if disks.is_empty() {
            index.remove(&host);
        }
        drop(index);
        drop(guard);
        drop(old);
        Ok(())
    }

    pub(super) fn check_new(
        image: &MountDeclarations,
        host: &Arc<DriverHost>,
    ) -> Result<(), MetaStoreError> {
        image
            .exports
            .with_slot(image, Arc::as_ptr(host) as usize, "/", None, |_| None)
    }
    pub(super) fn take(&self) -> Option<BTreeMap<usize, Disks>> {
        Some(std::mem::take(&mut *self.0.get()?.write()))
    }

    pub(super) fn find(
        &self,
        host: &Arc<DriverHost>,
        key: &str,
        identity: Option<usize>,
    ) -> Option<MountedExport> {
        let index = self.0.get()?.read();
        let disks = index.get(&(Arc::as_ptr(host) as usize))?;
        let mut prefix = key;
        loop {
            if let Some(entry) = disks.get(prefix).cloned() {
                return Some(MountedExport {
                    subtree: prefix.to_owned(),
                    key: key.to_owned(),
                    entry,
                    identity,
                });
            }
            if prefix == "/" {
                return None;
            }
            let parent = prefix.rsplit_once('/')?.0;
            prefix = if parent.is_empty() { "/" } else { parent };
        }
    }
}

/// One local disk and file key captured while resolving the applied namespace.
pub(super) struct MountedExport {
    subtree: String,
    key: String,
    pub(super) entry: Arc<MountEntry>,
    identity: Option<usize>,
}

impl MountedExport {
    pub(super) fn route(
        self,
        ns: &MountNamespace,
        surface: &str,
        target: MountDecl,
    ) -> Result<RouteResult, MetaStoreError> {
        let storage = (ns.open_storage)(&target.zone, surface, &target.subtree)?;
        if self.identity != storage.metadata.coherence_key() {
            return Err(MetaStoreError::Unavailable(format!(
                "zone {} changed during routing",
                target.zone
            )));
        }
        let mount = project_zone_key(surface, &target.subtree, &self.subtree);
        let relative = self
            .key
            .strip_prefix(&self.subtree)
            .expect("matched subtree");
        Ok(RouteResult {
            observer: self.entry.observer.reference(),
            backend_role: BackendRole::MountedFilesystem,
            mount_point: canonicalize_mount_path(mount.as_deref().unwrap_or(surface), &target.zone),
            backend_path: relative.trim_start_matches('/').to_owned(),
            driver_zone_path: Some(self.key),
            file_publication: storage.publisher,
            metastore: Some(storage.metadata),
            zone_id: target.zone,
            is_external: self.entry.is_external,
            is_cas: self.entry.is_cas,
            backend: self.entry.backend.clone(),
            target_zone_id: None,
        })
    }
}
