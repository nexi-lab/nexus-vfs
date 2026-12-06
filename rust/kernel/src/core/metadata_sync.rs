//! Observe external files on an explicitly armed native filesystem.
//!
//! The mount entry owns its registration. A zone records the installed root.
//! Standalone stores observe backend-relative names through the captured filesystem.

use std::num::NonZeroU64;
use std::sync::{mpsc, Arc, OnceLock, Weak};
use std::time::Duration;

use crate::abc::meta_store::{NativeMountReceipt, NativeMountRegistration};
use crate::abc::object_store::ObjectStore;
use crate::kernel::Kernel;
use crate::meta_store::{MetaStore, MetadataInsert, DT_DIR, DT_REG};

const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);

struct LocalScan {
    kernel: Weak<Kernel>,
    store: Arc<dyn MetaStore>,
    zone: String,
    surface: String,
    backend_root: String,
}

enum Observation {
    Local(Arc<LocalScan>),
    Zone {
        selected: OnceLock<NativeMountReceipt>,
        backend_root: String,
    },
}

struct Registration {
    observation: Observation,
    _lifetime: mpsc::Sender<()>,
}

struct ObserverSlot {
    lifetime: crate::abc::meta_store::NativeMountLifetime,
    registration: OnceLock<Registration>,
    scope: Option<super::vfs_router::NativeMountScope>,
}

impl Default for ObserverSlot {
    fn default() -> Self {
        Self {
            lifetime: crate::abc::meta_store::NativeMountLifetime::new(),
            registration: OnceLock::new(),
            scope: None,
        }
    }
}

/// A captured path expressed relative to the root registered by this driver.
pub(crate) struct ConfirmedNativePath<'a> {
    pub receipt: NativeMountReceipt,
    pub backend_root: &'a str,
    pub relative: &'a str,
}

/// Owned by a single installation of a native filesystem.
#[derive(Default)]
pub(super) struct MountObserver(Arc<ObserverSlot>);

/// A routed operation can observe this installation without keeping it mounted.
#[derive(Clone, Default)]
pub struct MountObserverRef(Weak<ObserverSlot>);

impl MountObserver {
    pub(super) fn within(scope: super::vfs_router::NativeMountScope) -> Self {
        Self(Arc::new(ObserverSlot {
            scope: Some(scope),
            ..ObserverSlot::default()
        }))
    }

    pub(super) fn reference(&self) -> MountObserverRef {
        MountObserverRef(Arc::downgrade(&self.0))
    }
}

impl Drop for MountObserver {
    fn drop(&mut self) {
        self.0.lifetime.retire();
    }
}

/// Only the requested installation may opt in. Longest-prefix routing also
/// resolves descendants and a fallback root with a local backend.
pub(crate) fn arm(kernel: &Arc<Kernel>, route: crate::vfs_router::RouteResult, mount: &str) {
    let (_, surface) = crate::vfs_router::extract_zone_from_canonical(&route.mount_point);
    if route.backend_role != crate::vfs_router::BackendRole::MountedFilesystem
        || mount.trim_end_matches('/') != surface.trim_end_matches('/')
    {
        return;
    }
    let (Some(backend), Some(store), Some(slot)) =
        (route.backend, route.metastore, route.observer.0.upgrade())
    else {
        return;
    };
    let (lifetime, retired) = mpsc::channel();
    let root = route.backend_path;
    let source = Arc::clone(&store).native_mount_registration(&surface);
    let zone = route.zone_id;
    let observation = if source.is_some() {
        Observation::Zone {
            selected: OnceLock::new(),
            backend_root: root.clone(),
        }
    } else {
        Observation::Local(Arc::new(LocalScan {
            kernel: Arc::downgrade(kernel),
            store,
            zone: zone.clone(),
            surface: surface.clone(),
            backend_root: root.clone(),
        }))
    };
    if slot
        .registration
        .set(Registration {
            observation,
            _lifetime: lifetime,
        })
        .is_err()
    {
        return;
    }
    drop(slot);
    let observer = route.observer;
    let worker = std::thread::Builder::new().name("metadata-sync-reconcile".into());
    let started = match source {
        Some(source) => worker.spawn(move || {
            while !observer.confirm_installation(source.as_ref(), &zone, &surface)
                && retired.recv_timeout(RECONCILE_INTERVAL) == Err(mpsc::RecvTimeoutError::Timeout)
            {
            }
        }),
        None => {
            observer.scan(backend.as_ref(), &root);
            worker.spawn(move || {
                while retired.recv_timeout(RECONCILE_INTERVAL)
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    observer.scan(backend.as_ref(), &root);
                }
            })
        }
    };
    if let Err(error) = started {
        tracing::error!(%error, "could not start native filesystem reconciliation");
    }
}

impl MountObserverRef {
    /// The worker finishes on a committed receipt or when its captured mount retires.
    fn confirm_installation(
        &self,
        source: &dyn NativeMountRegistration,
        zone: &str,
        mount: &str,
    ) -> bool {
        let Some(slot) = self.0.upgrade() else {
            return true;
        };
        let Some(Registration {
            observation: Observation::Zone { selected, .. },
            ..
        }) = slot.registration.get()
        else {
            return true;
        };
        if slot.lifetime.is_retired() {
            return true;
        }
        match source.confirm(&slot.lifetime) {
            Ok(Some(receipt)) => {
                if !slot.lifetime.is_retired() {
                    let _ = selected.set(receipt);
                    tracing::info!(zone, mount, revision = %receipt.revision, "native mount registration confirmed");
                }
                true
            }
            Ok(None) => false,
            Err(error) => {
                tracing::warn!(zone, mount, %error, "native mount registration pending");
                false
            }
        }
    }

    /// Revision committed for this captured installation while it remains mounted.
    pub fn confirmed_revision(&self) -> Option<NonZeroU64> {
        let slot = self.0.upgrade()?;
        let Observation::Zone { selected, .. } = &slot.registration.get()?.observation else {
            return None;
        };
        selected
            .get()
            .map(|receipt| receipt.revision)
            .filter(|_| !slot.lifetime.is_retired())
    }

    /// Identify the disk and its relative key from the same slot that supplied the driver.
    pub(crate) fn confirmed_path<'a>(&self, key: &'a str) -> Option<ConfirmedNativePath<'a>> {
        let slot = self.0.upgrade()?;
        let Observation::Zone {
            selected,
            backend_root,
        } = &slot.registration.get()?.observation
        else {
            return None;
        };
        let receipt = *selected.get()?;
        let relative = if backend_root.is_empty() {
            key
        } else if key == backend_root {
            ""
        } else {
            key.strip_prefix(backend_root)?.strip_prefix('/')?
        };
        (!slot.lifetime.is_retired()).then(|| ConfirmedNativePath {
            receipt,
            backend_root: &key[..backend_root.len()],
            relative,
        })
    }

    pub(crate) fn publish(
        &self,
        store: &dyn MetaStore,
        row: crate::meta_store::FileMetadata,
    ) -> Option<MetadataInsert> {
        let slot = self.0.upgrade()?;
        if slot
            .registration
            .get()
            .is_some_and(|reg| matches!(reg.observation, Observation::Zone { .. }))
        {
            return None;
        }
        match store.insert_observation(row, &slot.lifetime) {
            Ok(result) => Some(result),
            Err(error) => {
                tracing::warn!(target: "kernel::observe", %error, "could not publish native file metadata");
                None
            }
        }
    }

    pub(crate) fn is_armed(&self) -> bool {
        self.0.upgrade().is_some_and(|slot| {
            slot.registration
                .get()
                .is_some_and(|reg| matches!(reg.observation, Observation::Local(_)))
        })
    }

    fn scan(&self, backend: &dyn ObjectStore, directory: &str) {
        if !self.is_armed() {
            return;
        }
        let Ok(entries) = backend.list_dir(directory) else {
            return;
        };
        for name in entries {
            let child = name.trim_end_matches('/');
            if child.is_empty() {
                continue;
            }
            let rel = if directory.is_empty() {
                child.to_owned()
            } else {
                format!("{directory}/{child}")
            };
            let is_dir = name.ends_with('/');
            let observed = self.observe(backend, &rel, is_dir);
            if is_dir
                && matches!(
                    observed,
                    Some(MetadataInsert::Created | MetadataInsert::Occupied(DT_DIR))
                )
            {
                self.scan(backend, &rel);
            }
        }
    }

    pub(crate) fn observe(
        &self,
        backend: &dyn ObjectStore,
        rel: &str,
        directory: bool,
    ) -> Option<MetadataInsert> {
        let (entry_type, size, content_id) = if directory {
            (DT_DIR, 0, None)
        } else {
            let stat = backend.stat(rel).ok()?;
            if stat.is_dir {
                return None;
            }
            (DT_REG, stat.size, Some(rel.to_owned()))
        };
        // Check after disk I/O. A replacement gets its own registration even
        // when both the visible name and the storage backend are reused.
        let slot = self.0.upgrade()?;
        let Observation::Local(reg) = &slot.registration.get()?.observation else {
            return None;
        };
        if slot
            .scope
            .as_ref()
            .is_some_and(|scope| !scope.contains(&reg.zone, rel))
        {
            return None;
        }
        let reg = Arc::clone(reg);
        drop(slot);
        let kernel = reg.kernel.upgrade()?;
        let suffix = if reg.backend_root.is_empty() {
            rel
        } else {
            rel.strip_prefix(&reg.backend_root)?.strip_prefix('/')?
        };
        let path = format!("{}/{}", reg.surface.trim_end_matches('/'), suffix);
        match reg.store.get(&path) {
            Ok(Some(row)) => return Some(MetadataInsert::Occupied(row.entry_type)),
            Ok(None) => {}
            Err(_) => return None,
        }
        let row = kernel.backend_entry(&path, entry_type, &reg.zone, size, content_id);
        self.publish(reg.store.as_ref(), row)
    }
}
