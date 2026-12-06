//! Register a mounted native filesystem with the data zone that owns it.

use std::num::NonZeroU64;
use std::sync::{mpsc, Arc, OnceLock, Weak};
use std::time::Duration;

use crate::abc::meta_store::{NativeMountReceipt, NativeMountRegistration};

const REGISTRATION_RETRY: Duration = Duration::from_secs(5);

struct Registration {
    selected: OnceLock<NativeMountReceipt>,
    backend_root: String,
    _lifetime: mpsc::Sender<()>,
}

struct ObserverSlot {
    lifetime: crate::abc::meta_store::NativeMountLifetime,
    registration: OnceLock<Registration>,
}

impl Default for ObserverSlot {
    fn default() -> Self {
        Self {
            lifetime: crate::abc::meta_store::NativeMountLifetime::new(),
            registration: OnceLock::new(),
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
pub(crate) fn arm(route: crate::vfs_router::RouteResult, mount: &str) {
    let (_, surface) = crate::vfs_router::extract_zone_from_canonical(&route.mount_point);
    if route.backend_role != crate::vfs_router::BackendRole::MountedFilesystem
        || mount.trim_end_matches('/') != surface.trim_end_matches('/')
    {
        return;
    }
    let (Some(_), Some(store), Some(slot)) =
        (route.backend, route.metastore, route.observer.0.upgrade())
    else {
        return;
    };
    let Some(source) = store.native_mount_registration(&surface) else {
        return;
    };
    let zone = route.zone_id;
    let (lifetime, retired) = mpsc::channel();
    if slot
        .registration
        .set(Registration {
            selected: OnceLock::new(),
            backend_root: route.backend_path,
            _lifetime: lifetime,
        })
        .is_err()
    {
        return;
    }
    drop(slot);
    let observer = route.observer;
    let started = std::thread::Builder::new()
        .name("native-mount-registration".into())
        .spawn(move || {
            while !observer.confirm_installation(source.as_ref(), &zone, &surface)
                && retired.recv_timeout(REGISTRATION_RETRY) == Err(mpsc::RecvTimeoutError::Timeout)
            {
            }
        });
    if let Err(error) = started {
        tracing::error!(%error, "could not start native mount registration");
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
        let Some(registration) = slot.registration.get() else {
            return true;
        };
        if slot.lifetime.is_retired() {
            return true;
        }
        match source.confirm(&slot.lifetime) {
            Ok(Some(receipt)) => {
                if !slot.lifetime.is_retired() {
                    let _ = registration.selected.set(receipt);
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
        slot.registration
            .get()?
            .selected
            .get()
            .map(|receipt| receipt.revision)
            .filter(|_| !slot.lifetime.is_retired())
    }

    /// Identify the disk and its relative key from the same slot that supplied the driver.
    pub(crate) fn confirmed_path<'a>(&self, key: &'a str) -> Option<ConfirmedNativePath<'a>> {
        let slot = self.0.upgrade()?;
        let registration = slot.registration.get()?;
        let receipt = *registration.selected.get()?;
        let backend_root = registration.backend_root.as_str();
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
}
