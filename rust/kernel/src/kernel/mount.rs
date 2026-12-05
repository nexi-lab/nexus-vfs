//! Mount-table primitives — router proxy methods that compose into
//! the `sys_setattr(DT_MOUNT)` syscall.
//!
//! Every method stays a member of [`Kernel`] via this submodule's
//! `impl Kernel { ... }` block.
//!
//! Mount-related responsibilities split across three layers:
//!
//!   1. `sys_setattr(DT_MOUNT)` (in `kernel/mod.rs`) is the syscall
//!      Python and Rust callers invoke; it dispatches to the DLC.
//!   2. The `dlc::DriverLifecycleCoordinator` (kernel-internal)
//!      orchestrates the full mount lifecycle: routing-table insert,
//!      DT_MOUNT metastore write, dcache seed, lock-manager upgrade.
//!   3. This submodule's methods are the lower-level primitives DLC
//!      composes: `add_mount` / `remove_mount` modify the VFSRouter,
//!      `install_mount_metastore` wires a per-mount metastore for
//!      dcache-miss fallback, `has_mount` / `get_mount_points` /
//!      `canonical_mount_key` are introspection helpers.

use std::sync::Arc;

use crate::vfs_router::canonicalize_mount_path as canonicalize;

use super::{Kernel, KernelError};

impl Kernel {
    /// Install an operator-provided backend in an existing zone.
    pub fn attach_backend(
        &self,
        path: &str,
        ctx: &super::OperationContext,
        zone: &str,
        name: &str,
        backend: Arc<dyn crate::abc::object_store::ObjectStore>,
    ) -> Result<super::SysSetAttrResult, KernelError> {
        let opts = super::convenience::MountOptions::new(ctx, name)
            .with_zone(zone)
            .with_backend(backend);
        self.install_mount(path, opts, crate::dlc::MountZone::Existing)
    }

    pub(super) fn install_mount(
        &self,
        path: &str,
        opts: super::convenience::MountOptions<'_>,
        target: crate::dlc::MountZone<'_>,
    ) -> Result<super::SysSetAttrResult, KernelError> {
        self.check_metadata_permission(path, crate::Permission::Write, opts.ctx)?;
        self.dlc.mount(
            self,
            path,
            opts.zone_id,
            opts.backend,
            opts.metastore,
            opts.raft_backend,
            opts.is_external,
            target,
        )?;
        if let Some(remote) = opts.remote_metastore {
            let key = crate::vfs_router::canonicalize_mount_path(path, opts.zone_id);
            self.vfs_router.install_metastore(&key, remote);
        }
        let mut event = crate::core::dispatch::FileEvent::new(
            crate::core::dispatch::FileEventType::Mount,
            path,
        );
        event.zone_id = Some(opts.zone_id.to_owned());
        self.dispatch_observers(&event);
        Ok(super::SysSetAttrResult {
            path: path.to_string(),
            created: true,
            entry_type: i32::from(crate::meta_store::DT_MOUNT),
            backend_name: Some(opts.backend_name.to_owned()),
            capacity: None,
            updated: Vec::new(),
            shm_path: None,
            data_rd_fd: None,
            space_rd_fd: None,
        })
    }

    // ── Mount-table primitives (composed by sys_setattr DT_MOUNT) ──────

    /// Add a mount: inserts a routing table entry + optional per-mount
    /// metastore + optional Rust-native backend, and rebinds any
    /// federation mounts that replayed before the root mount landed.
    ///
    /// Visibility: ``pub(crate)`` — ``DLC::mount`` is the sole intended
    /// caller. Python-driven mounts flow ``sys_setattr(DT_MOUNT) →
    /// DLC::mount → add_mount``; bypassing DLC skips the metastore
    /// DT_MOUNT write + dcache seed + mount-info bookkeeping.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add_mount(
        &self,
        mount_point: &str,
        zone_id: &str,
        backend: Option<Arc<dyn crate::abc::object_store::ObjectStore>>,
        metastore: Option<Arc<dyn crate::meta_store::MetaStore>>,
        raft_backend: Option<Box<dyn std::any::Any + Send + Sync>>,
        is_external: bool,
    ) -> Result<(), KernelError> {
        self.vfs_router.add_mount_with_metastore(
            mount_point,
            zone_id,
            backend.clone(),
            metastore,
            is_external,
        );
        // Content mounts can be replayed before the host installs its storage.
        if mount_point == "/" && zone_id == contracts::ROOT_ZONE_ID {
            if let Some(ref root_backend) = backend {
                let rebound = self.vfs_router.rebind_missing_backends(root_backend, |e| {
                    e.backend_role == crate::vfs_router::BackendRole::ContentStorage
                        && e.backend.is_none()
                        && e.metastore.is_some()
                });
                if rebound > 0 {
                    tracing::info!(
                        rebound_count = rebound,
                        "add_mount(/): rebound {} federation mounts that replayed before root",
                        rebound,
                    );
                }
            }
        }
        // Federation distributed-lock install lives on the trait
        // surface (`DistributedCoordinator::locks_for_zone` — §3.B.1).
        // `RaftDistributedCoordinator`, installed by the host binary's
        // boot path, wires the `DistributedLocks` backend the first
        // time a federated mount lands. Kernel sees only `Box<dyn Any>`
        // here so the raft edge stays inverted.
        let _ = raft_backend;
        Ok(())
    }

    /// Remove a mount point (and its per-mount metastore if any).
    /// Called by DLC.unmount() — not directly exposed to Python.
    #[allow(dead_code)]
    pub fn remove_mount(&self, mount_point: &str, zone_id: &str) -> bool {
        self.vfs_router.remove(mount_point, zone_id)
    }

    /// Wire a per-mount `MetaStore` impl into the kernel's mount table.
    ///
    /// Used by code that constructs a `MetaStore` *outside* the kernel and
    /// wants the kernel's syscall fallback path to delegate to it for
    /// dcache misses on this mount. The canonical example is `rust/raft`'s
    /// `ZoneMetaStore`, which wraps a `ZoneConsensus` state machine and is
    /// constructed by the raft crate, then handed to the kernel via this
    /// method (see `PyZoneHandle::attach_to_kernel_mount`).
    ///
    /// `canonical_key` must match what `Kernel::add_mount(mount_point,
    /// zone_id, …)` produces internally — i.e. `/{zone_id}{mount_point}`
    /// after normalization. Use the `canonicalize` helper on the kernel
    /// side to compute it consistently.
    #[allow(dead_code)]
    pub fn install_mount_metastore(
        &self,
        canonical_key: String,
        ms: Arc<dyn crate::meta_store::MetaStore>,
    ) {
        self.vfs_router.install_metastore(&canonical_key, ms);
    }

    /// Compute the zone-canonical key for a (mount_point, zone_id) pair.
    ///
    /// Exposed publicly so external crates (e.g. `rust/raft`) can compute
    /// the same key the kernel uses internally without duplicating the
    /// normalization rules.
    pub fn canonical_mount_key(mount_point: &str, zone_id: &str) -> String {
        canonicalize(mount_point, zone_id)
    }

    /// Check if a mount exists.
    pub fn has_mount(&self, mount_point: &str, zone_id: &str) -> bool {
        self.vfs_router.has_visible_mount(mount_point, zone_id)
    }

    /// List all mount points (zone-canonical keys, sorted).
    pub fn get_mount_points(&self) -> Vec<String> {
        self.vfs_router.canonical_keys()
    }
}

#[cfg(test)]
mod tests;
