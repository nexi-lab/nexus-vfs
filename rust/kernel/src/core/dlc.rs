//! DriverLifecycleCoordinator — kernel-internal mount lifecycle primitive.
//!
//! Linux analogue: `register_filesystem()` + `kern_mount()` + `kill_sb()`.
//!
//! Pure kernel internal — zero `#[pymethods]`. Python callers go through
//! `Kernel::sys_setattr(DT_MOUNT)` (codegen ABI). Rust callers (factory,
//! zone_manager) will call DLC directly when Rust-ified.
//!
//! Responsibilities:
//!   1. Add/remove backend in kernel VFSRouter via `Kernel::add_mount`
//!   2. Write DT_MOUNT metadata to per-mount metastore
//!   3. Populate dcache with mount point entry
//!   4. Upgrade LockManager to distributed for root zone federation mounts
//!
//! DLC owns no mount table of its own — `VFSRouter::entries` is the SSOT
//! for "what mounts exist".  Querying mount existence goes through
//! `Kernel::has_mount` (which delegates to the router); listing mount
//! points goes through `Kernel::get_mount_points`.

use crate::kernel::{Kernel, KernelError};
use std::sync::Arc;

fn parent_mount_route(
    kernel: &Kernel,
    mount_point: &str,
    lookup_zone: &str,
    installing_zone: Option<&str>,
) -> Result<Option<crate::vfs_router::RouteResult>, KernelError> {
    let root = contracts::ROOT_ZONE_ID;
    let parent = mount_point
        .rfind('/')
        .filter(|&i| i > 0)
        .map_or("/", |i| &mount_point[..i]);
    let router = kernel.vfs_router_arc();
    let failed = |error| {
        KernelError::from_metastore(
            &error,
            format!("resolve parent of mount {mount_point}: {error}"),
        )
    };
    let mut route = router.try_route(parent, lookup_zone).map_err(failed)?;
    if let (Some(parent), Some(ns)) = (&mut route, router.mount_namespace.get()) {
        // The boot filesystem can keep its ordinary files in a local store.
        // Its cross-zone declarations belong to the applied root zone.
        if mount_point != "/"
            && parent.mount_point == crate::vfs_router::canonicalize_mount_path("/", root)
            && parent
                .metastore
                .as_ref()
                .and_then(|s| s.coherence_key())
                .is_none()
        {
            if let Some(store) = ns
                .root_declaration_store(mount_point, installing_zone)
                .map_err(failed)?
            {
                parent.metastore = Some(store);
            }
        }
    }
    Ok(route)
}

fn owns_root_declarations(parent: &crate::vfs_router::RouteResult) -> bool {
    parent.zone_id == contracts::ROOT_ZONE_ID
        && parent.mount_point
            == crate::vfs_router::canonicalize_mount_path("/", contracts::ROOT_ZONE_ID)
        && parent
            .metastore
            .as_ref()
            .and_then(|store| store.coherence_key())
            .is_some()
}

/// How to obtain zone storage when the mount has no existing view.
pub(crate) enum MountZone<'a> {
    Existing,
    Create,
    Join(&'a str),
}

/// Coordinates durable mount declarations and local routing entries.
pub(crate) struct DriverLifecycleCoordinator;

impl DriverLifecycleCoordinator {
    /// Mount a backend with full lifecycle: routing + metastore + lock.
    ///
    /// # Arguments
    /// - `kernel` — back-reference to the owning Kernel (interior mutability)
    /// - `mount_point` — virtual path (e.g. `/`, `/data`)
    /// - `zone_id` — zone identifier
    /// - `backend` — optional Rust backend (None = Python-side backend)
    /// - `metastore` — optional per-mount metastore (ZoneMetaStore or LocalMetaStore)
    /// - `raft_backend` — opaque raft handle for federation DI; downcast by
    ///   the `RaftDistributedCoordinator` impl when wiring distributed locks.
    #[allow(clippy::too_many_arguments)]
    pub fn mount(
        &self,
        kernel: &Kernel,
        mount_point: &str,
        zone_id: &str,
        backend: Option<Arc<dyn crate::abc::object_store::ObjectStore>>,
        metastore: Option<Arc<dyn crate::meta_store::MetaStore>>,
        raft_backend: Option<Box<dyn std::any::Any + Send + Sync>>,
        is_external: bool,
        target: MountZone<'_>,
    ) -> Result<(), KernelError> {
        // Resolve the PARENT zone's metastore via longest-prefix routing
        // (e.g. `/corp` resolves up to the `/` root-zone mount) and write
        // the DT_MOUNT entry there.  This is the SSOT for federation
        // routing: the parent zone's raft state machine replicates the
        // entry to every peer, and federation's `mount_apply_cb` wired
        // on the parent zone fires on each follower's apply, calling
        // `wire_mount_core` so cross-zone routing lands on every node.
        //
        // `with_metastore(mount_point)` does an exact-match lookup, so
        // it would NOT find the right (parent) zone — use `try_route()`'s
        // longest-prefix walk to find the enclosing mount, then write
        // through that mount's metastore with the full path as the key.
        // Symmetric with `unmount()`: looking up `mount_point` itself
        // routes through an EXISTING mount at that exact path (the
        // remount/rebind case) and would persist the DT_MOUNT row into
        // the child's own store instead of the parent's — after a
        // restart the parent store would replay a stale or missing
        // entry. Walk up to the parent path first so longest-prefix
        // routing skips this mount and finds the actual parent.
        let route =
            parent_mount_route(kernel, mount_point, contracts::ROOT_ZONE_ID, Some(zone_id))?;
        if route.is_none() && mount_point != "/" && !kernel.vfs_router_arc().is_empty() {
            // Fail closed (#4343): with EXISTING topology, a non-root
            // mount whose parent cannot be routed has nowhere to persist
            // its DT_MOUNT entry — installing it anyway would create a
            // route that silently vanishes on restart. An EMPTY router is
            // different: services bootstrap their subtree as the very
            // first mount on a bare kernel (e.g. the password vault
            // mounting /vault) — there is no parent zone to persist into
            // yet, exactly like the root bootstrap, so that shape is
            // allowed (pre-#4343 parity: no row is written).
            return Err(KernelError::IOError(format!(
                "no parent route for non-root mount {mount_point} with existing \
                 topology; mount the enclosing tree first so the DT_MOUNT entry \
                 can be persisted"
            )));
        }
        if route
            .as_ref()
            .is_some_and(|parent| parent.driver_zone_path.is_some())
        {
            return Err(KernelError::InvalidPath(format!(
                "mount {mount_point}: the parent is inside a native filesystem"
            )));
        }
        let coordinator = kernel.distributed_coordinator();
        let federation = coordinator.is_initialized(kernel) && !zone_id.is_empty();
        let parent_zone = route
            .as_ref()
            .map_or(contracts::ROOT_ZONE_ID, |r| r.zone_id.as_str());
        let native_target =
            backend.is_some() && metastore.is_none() && !matches!(target, MountZone::Join(_));
        let inherited = || {
            if mount_point != "/"
                && backend.is_some()
                && parent_zone == zone_id
                && match target {
                    MountZone::Existing => true,
                    MountZone::Create => federation,
                    MountZone::Join(_) => false,
                }
            {
                route.as_ref()?.metastore.clone()
            } else {
                None
            }
        };
        let metastore = match metastore.or_else(inherited) {
            Some(store) => Some(store),
            None if federation => {
                match target {
                    MountZone::Existing => Ok(()),
                    MountZone::Create => coordinator.create_zone(kernel, zone_id),
                    MountZone::Join(addr) => coordinator.join_cluster(kernel, zone_id, addr, false),
                }
                .map_err(KernelError::Federation)?;
                Some(
                    coordinator
                        .metastore_for_zone(kernel, zone_id)
                        .map_err(KernelError::Federation)?,
                )
            }
            None if matches!(target, MountZone::Existing) && parent_zone != zone_id => {
                return Err(KernelError::Federation(format!(
                    "zone {zone_id} is unavailable for mount {mount_point}"
                )));
            }
            None => None,
        };
        if let Some(parent_route) = route.as_ref() {
            let router = kernel.vfs_router_arc();
            let site = match router.mount_namespace.get() {
                Some(ns) if parent_zone == zone_id || native_target => ns
                    .driver_registration(parent_route, mount_point, zone_id)
                    .map_err(|e| {
                        KernelError::from_metastore(&e, format!("mount {mount_point}: {e}"))
                    })?,
                _ => None,
            };
            if zone_id != parent_route.zone_id && parent_route.metastore.is_none() {
                tracing::warn!(
                    target: "kernel::dlc",
                    mount = mount_point,
                    zone = zone_id,
                    parent = %parent_route.mount_point,
                    "cross-zone DT_MOUNT row persisted to the node-local fallback \
                     store (parent has no replicated metastore)",
                );
            }
            let persist = kernel.with_metastore_route(parent_route, |ms| {
                // Idempotency (raft usage contract): the DT_MOUNT row is
                // committed, replicated state. On resume it is already
                // applied to the local state machine (replayed from disk),
                // so re-proposing it is BOTH redundant AND requires a raft
                // leader — which, during a multi-node cold restart, is not
                // yet elected because the peer is still booting. Coupling a
                // fail-loud `propose` to boot is exactly the 2-voter
                // `not leader, leader hint: None` deadlock both nodes hit
                // when restarted together. `get` reads the applied state
                // machine locally (no `propose`, no leader), so when the
                // routing pointer already matches we skip the write and let
                // the resuming node wire its local backend from committed
                // state without blocking boot on consensus. Only a
                // genuinely-new or re-pointed mount proposes.
                if let Some(existing) = ms.get(mount_point)? {
                    if existing.entry_type == 2
                        && existing.target_zone_id.as_deref() == Some(zone_id)
                    {
                        return Ok(existing.target_subtree);
                    }
                }
                if let Some(driver) = site.as_ref() {
                    driver.check_new_declaration()?;
                }
                let meta = crate::meta_store::FileMetadata {
                    path: mount_point.to_string(),
                    size: 0,
                    content_id: None,
                    gen: 0,
                    version: 1,
                    entry_type: 2, // DT_MOUNT
                    zone_id: Some(parent_route.zone_id.clone()),
                    mime_type: None,
                    created_at_ms: None,
                    modified_at_ms: None,
                    last_writer_address: None,
                    // DT_MOUNT routing pointer: the zone this mount points at.
                    target_zone_id: Some(zone_id.to_string()),
                    target_subtree: None,
                    // DT_LINK target: only meaningful for DT_LINK entries.
                    link_target: None,
                    owner_id: None,
                };
                ms.put(mount_point, meta).map(|()| None)
            });
            let subtree = match persist {
                Some(Ok(subtree)) => subtree,
                Some(Err(e)) => {
                    // Fail closed (#4343): installing a route whose DT_MOUNT
                    // entry never persisted means the mount silently vanishes
                    // (or goes stale) after a restart, with no error at mount
                    // time. Callers already handle mount errors — add_mount
                    // below returns through the same channel.
                    tracing::error!(
                        target: "kernel::dlc",
                        mount = mount_point,
                        zone = zone_id,
                        "DT_MOUNT metadata write failed; refusing to install unpersisted mount: {e:?}",
                    );
                    return Err(KernelError::from_metastore(
                        &e,
                        format!("DT_MOUNT metadata persist failed for {mount_point}: {e:?}"),
                    ));
                }
                // `with_metastore` falls back to the kernel global metastore,
                // so None means no per-mount AND no global store (possible
                // only between release_metastores and re-wiring). Same fail-
                // closed rationale as the write-failure arm.
                None => {
                    return Err(KernelError::IOError(format!(
                        "no metastore available to persist DT_MOUNT entry for \
                         {mount_point} (parent mount {})",
                        parent_route.mount_point
                    )));
                }
            };
            if zone_id != parent_zone && owns_root_declarations(parent_route) {
                kernel.retire_mount_copy(mount_point, zone_id)?;
            }
            if let Some(driver) = site {
                let mut entry =
                    crate::vfs_router::MountEntry::new(backend).with_is_external(is_external);
                // A parent store is a view through the registering alias. Route that
                // same zone through the spelling used by each subsequent request.
                entry.metastore = metastore.filter(|store| {
                    parent_zone == zone_id
                        && !parent_route
                            .metastore
                            .as_ref()
                            .is_some_and(|parent| Arc::ptr_eq(parent, store))
                });
                return driver
                    .bind(entry, subtree.as_deref().unwrap_or("/"))
                    .map_err(|e| {
                        KernelError::from_metastore(&e, format!("bind driver {mount_point}: {e}"))
                    });
            }
        }

        // Apply-side cache coherence is the metastore impl's
        // responsibility now — each ``ZoneMetaStore`` self-registers an
        // invalidator on its consensus during construction. DLC stays
        // federation-unaware.
        //
        kernel.add_mount(
            mount_point,
            zone_id,
            backend,
            metastore,
            raft_backend,
            is_external,
        )?;
        if federation && zone_id != parent_zone {
            let _ = coordinator.wire_mount(kernel, parent_zone, mount_point, zone_id);
        }
        Ok(())
    }

    /// Remove the selected mount from its parent namespace. Managed mounts
    /// return success after the target release has settled. A plain mount
    /// retires its durable directory entry before its live route.
    pub fn unmount(
        &self,
        kernel: &Kernel,
        mount_point: &str,
        lookup_zone: &str,
        zone_id: &str,
    ) -> Result<bool, KernelError> {
        let surface = mount_point.trim_end_matches('/');
        let mount_point = if surface.is_empty() { "/" } else { surface };
        // The mounted path resolves into the target. Resolve its parent
        // in the caller's namespace to find the declaration that owns it.
        let route = parent_mount_route(kernel, mount_point, lookup_zone, None)?;
        let mut row_existed = false;
        if let Some(parent_route) = route {
            if owns_root_declarations(&parent_route) {
                let store = parent_route
                    .metastore
                    .as_ref()
                    .expect("root declaration store");
                if let Some(row) = store.get(mount_point).map_err(|e| {
                    KernelError::from_metastore(&e, format!("read mount {mount_point}: {e}"))
                })? {
                    if row.entry_type == crate::meta_store::DT_MOUNT {
                        if let Some(zone) = row
                            .target_zone_id
                            .filter(|zone| zone != contracts::ROOT_ZONE_ID)
                        {
                            if zone != zone_id {
                                return Err(KernelError::Federation(format!(
                                    "mount {mount_point} changed target"
                                )));
                            }
                            kernel.retire_mount_copy(mount_point, &zone)?;
                        }
                    }
                }
            }
            if mount_point != "/" {
                if let Some(store_id) = parent_route
                    .metastore
                    .as_ref()
                    .and_then(|store| store.coherence_key())
                {
                    let key = parent_route.child_key(mount_point);
                    if kernel
                        .distributed_coordinator()
                        .release_mount(&parent_route.zone_id, store_id, &key, zone_id)
                        .map_err(KernelError::Federation)?
                    {
                        // Applying the parent declaration updates the routing projection.
                        return Ok(true);
                    }
                }
            }
            let deleted = kernel.with_metastore_route(&parent_route, |ms| ms.delete(mount_point));
            match deleted {
                // Ok(false) = row already absent — idempotent, fine.
                Some(Ok(existed)) => row_existed = existed,
                Some(Err(e)) => {
                    tracing::error!(
                        target: "kernel::dlc",
                        mount = mount_point,
                        zone = zone_id,
                        "DT_MOUNT metadata delete failed; refusing to remove live route while the durable row persists: {e:?}",
                    );
                    return Err(KernelError::from_metastore(
                        &e,
                        format!("DT_MOUNT metadata delete failed for {mount_point}: {e:?}"),
                    ));
                }
                // No metastore anywhere (only possible between
                // release_metastores and re-wiring): there is no durable
                // row to go stale, so removing the route is safe.
                None => {}
            }
        }

        let route_removed = kernel.remove_mount(mount_point, zone_id);
        if row_existed && !route_removed {
            tracing::debug!(
                target: "kernel::dlc",
                mount = mount_point,
                zone = zone_id,
                "DT_MOUNT row removed with no live route present (normal before replay wires routes back)",
            );
        }
        Ok(row_existed || route_removed)
    }
}

#[cfg(test)]
mod native_directory_tests {
    use crate::abc::object_store::{BackendStat, ObjectStore, StorageError, WriteResult};
    use crate::kernel::{Kernel, OperationContext};
    use crate::meta_store::DT_REG;
    use std::sync::Arc;

    struct TreeBackend;

    impl ObjectStore for TreeBackend {
        fn name(&self) -> &str {
            "tree-mock"
        }
        fn list_dir(&self, path: &str) -> Result<Vec<String>, StorageError> {
            match path {
                "" => Ok(vec!["a.json".to_string(), "sub/".to_string()]),
                "sub" => Ok(vec!["b.json".to_string()]),
                other => Err(StorageError::NotFound(other.to_string())),
            }
        }
        fn stat(&self, path: &str) -> Result<BackendStat, StorageError> {
            match path {
                "a.json" => Ok(BackendStat {
                    size: 5,
                    is_dir: false,
                }),
                "sub/b.json" => Ok(BackendStat {
                    size: 11,
                    is_dir: false,
                }),
                "sub" => Ok(BackendStat {
                    size: 0,
                    is_dir: true,
                }),
                other => Err(StorageError::NotFound(other.to_string())),
            }
        }
        fn write_content(
            &self,
            _c: &[u8],
            _id: &str,
            _ctx: &OperationContext,
            _o: u64,
        ) -> Result<WriteResult, StorageError> {
            Err(StorageError::NotSupported("write_content"))
        }
        fn read_content(
            &self,
            _id: &str,
            _ctx: &OperationContext,
        ) -> Result<Vec<u8>, StorageError> {
            Err(StorageError::NotSupported("read_content"))
        }
    }

    #[test]
    fn directory_and_stat_use_the_mounted_subtree() {
        let kernel = Arc::new(Kernel::new());
        kernel.vfs_router.add_federation_mount(
            "/archive",
            "root",
            Some(Arc::new(TreeBackend)),
            "books",
            "/sub",
            false,
        );
        kernel.arm_metadata_sync("/archive", "root");
        let names = kernel
            .sys_readdir_checked("/archive", "root", true, Default::default())
            .unwrap();
        assert_eq!(names, vec![("/archive/b.json".into(), DT_REG)]);
        assert_eq!(
            kernel
                .try_stat("/archive/b.json", "root")
                .unwrap()
                .unwrap()
                .size,
            11
        );
        assert!(kernel
            .try_stat("/archive/a.json", "root")
            .unwrap()
            .is_none());
        assert!(kernel.metastore_get("/archive/b.json").unwrap().is_none());
    }

    struct MutableFlatBackend {
        files: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    }

    impl MutableFlatBackend {
        fn new() -> Self {
            Self {
                files: Default::default(),
            }
        }
        /// Simulate an out-of-band write landing directly in the backend,
        /// bypassing `sys_write`.
        fn add(&self, name: &str, size: u64) {
            self.files.lock().unwrap().insert(name.to_string(), size);
        }
    }

    impl ObjectStore for MutableFlatBackend {
        fn name(&self) -> &str {
            "mutable-flat-mock"
        }
        fn list_dir(&self, path: &str) -> Result<Vec<String>, StorageError> {
            if path.is_empty() {
                Ok(self.files.lock().unwrap().keys().cloned().collect())
            } else {
                Err(StorageError::NotFound(path.to_string()))
            }
        }
        fn stat(&self, path: &str) -> Result<BackendStat, StorageError> {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .map(|&size| BackendStat {
                    size,
                    is_dir: false,
                })
                .ok_or_else(|| StorageError::NotFound(path.to_string()))
        }
        fn write_content(
            &self,
            _c: &[u8],
            _id: &str,
            _ctx: &OperationContext,
            _o: u64,
        ) -> Result<WriteResult, StorageError> {
            Err(StorageError::NotSupported("write_content"))
        }
        fn read_content(
            &self,
            _id: &str,
            _ctx: &OperationContext,
        ) -> Result<Vec<u8>, StorageError> {
            Err(StorageError::NotSupported("read_content"))
        }
    }

    #[test]
    fn ordinary_readdir_includes_external_files_without_creating_rows() {
        let kernel = Arc::new(Kernel::new());
        let backend = Arc::new(MutableFlatBackend::new());
        let dyn_backend: Arc<dyn ObjectStore> = backend.clone();
        kernel
            .dlc
            .mount(
                &kernel,
                "/tasks",
                "root",
                Some(dyn_backend),
                None,
                None,
                false,
                crate::dlc::MountZone::Create,
            )
            .expect("mount");
        backend.add("a.json", 7);

        let entries = kernel.sys_readdir(
            "/tasks",
            "root",
            true,
            crate::kernel::syscall::ReaddirOpts::default(),
        );
        assert!(
            entries.iter().any(|(p, _)| p == "/tasks/a.json"),
            "readdir still unions backend content for list-your-writes: {entries:?}"
        );
        assert!(
            matches!(kernel.metastore_get("/tasks/a.json"), Ok(None)),
            "external directory entries belong to the disk"
        );
    }

    /// Recursive `sys_readdir` descends across a nested LOCAL mount boundary: a
    /// mount's namespace holds only its OWN entries, so the covering scan stops
    /// at a nested mount's root — the nested subtree is reached by scanning that
    /// mount too (`child_mounts_under` + `scan_mount_into`). Single-level
    /// readdir must NOT cross the boundary.
    #[test]
    fn recursive_readdir_descends_into_nested_local_mount() {
        use crate::kernel::syscall::ReaddirOpts;
        let kernel = Arc::new(Kernel::new());

        // Root mount with one top-level file; a nested mount at /repo whose
        // files live ONLY in its own backend (never in the root scan's
        // namespace), so reaching them REQUIRES the cross-mount descent.
        let root_backend = Arc::new(MutableFlatBackend::new());
        root_backend.add("top.txt", 3);
        kernel
            .add_mount(
                "/",
                "root",
                Some(root_backend.clone() as Arc<dyn ObjectStore>),
                None,
                None,
                false,
            )
            .expect("mount /");
        let repo_backend = Arc::new(MutableFlatBackend::new());
        repo_backend.add("a.txt", 1);
        repo_backend.add("b.txt", 2);
        kernel
            .add_mount(
                "/repo",
                "root",
                Some(repo_backend.clone() as Arc<dyn ObjectStore>),
                None,
                None,
                false,
            )
            .expect("mount /repo");

        // Recursive: crosses into /repo and lists its files.
        let deep = kernel.sys_readdir(
            "/",
            "root",
            true,
            ReaddirOpts {
                recursive: true,
                limit: None,
            },
        );
        let deep_paths: Vec<&str> = deep.iter().map(|(p, _)| p.as_str()).collect();
        assert!(
            deep_paths.contains(&"/top.txt"),
            "covering mount still listed: {deep_paths:?}"
        );
        assert!(
            deep_paths.contains(&"/repo/a.txt") && deep_paths.contains(&"/repo/b.txt"),
            "recursive crosses into the nested mount: {deep_paths:?}"
        );

        // Single-level: must NOT cross the mount boundary.
        let shallow = kernel.sys_readdir("/", "root", true, ReaddirOpts::default());
        let shallow_paths: Vec<&str> = shallow.iter().map(|(p, _)| p.as_str()).collect();
        assert!(
            !shallow_paths.iter().any(|p| p.starts_with("/repo/")),
            "single-level must not cross into /repo: {shallow_paths:?}"
        );
    }
}

#[cfg(test)]
mod dt_mount_idempotency_tests {
    //! Regression for the 2-voter cold-start deadlock: a DT_MOUNT install
    //! must NOT re-propose already-committed routing state on resume. A
    //! raft `ZoneMetaStore::put` is a `propose` (needs a leader); on a
    //! multi-node cold restart no leader exists yet (each voter waits on
    //! the other to boot), so re-proposing a replayed DT_MOUNT fail-louds
    //! and both nodes deadlock. `dlc.mount` must read the applied state
    //! (leader-free `get`) and skip the write when the row already exists.

    use crate::kernel::Kernel;
    use crate::meta_store::{FileMetadata, MetaStore, MetaStoreError, DT_MOUNT};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// Models a resumed raft follower with NO leader: `get` serves
    /// already-applied state (leader-free), every `put` (propose) fails
    /// `not leader`. Counts puts so the test can assert the idempotent
    /// path issued zero writes.
    struct LeaderlessStore {
        seeded: Mutex<HashMap<String, FileMetadata>>,
        put_calls: AtomicUsize,
    }
    impl LeaderlessStore {
        fn new() -> Self {
            Self {
                seeded: Mutex::new(HashMap::new()),
                put_calls: AtomicUsize::new(0),
            }
        }
        fn seed(&self, path: &str, meta: FileMetadata) {
            self.seeded.lock().unwrap().insert(path.to_string(), meta);
        }
    }
    impl MetaStore for LeaderlessStore {
        fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
            Ok(self.seeded.lock().unwrap().get(path).cloned())
        }
        fn put(&self, _path: &str, _m: FileMetadata) -> Result<(), MetaStoreError> {
            self.put_calls.fetch_add(1, Ordering::SeqCst);
            Err(MetaStoreError::IOError(
                "not leader, leader hint: None".into(),
            ))
        }
        fn delete(&self, _p: &str) -> Result<bool, MetaStoreError> {
            Ok(false)
        }
        fn list(&self, _p: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
            Ok(vec![])
        }
        fn exists(&self, p: &str) -> Result<bool, MetaStoreError> {
            Ok(self.seeded.lock().unwrap().contains_key(p))
        }
    }

    fn dt_mount_row(path: &str, target_zone: &str) -> FileMetadata {
        FileMetadata {
            path: path.to_string(),
            size: 0,
            content_id: None,
            gen: 0,
            version: 1,
            entry_type: DT_MOUNT,
            zone_id: Some("root".to_string()),
            mime_type: None,
            created_at_ms: None,
            modified_at_ms: None,
            last_writer_address: None,
            target_zone_id: Some(target_zone.to_string()),
            target_subtree: None,
            link_target: None,
            owner_id: None,
        }
    }

    /// Resume path: the child sharedzone DT_MOUNT is already committed
    /// (seeded as applied state). The install reads it via a leader-free
    /// `get` and skips the propose → mount succeeds with ZERO puts even
    /// though every put on this store fails `not leader`. This is exactly
    /// the boot that used to deadlock a 2-voter cluster.
    #[test]
    fn resume_skips_propose_when_dt_mount_already_committed() {
        let kernel = Arc::new(Kernel::new());
        let store = Arc::new(LeaderlessStore::new());
        store.seed(
            "/shared/tasks-nexus-project",
            dt_mount_row("/shared/tasks-nexus-project", "sharedzone"),
        );

        // Parent mount carries the leaderless store; the child's persist
        // routes here via `with_metastore("/shared")`.
        kernel
            .dlc
            .mount(
                &kernel,
                "/shared",
                "root",
                None,
                Some(store.clone() as Arc<dyn MetaStore>),
                None,
                false,
                crate::dlc::MountZone::Create,
            )
            .expect("mount parent /shared");

        kernel
            .dlc
            .mount(
                &kernel,
                "/shared/tasks-nexus-project",
                "sharedzone",
                None,
                None,
                None,
                false,
                crate::dlc::MountZone::Create,
            )
            .expect("resume install must not block on a leader");

        assert_eq!(
            store.put_calls.load(Ordering::SeqCst),
            0,
            "already-committed DT_MOUNT must not be re-proposed (leader-free resume)"
        );
    }

    /// Control: a genuinely-new mount (no committed row) still proposes,
    /// so the leaderless store surfaces the `not leader` error. The fix is
    /// specific to already-committed state — it is NOT a blanket swallow
    /// of put failures (which would silently install unpersisted routes,
    /// the #4343 fail-closed hazard).
    #[test]
    fn new_mount_still_proposes_and_surfaces_leaderless_error() {
        let kernel = Arc::new(Kernel::new());
        let store = Arc::new(LeaderlessStore::new()); // nothing seeded
        kernel
            .dlc
            .mount(
                &kernel,
                "/shared",
                "root",
                None,
                Some(store.clone() as Arc<dyn MetaStore>),
                None,
                false,
                crate::dlc::MountZone::Create,
            )
            .expect("mount parent /shared");

        let result = kernel.dlc.mount(
            &kernel,
            "/shared/tasks-nexus-project",
            "sharedzone",
            None,
            None,
            None,
            false,
            crate::dlc::MountZone::Create,
        );
        assert!(
            result.is_err(),
            "a new mount with no committed row must still require a leader"
        );
        assert_eq!(
            store.put_calls.load(Ordering::SeqCst),
            1,
            "new mount attempts exactly one propose"
        );
    }
}
