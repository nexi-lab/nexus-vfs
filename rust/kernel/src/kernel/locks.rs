//! Advisory lock syscalls — `sys_lock`, `sys_unlock`, lock listing.
//!
//! Methods stay members of [`Kernel`] via `impl Kernel { ... }` blocks.
//!
//! Advisory locks follow the same mount/zone projection as file metadata.
//! The raft implementation remains behind `DistributedCoordinator::locks_for_zone`;
//! the kernel never names a consensus type or installs one process-wide zone.

use std::sync::Arc;

use contracts::lock_state::Locks;

use super::{validate_path_fast, Kernel, KernelError};
use crate::core::lock::{normalize_path, shared_lock_to_kernel, KernelLockInfo};
use crate::core::vfs_router::{
    extract_zone_from_canonical, project_zone_key, zone_relative_path, MountScan, RouteResult,
};

impl Kernel {
    /// Resolve both the lock domain and the key from one routing result.
    /// Different mount spellings of the same zone subtree must contend; two
    /// subtrees in that zone must not collapse onto the same relative key.
    pub(super) fn advisory_lock_target(
        &self,
        path: &str,
        lookup_zone: &str,
        captured: Option<&RouteResult>,
    ) -> Result<(Arc<dyn Locks>, String), KernelError> {
        validate_path_fast(path)?;
        let normalized = normalize_path(path);
        let selected;
        let route = match captured.filter(|_| normalized == path) {
            Some(route) => Some(route),
            None => {
                selected = self
                    .vfs_router
                    .try_route(&normalized, lookup_zone)
                    .map_err(|error| {
                        KernelError::from_metastore(
                            &error,
                            format!("resolving advisory lock at {normalized}: {error}"),
                        )
                    })?;
                selected.as_ref()
            }
        };
        let path = normalized;
        let coordinator = self.distributed_coordinator();
        if !coordinator.is_initialized(self) {
            if route.is_some_and(|r| r.target_zone_id.is_some()) {
                return Err(KernelError::IOError(format!(
                    "advisory lock at {path}: the routed zone has no distributed coordinator"
                )));
            }
            return Ok((self.lock_manager.locks_backend(), path.into_owned()));
        }
        let zone = route.map_or(lookup_zone, |r| r.zone_id.as_str());
        let key = route.map_or_else(
            || path.to_string(),
            |route| route.logical_path(&path).into_owned(),
        );
        let backend = coordinator.locks_for_zone(self, zone).map_err(|error| {
            KernelError::IOError(format!("advisory lock in zone {zone}: {error}"))
        })?;
        Ok((backend, key))
    }

    /// Observational reads use the same zone/key as mutations. An unavailable
    /// replicated domain must never be replaced by a node-local lock table.
    pub(crate) fn advisory_lock_info(
        &self,
        path: &str,
        zone: &str,
        route: Option<&RouteResult>,
    ) -> Option<KernelLockInfo> {
        let (backend, key) = self.advisory_lock_target(path, zone, route).ok()?;
        backend.get_lock(&key).map(|mut info| {
            info.path = path.to_string();
            shared_lock_to_kernel(info)
        })
    }

    pub(crate) fn list_advisory_locks(&self, prefix: &str, limit: usize) -> Vec<KernelLockInfo> {
        if limit == 0 {
            return Vec::new();
        }
        let coordinator = self.distributed_coordinator();
        if !coordinator.is_initialized(self) {
            return self.lock_manager.list_locks(prefix, limit);
        }
        let mut visible = std::collections::BTreeMap::<String, KernelLockInfo>::new();
        self.vfs_router
            .visit_matching_mounts(prefix, |mount, target| {
                if visible.len() == limit
                    && visible
                        .last_key_value()
                        .is_some_and(|(last, _)| mount >= last.as_str())
                {
                    return MountScan::SkipSubtree;
                }
                let lookup_zone = contracts::ROOT_ZONE_ID;
                let route = match self.vfs_router.try_route(mount, lookup_zone) {
                    Ok(Some(route)) => route,
                    Ok(None) => return MountScan::MayContainRows,
                    // Its locks are unknown, not absent.
                    Err(error) => {
                        tracing::warn!(%error, mount, "lock listing incomplete");
                        return MountScan::MayContainRows;
                    }
                };
                if extract_zone_from_canonical(&route.mount_point).1 != mount {
                    return MountScan::MayContainRows;
                }
                let zone = &route.zone_id;
                let subtree = route.logical_path(mount);
                let key_prefix = if mount == "/"
                    || prefix == mount
                    || prefix
                        .strip_prefix(mount)
                        .is_some_and(|s| s.starts_with('/'))
                {
                    format!("/{}", zone_relative_path(prefix, mount, Some(&subtree)))
                } else {
                    subtree.to_string()
                };
                let Ok(backend) = coordinator.locks_for_zone(self, zone) else {
                    return MountScan::MayContainRows;
                };
                let same_domain =
                    target.is_none_or(|decl| decl.zone == *zone && decl.subtree == subtree);
                let mut requested = limit;
                loop {
                    let rows = backend.list_locks(&key_prefix, requested);
                    if rows.is_empty() {
                        return if same_domain {
                            MountScan::Empty
                        } else {
                            MountScan::MayContainRows
                        };
                    }
                    let exhausted = rows.len() < requested;
                    let mut matching = std::collections::BTreeSet::new();
                    for info in rows {
                        let Some(path) = project_zone_key(mount, &subtree, &info.path) else {
                            continue;
                        };
                        if !path.starts_with(prefix) {
                            continue;
                        }
                        // A more-specific mount can shadow an older root-zone row.
                        // Only expose the lock through a spelling that still routes
                        // to this exact domain/key.
                        let route = match self.vfs_router.try_route(&path, lookup_zone) {
                            Ok(Some(route)) => route,
                            Ok(None) => continue,
                            // An unconfirmed spelling is withheld like a shadowed one.
                            Err(error) => {
                                tracing::warn!(%error, %path, "lock listing incomplete");
                                continue;
                            }
                        };
                        if &route.zone_id != zone || route.logical_path(&path) != info.path {
                            continue;
                        }
                        matching.insert(path.clone());
                        let mut projected = info.clone();
                        projected.path = path.clone();
                        visible.insert(path, shared_lock_to_kernel(projected));
                        if visible.len() > limit {
                            visible.pop_last();
                        }
                    }
                    // More-specific mounts can shadow rows from this domain.
                    // Fetch past them rather than returning an incomplete page.
                    if exhausted || matching.len() >= limit || requested == usize::MAX {
                        return MountScan::MayContainRows;
                    }
                    requested = requested.saturating_mul(2);
                }
            });
        visible.into_values().collect()
    }

    // ── Advisory lock primitive ─────────────────────────────────

    /// Acquire or extend an advisory lock.
    ///
    /// `lock_id` empty → try-acquire (returns `Some(new_uuid)` or
    /// `None` on conflict). `lock_id` non-empty → extend TTL
    /// (returns `Some(lock_id)` or `None` if holder not found).
    ///
    /// `max_holders` parametrizes the lock shape: `1` is a mutex,
    /// `> 1` is a counting semaphore.
    pub fn sys_lock(
        &self,
        path: &str,
        lock_id: &str,
        max_holders: u32,
        ttl_secs: u64,
        holder_info: &str,
    ) -> Result<Option<String>, KernelError> {
        let (backend, key) = self.advisory_lock_target(path, contracts::ROOT_ZONE_ID, None)?;
        let ttl_secs = ttl_secs.min(u32::MAX as u64) as u32;
        if lock_id.is_empty() {
            let generated_id = uuid::Uuid::new_v4().to_string();
            let acquired = backend
                .acquire(&key, &generated_id, max_holders, ttl_secs, holder_info)
                .map_err(|e| KernelError::IOError(format!("sys_lock({path}): {e}")))?;
            Ok(if acquired { Some(generated_id) } else { None })
        } else {
            let extended = backend
                .extend(&key, lock_id, ttl_secs)
                .map_err(|e| KernelError::IOError(format!("sys_lock({path}): {e}")))?;
            Ok(if extended {
                Some(lock_id.to_string())
            } else {
                None
            })
        }
    }

    /// Release a specific holder, or force-release all holders.
    pub fn sys_unlock(&self, path: &str, lock_id: &str, force: bool) -> Result<bool, KernelError> {
        let (backend, key) = self.advisory_lock_target(path, contracts::ROOT_ZONE_ID, None)?;
        if force {
            backend
                .force_release(&key)
                .map_err(|e| KernelError::IOError(format!("sys_unlock({path}): {e}")))
        } else {
            backend
                .release(&key, lock_id)
                .map_err(|e| KernelError::IOError(format!("sys_unlock({path}): {e}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::lock::locks::LocalLocks;
    use crate::hal::distributed_coordinator::{
        ClusterInfo, CoordinatorResult, DistributedCoordinator, ShareInfo,
    };
    use crate::meta_store::MetaStore;
    use contracts::lock_state::LockState;
    use std::collections::BTreeMap;

    struct Zones(BTreeMap<String, Arc<dyn Locks>>);

    impl DistributedCoordinator for Zones {
        fn list_zones(&self, _: &Kernel) -> Vec<String> {
            self.0.keys().cloned().collect()
        }
        fn cluster_info(&self, _: &Kernel, _: &str) -> CoordinatorResult<ClusterInfo> {
            unreachable!()
        }
        fn create_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<()> {
            unreachable!()
        }
        fn remove_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
            unreachable!()
        }
        fn join_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
            unreachable!()
        }
        fn wire_mount(&self, _: &Kernel, _: &str, _: &str, _: &str) -> CoordinatorResult<()> {
            unreachable!()
        }
        fn unwire_mount(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<()> {
            unreachable!()
        }
        fn share_zone(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<ShareInfo> {
            unreachable!()
        }
        fn lookup_share(&self, _: &Kernel, _: &str) -> CoordinatorResult<Option<ShareInfo>> {
            unreachable!()
        }
        fn metastore_for_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<Arc<dyn MetaStore>> {
            unreachable!()
        }
        fn locks_for_zone(&self, _: &Kernel, zone: &str) -> CoordinatorResult<Arc<dyn Locks>> {
            self.0
                .get(zone)
                .cloned()
                .ok_or_else(|| "zone unavailable".into())
        }
    }

    fn locks() -> Arc<dyn Locks> {
        Arc::new(LocalLocks::new(Arc::new(parking_lot::Mutex::new(
            LockState::new(),
        ))))
    }

    #[test]
    fn a_temporarily_unavailable_mount_propagates_to_lock_operations() {
        use crate::core::vfs_router::{MountNamespace, MountProjection};
        use crate::meta_store::MetaStoreError;

        let root = locks();
        let k = Kernel::new();
        k.set_distributed_coordinator(Arc::new(Zones(BTreeMap::from([(
            "root".into(),
            root.clone(),
        )]))));
        let ns = MountNamespace::new(
            Arc::new(MountProjection::default()),
            Box::new(|_, _| Err(MetaStoreError::Unavailable("group is opening".into()))),
        );
        assert!(k.vfs_router.mount_namespace.set(Arc::new(ns)).is_ok());
        let path = "/library/book";
        assert!(matches!(
            k.sys_lock(path, "", 1, 60, "reader"),
            Err(KernelError::WouldBlock(_))
        ));
        assert!(root.get_lock(path).is_none());
    }

    #[test]
    fn lock_queries_project_prefixes_before_limiting_and_skip_shadowed_rows() {
        let root = locks();
        let shared = locks();
        let k = Kernel::new();
        k.set_distributed_coordinator(Arc::new(Zones(BTreeMap::from([
            ("root".into(), root.clone()),
            ("shared".into(), shared.clone()),
        ]))));
        k.vfs_router.add_mount("/", "root", None, false);
        // A stale pre-mount row must not hide a later visible root lock.
        assert!(root.acquire("/agents/stale", "old", 1, 60, "test").unwrap());
        assert!(root.acquire("/z/seat", "local", 1, 60, "test").unwrap());
        // A nonmatching earlier row must not consume a prefix query's cap.
        assert!(shared
            .acquire("/a/earlier", "other", 1, 60, "test")
            .unwrap());
        assert!(shared
            .acquire("/agents/worker/seat", "live", 1, 60, "test")
            .unwrap());
        k.vfs_router
            .add_federation_mount("/agents", "root", None, "shared", "/agents", false);
        k.vfs_router
            .add_federation_mount("/alias", "root", None, "shared", "/agents", false);
        assert_eq!(
            k.list_advisory_locks("/agents", 1)[0].path,
            "/agents/worker/seat"
        );
        assert_eq!(
            k.list_advisory_locks("/alias", 1)[0].path,
            "/alias/worker/seat"
        );
        assert_eq!(
            k.list_advisory_locks("/ag", 1)[0].path,
            "/agents/worker/seat"
        );
        assert!(k.list_advisory_locks("", 0).is_empty());
        let root_only = k.list_advisory_locks("/z", 1);
        assert_eq!(root_only[0].holders[0].lock_id, "local");
        assert!(k
            .list_advisory_locks("", 20)
            .iter()
            .all(|row| row.path != "/agents/stale"));
        assert_eq!(
            k.advisory_lock_info("/alias/worker/seat", "root", None)
                .unwrap()
                .holders[0]
                .lock_id,
            "live"
        );
        // With cap=1, the stale root row sorts before the legitimate row:
        // overfetching must still find the first visible lock.
        k.vfs_router.remove("/alias", "root");
        assert_eq!(k.list_advisory_locks("", 1)[0].path, "/agents/worker/seat");
        assert!(shared.force_release("/agents/worker/seat").unwrap());
        assert_eq!(k.list_advisory_locks("", 1)[0].path, "/z/seat");
    }

    #[test]
    fn a_lease_tracks_the_original_authority_through_wrapper_and_mount_changes() {
        use crate::kernel::OperationContext;
        let k = Kernel::new();
        let ctx = OperationContext::new("user", "root", false, Some("alice"), false);
        let shared = locks();
        let install = |backend: Arc<dyn Locks>| {
            k.set_distributed_coordinator(Arc::new(Zones(BTreeMap::from([(
                "shared".into(),
                backend,
            )]))));
        };
        install(shared.clone());
        let mount = |target: &str| {
            k.vfs_router
                .add_federation_mount("/in", "root", None, "shared", target, false);
        };
        mount("/agents");
        let path = "/in/alice/seat";
        let lease = k
            .claim_stream_consumer("/in//alice/seat/", &ctx, 60)
            .unwrap()
            .unwrap();
        assert_eq!(lease.key(), "/agents/alice/seat");
        assert!(k.claim_stream_consumer(path, &ctx, 60).unwrap().is_none());

        // A new wrapper over the same underlying lock map is normal.
        install(Arc::new(LocalLocks::new(shared.shared_state_arc())));
        assert!(lease.renew(&k, &ctx, 60).unwrap());
        let before = shared.get_lock(lease.key()).unwrap();
        assert!(k.vfs_router.remove("/in", "root"));
        mount("/elsewhere");
        assert!(matches!(
            lease.renew(&k, &ctx, 600),
            Err(KernelError::NotCommitted(_))
        ));
        assert_eq!(shared.get_lock(lease.key()).unwrap(), before);
        assert!(k.vfs_router.remove("/in", "root"));
        mount("/agents");
        let replacement = locks();
        install(replacement.clone());
        let next = k.claim_stream_consumer(path, &ctx, 60).unwrap().unwrap();
        let live = replacement.get_lock(next.key()).unwrap();
        assert!(matches!(
            lease.renew(&k, &ctx, 600),
            Err(KernelError::NotCommitted(_))
        ));
        assert_eq!(shared.get_lock(lease.key()).unwrap(), before);
        assert!(lease.release().unwrap());
        assert!(shared.get_lock(next.key()).is_none());
        assert_eq!(replacement.get_lock(next.key()).unwrap(), live);
        assert!(next.release().unwrap());
    }

    #[test]
    fn plain_mounts_keep_full_keys_and_missing_distributed_zones_fail_closed() {
        let root = locks();
        let k = Kernel::new();
        k.set_distributed_coordinator(Arc::new(Zones(BTreeMap::from([("root".into(), root)]))));
        k.vfs_router.add_mount("/", "root", None, false);
        k.vfs_router.add_mount("/work", "root", None, false);
        k.vfs_router.add_mount("/other", "root", None, false);
        assert!(k
            .sys_lock("/work/seat", "", 1, 60, "first")
            .unwrap()
            .is_some());
        assert!(k
            .sys_lock("/other/seat", "", 1, 60, "second")
            .unwrap()
            .is_some());
        assert!(k
            .sys_lock("/work/seat", "", 1, 60, "conflict")
            .unwrap()
            .is_none());
        assert_eq!(k.list_advisory_locks("/work", 1)[0].path, "/work/seat");
        k.vfs_router
            .add_federation_mount("/missing", "root", None, "absent", "/", false);
        assert!(k
            .sys_lock("/missing/seat", "", 1, 60, "no fallback")
            .is_err());
        assert!(k
            .advisory_lock_info("/missing/seat", "root", None)
            .is_none());
    }
}
