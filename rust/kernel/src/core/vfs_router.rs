//! VFSRouter — kernel mount table SSOT for **runtime routing state**.
//!
//! Each `MountEntry` is the in-memory record for one mount: storage backend
//! and optional per-mount metastore. Together they form `VFSRouter`, an
//! LPM-routable container keyed by zone-canonical paths.
//!
//! **SSOT scope**: VFSRouter is authoritative for runtime path→backend
//! routing. DT_MOUNT *metadata* (the fact that a mount exists, its zone_id,
//! backend_name) is additionally persisted in the parent zone's metastore
//! so federation can replicate mount topology via raft. VFSRouter is
//! populated on boot from those metastore records + DLC.mount() calls.
//!
//! Access control lives one layer up (rebac); the mount table is pure routing.
//!
//! Concurrency: `DashMap` for lock-free reads on the syscall hot path. Add/
//! remove are rare (mount-lifecycle events) so the per-shard write lock is
//! invisible in practice.

mod drivers;
mod exports;
mod namespace;
mod projection;
mod scopes;
use crate::core::metadata_sync::MountObserver;
pub use crate::core::metadata_sync::MountObserverRef;
pub use namespace::{
    AppliedMount, MountBinding, MountDeclarations, MountNamespace, MountSource, MountedStorage,
    RemoteMountPath, ZoneImage, ZoneLookup,
};
pub use projection::MountProjection;
pub(crate) use scopes::MountScan;

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use smallvec::SmallVec;
use std::sync::Arc;

use crate::abc::object_store::ObjectStore;

/// Whether this binding exposes the backing store's own filesystem names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendRole {
    MountedFilesystem,
    ContentStorage,
}

use crate::meta_store::MetaStore;

// Stack-resident canonical-key buffer for the routing hot path.
// 192 bytes covers `/{zone_id}/{path}` for typical workloads (zone_id
// is a short slug, paths are usually <180 chars). Longer keys spill
// to heap automatically — still correct, just no longer zero-alloc.
//
// Used by [`VFSRouter::route_in_zone`] to skip the `format!`-into-String
// that `canonicalize_mount_path` performs on every syscall.
type CanonKey = SmallVec<[u8; 192]>;

// Core canonicalize logic shared by the String-returning public helper
// and the stack-buffer hot-path form. Writes `/{zone_id}` or
// `/{zone_id}/{stripped_path}` into `buf`, clearing any previous content.
fn canonicalize_into(buf: &mut CanonKey, path: &str, zone_id: &str) {
    buf.clear();
    buf.push(b'/');
    buf.extend_from_slice(zone_id.as_bytes());
    let stripped = path.trim_start_matches('/');
    if !stripped.is_empty() {
        buf.push(b'/');
        buf.extend_from_slice(stripped.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// MountEntry — runtime record for a single mount
// ---------------------------------------------------------------------------

/// Per-mount runtime record.
///
/// `backend` is `Arc` so the root-zone mount's backend can be cheaply
/// cloned into every federation child-zone mount that reuses it.
/// Federation needs shared ownership without re-initialising the
/// backend per child zone.
///
/// `metastore` is `Arc` because the same metastore instance may be handed
/// in from a separate crate (e.g. `rust/raft::ZoneMetaStore`) via
/// `install_metastore`, and that crate keeps its own `Arc` reference to
/// the underlying state machine. Shared ownership is required.
pub struct MountEntry {
    observer: MountObserver,
    pub backend_role: BackendRole,
    /// Storage backend (CAS local, S3, OpenAI, gRPC remote, …).
    /// `None` means "no Rust backend available" — sys_read/sys_write fall
    /// back to caller-side handling (e.g. Python connector).
    pub backend: Option<Arc<dyn ObjectStore>>,

    /// Per-mount metastore for metadata operations. `None` means use the
    /// kernel's global `Kernel::metastore` instead. Federation mode wires a
    /// `ZoneMetaStore` here per zone.
    pub metastore: Option<Arc<dyn MetaStore>>,

    /// True when this mount is an external connector whose reads/writes
    /// must be handled by Python (no Rust fast path available).
    pub is_external: bool,

    /// For federation mounts: the zone id this mount points INTO.
    /// Populated by `wire_federation_mount_impl`. `None` for plain local
    /// mounts (backend-only, non-federation). Carried through
    /// [`RouteResult::zone_id`] so writes tag inode metadata with the
    /// owning zone rather than the caller's ambient zone, and
    /// `federation_share` can derive `(parent_zone, zone-relative prefix)`
    /// from a global path via the existing routing table.
    pub target_zone_id: Option<String>,

    /// For federation mounts: WHICH SUBTREE of `target_zone_id` this mount
    /// exposes. `None` or `"/"` is the whole zone.
    ///
    /// The other half of a mount's target identity, and it lives here with
    /// `target_zone_id` because [`VFSRouter::try_route`] is what turns a caller
    /// path into a zone-relative one. Several mounts of ONE zone are
    /// indistinguishable without it: stripping the mount prefix alone maps
    /// `/agents/win-ai` and `/conversations/win-ai` both to `win-ai`, so the
    /// two share a location in any backend they share and a key in any
    /// metastore keyed the same way (nexi-lab/nexus-vfs#361).
    ///
    /// Holding it anywhere else is how that bug survived its first fix: a
    /// subtree known only to the per-mount metastore made metadata keys
    /// disjoint while [`RouteResult::backend_path`] — computed here — stayed
    /// mount-relative, so the CONTENT still collided. One rule, one owner.
    pub target_subtree: Option<String>,

    /// Cached `backend.as_cas().is_some()` — CAS-vs-PAS classification
    /// is fixed at backend-set time, not per syscall. Set by
    /// [`MountEntry::new`] and refreshed by [`VFSRouter::rebind_missing_backends`]
    /// (the only two places `backend` is written), so the cache cannot
    /// drift relative to the backend it describes.
    pub is_cas: bool,
}

impl MountEntry {
    /// A routed observer belongs to one physical and metadata storage pair.
    pub(crate) fn retire_observer(&mut self) {
        self.observer = MountObserver::default();
    }

    fn is_local_binding(&self) -> bool {
        self.backend_role == BackendRole::MountedFilesystem
            && (self.target_zone_id.is_none() || self.backend.is_some())
    }

    /// Construct a backend entry. Bootstrap may attach its metastore separately;
    /// a caller supplying both storage pillars publishes them together.
    pub fn new(backend: Option<Arc<dyn ObjectStore>>) -> Self {
        let is_cas = backend.as_ref().is_some_and(|b| b.as_cas().is_some());
        Self {
            observer: MountObserver::default(),
            backend_role: BackendRole::MountedFilesystem,
            backend,
            metastore: None,
            is_external: false,
            target_zone_id: None,
            target_subtree: None,
            is_cas,
        }
    }

    /// Builder-style target-zone setter (federation mounts only).
    pub fn with_target_zone(mut self, target_zone_id: impl Into<String>) -> Self {
        self.target_zone_id = Some(target_zone_id.into());
        self
    }

    /// Builder-style setter for the subtree of the target zone this mount
    /// exposes. `"/"` records `None` — the whole zone — so a whole-zone mount
    /// and a pre-subtree mount are the same thing to [`VFSRouter::try_route`].
    #[must_use]
    pub fn with_target_subtree(mut self, target_subtree: &str) -> Self {
        self.target_subtree = if target_subtree == "/" || target_subtree.is_empty() {
            None
        } else {
            Some(target_subtree.to_string())
        };
        self
    }

    /// Builder-style external-flag setter.
    pub fn with_is_external(mut self, is_external: bool) -> Self {
        self.is_external = is_external;
        self
    }
}

// ---------------------------------------------------------------------------
// RouteResult — returned by VFSRouter::try_route
// ---------------------------------------------------------------------------

/// Result of a successful LPM route lookup.
///
/// `mount_point` carries the **zone-canonical key** (`/{zone_id}{user_path}`),
/// which is the same form `VFSRouter` is keyed by. Pass it straight into
/// `VFSRouter::{read_content, write_content, get_canonical, …}` without
/// re-canonicalizing.
#[derive(Clone)]
pub struct RouteResult {
    /// Local observation authority for this filesystem installation.
    pub observer: MountObserverRef,
    /// Zone-relative key when a native filesystem has a distinct disk-relative path.
    pub driver_zone_path: Option<String>,
    pub file_publication: Option<Arc<dyn crate::abc::object_store::FilePublisher>>,
    pub backend_role: BackendRole,
    /// Zone-canonical key (`/{zone_id}{user_mount_point}`).
    pub mount_point: String,
    /// Path relative to the mount root (no leading slash).
    pub backend_path: String,
    /// Destination zone id for the routed mount. Populated from the
    /// canonicalized key's leading segment so metadata writes use the
    /// mount's zone, not the caller's ambient zone.
    pub zone_id: String,
    /// True when the routed mount is an external connector — Python must
    /// dispatch the operation through a Python-side backend adapter.
    pub is_external: bool,
    /// True when the routed backend is content-addressed (CAS).
    ///
    /// Derived from the backend trait's `as_cas()` downcast — single
    /// source of truth, no string-prefix sniffing on a label.
    pub is_cas: bool,
    /// Per-mount metastore Arc, populated from the same DashMap lookup
    /// that produced the routing result. `None` when the mount has no
    /// per-mount metastore wired — callers fall back to the kernel's
    /// global metastore via [`RouteResult::resolve_metastore`].
    ///
    /// Carried inline so the syscall hot path does not perform a second
    /// `VFSRouter::get_canonical` lookup just to fetch the metastore Arc
    /// after `try_route()` already did one.
    pub metastore: Option<Arc<dyn MetaStore>>,
    /// Per-mount backend Arc, populated from the same DashMap lookup that
    /// produced the routing result. `None` when the mount has no Rust
    /// backend (Python-side connector). Hot-path callers dispatch through
    /// the trait method (`route.backend.as_ref()?.read_content(...)`)
    /// instead of going back through a `VFSRouter::read_content` wrapper
    /// that would re-probe the entry table for the same mount we just
    /// routed to.
    pub backend: Option<Arc<dyn ObjectStore>>,
    /// Mirror of [`MountEntry::target_zone_id`].  `Some` when the routed
    /// entry is a federation mount (cross-zone or peer-only same-zone);
    /// `None` for plain local mounts.  Carried inline so io.rs federation
    /// peer dispatch can detect "this route lives on a peer node" without
    /// a second `vfs_router.get_canonical` lookup. `route.zone_id` alone
    /// is the RESOLVED zone (target if set, caller otherwise) — it can't
    /// distinguish "I routed into the caller's own zone" from "I routed
    /// into a federation target that happens to equal the caller's
    /// zone", which is the signal the placeholder MountEntry needs.
    pub target_zone_id: Option<String>,
}

pub enum PathLocation {
    Local(Option<RouteResult>),
    Remote(RemoteMountPath),
}

impl PathLocation {
    /// The route this node serves the path from. A mount that another volume
    /// serves has none here, and that is the error.
    pub(crate) fn local(self) -> Result<Option<RouteResult>, crate::meta_store::MetaStoreError> {
        match self {
            Self::Local(route) => Ok(route),
            Self::Remote(mount) => Err(crate::meta_store::MetaStoreError::Unavailable(format!(
                "mount '{}:{}' selects remote volume '{}'",
                mount.parent_zone, mount.slot, mount.target_zone
            ))),
        }
    }
}

fn shadows_surface(local: &Option<RouteResult>, mount_point: &str) -> bool {
    local
        .as_ref()
        .is_some_and(|r| r.mount_point.len() > mount_point.len())
}

impl RouteResult {
    /// Zone-local metadata key for this visible spelling.
    pub(crate) fn logical_path<'a>(&'a self, visible: &'a str) -> std::borrow::Cow<'a, str> {
        if let Some(path) = &self.driver_zone_path {
            path.as_str().into()
        } else if self.target_zone_id.is_some() {
            format!("/{}", self.backend_path.trim_start_matches('/')).into()
        } else {
            visible.into()
        }
    }

    /// Match the visible mount point even when it exposes a non-root target subtree.
    pub(crate) fn is_mount_point(&self, visible: &str) -> bool {
        self.visible_mount_point().trim_end_matches('/') == visible.trim_end_matches('/')
    }

    /// Visible surface of this mount, without the canonical key's zone component.
    pub(crate) fn visible_mount_point(&self) -> &str {
        canonical_parts(&self.mount_point).1
    }

    /// Zone-local key for an immediate child of the routed directory.
    pub(crate) fn child_key(&self, visible_child: &str) -> String {
        let (directory, name) = visible_child
            .rsplit_once('/')
            .unwrap_or(("", visible_child));
        let parent = self.logical_path(if directory.is_empty() { "/" } else { directory });
        format!("{}/{name}", parent.trim_end_matches('/'))
    }

    /// The filesystem whose native names are exposed by this route.
    pub(crate) fn namespace_backend(&self) -> Option<&dyn ObjectStore> {
        match self.backend_role {
            BackendRole::MountedFilesystem => self.backend.as_deref(),
            BackendRole::ContentStorage => None,
        }
    }

    /// Resolve the metastore for this mount, falling back to a
    /// kernel-supplied global metastore when the mount has no per-mount
    /// override. Returns `None` only when both are absent.
    pub fn resolve_metastore(
        &self,
        global_fallback: Option<&Arc<dyn MetaStore>>,
    ) -> Option<Arc<dyn MetaStore>> {
        self.metastore
            .as_ref()
            .map(Arc::clone)
            .or_else(|| global_fallback.map(Arc::clone))
    }

    /// True when this route is a federation-peer mount — i.e. the routed
    /// MountEntry is the placeholder shape installed by
    /// `wire_mount_core` on non-SSOT voters (no local backend) but
    /// carries a `target_zone_id` pointing at the peer that owns the
    /// LocalConnector for these bytes.
    ///
    /// Used internally by the `via_federation_*` / `supplement_*`
    /// behavior methods below to gate per-route — callers in
    /// `kernel/io.rs` and `kernel/mod.rs` should reach for those
    /// methods rather than predicating on this directly, so the
    /// federation-peer-mount concept stays a one-place check.
    #[inline]
    pub fn is_federation_peer_mount(&self) -> bool {
        self.backend.is_none() && self.target_zone_id.is_some()
    }

    // ── Federation-peer behavior methods ───────────────────────────────
    //
    // Two patterns for federation-peer-mounts (placeholder MountEntry
    // shape; no local backend; target_zone_id points at the SSOT peer):
    //
    // * **PURE-DEFER** (`via_federation_*`) — peer-only dispatch; the
    //   caller's local-side path runs only when this returns `None`,
    //   meaning "this route is not a federation-peer-mount; fall
    //   through to your local handling".  `Some(value)` carries the
    //   peer dispatch result and the caller short-circuits with it.
    //
    // * **SUPPLEMENT** (`supplement_*`) — peer fires ALONGSIDE the
    //   caller's local-side path; no return value.  For mkdir /
    //   rename / setattr, the local metastore mutation must happen
    //   IMMEDIATELY so the joiner's VFSRouter routes children of
    //   the new entry correctly — raft LWW dedupes the peer's
    //   eventual replicated mirror against ours.  See
    //   [[feedback_defer_to_peer_only_for_byte_ops]] for the full
    //   rationale on which syscalls take which pattern.
    //
    // No-op on non-federation-peer-mount routes — the methods become
    // zero-cost when the routed mount has a local backend (the common
    // case).  Internally each delegates to the kernel's
    // `federation_peer_*` dispatch arms; the later HAL collapse
    // re-points these bodies to `kernel.distributed_coordinator()
    // .peer_*` without touching call sites.

    // `via_federation_write` deleted: under the uniform local-first
    // sys_write contract (PR #98), sys_write on a federation-peer-
    // mount placeholder routes to the kernel-global federation_cache
    // backend (`kernel.federation_cache_arc()`, accessor in
    // `kernel/src/federation/coordinator_wiring.rs`) so bytes land
    // on the WRITER's local fs.  The metastore.put records
    // `last_writer_address = self`; sys_read's last-writer-aware
    // fallback retrieves bytes from the actual writer via the
    // existing `via_federation_read` arm.  No syscall site needs to
    // dispatch a write to a peer anymore.

    /// Ask the backing peer when this route has no local backend.
    pub fn via_federation_stat(
        &self,
        kernel: &crate::kernel::Kernel,
        peer_path: &str,
    ) -> Result<Option<crate::abc::object_store::BackendStat>, crate::kernel::KernelError> {
        let Some(target) = self.federation_target_zone() else {
            return Ok(None);
        };
        kernel
            .distributed_coordinator()
            .peer_stat(kernel, target, peer_path)
    }

    /// Zone to consult for directory names owned by a remote filesystem.
    pub(crate) fn remote_filesystem_zone(&self) -> Option<&str> {
        match self.backend_role {
            BackendRole::MountedFilesystem => self.federation_target_zone(),
            BackendRole::ContentStorage => None,
        }
    }

    /// Pure-defer unlink: peer's `NexusVFSService.Delete` runs the
    /// full unlink lifecycle (metastore delete plus backend delete
    /// plus raft replication).
    ///
    /// Returns `Some(true)` when the peer delete succeeded,
    /// `Some(false)` when the route is a federation peer mount but
    /// dispatch missed (peer unreachable, coordinator without an
    /// installed grpc_ops, observability warns fire), and `None`
    /// when this is not a federation route (caller falls through
    /// to local unlink).
    #[inline]
    pub fn via_federation_unlink(
        &self,
        kernel: &crate::kernel::Kernel,
        peer_path: &str,
    ) -> Option<bool> {
        let target_zone = self.federation_target_zone()?;
        Some(
            kernel
                .distributed_coordinator()
                .peer_delete_file(kernel, target_zone, peer_path),
        )
    }

    /// Supplement mkdir: fires the peer's `NexusVFSService.Mkdir`
    /// alongside the caller's local metastore.put for the DT_DIR row.
    /// Best-effort — dispatch failure is logged by the coordinator
    /// observability path, not surfaced to the caller, so the local
    /// flow proceeds regardless.  See module-level rationale.
    #[inline]
    pub fn supplement_mkdir(
        &self,
        kernel: &crate::kernel::Kernel,
        peer_path: &str,
        parents: bool,
        exist_ok: bool,
    ) {
        let Some(target_zone) = self.federation_target_zone() else {
            return;
        };
        let _ = kernel.distributed_coordinator().peer_mkdir(
            kernel,
            target_zone,
            peer_path,
            parents,
            exist_ok,
        );
    }

    /// Supplement rename: fires the peer's `NexusVFSService.Rename`
    /// alongside the caller's local `metastore.rename_path`.
    /// Best-effort — same silent-miss semantics as `supplement_mkdir`.
    #[inline]
    pub fn supplement_rename(
        &self,
        kernel: &crate::kernel::Kernel,
        old_path: &str,
        new_path: &str,
    ) {
        let Some(target_zone) = self.federation_target_zone() else {
            return;
        };
        let _ =
            kernel
                .distributed_coordinator()
                .peer_rename(kernel, target_zone, old_path, new_path);
    }

    /// Supplement setattr (DT_REG only): fires the peer's
    /// `NexusVFSService.Setattr` alongside the caller's local
    /// metastore.put for the DT_REG row.  Best-effort.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn supplement_setattr(
        &self,
        kernel: &crate::kernel::Kernel,
        peer_path: &str,
        mime_type: Option<&str>,
        content_id: Option<&str>,
        modified_at_ms: Option<i64>,
        created_at_ms: Option<i64>,
        size: Option<u64>,
        version: Option<u32>,
    ) {
        let Some(target_zone) = self.federation_target_zone() else {
            return;
        };
        let _ = kernel.distributed_coordinator().peer_setattr(
            kernel,
            target_zone,
            peer_path,
            mime_type,
            content_id,
            modified_at_ms,
            created_at_ms,
            size,
            version,
        );
    }

    /// Internal: return the target zone id for a federation-peer-mount
    /// route, or `None` for plain local routes.  Centralises the
    /// `backend.is_none() && target_zone_id.is_some()` predicate +
    /// the `target_zone_id.as_deref()` extraction so every `via_*` /
    /// `supplement_*` method shares the same gate shape.
    #[inline]
    fn federation_target_zone(&self) -> Option<&str> {
        if self.backend.is_some() {
            return None;
        }
        self.target_zone_id.as_deref()
    }
}

impl std::fmt::Debug for RouteResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteResult")
            .field("mount_point", &self.mount_point)
            .field("backend_path", &self.backend_path)
            .field("zone_id", &self.zone_id)
            .field("is_external", &self.is_external)
            .field("is_cas", &self.is_cas)
            .field("metastore", &self.metastore.is_some())
            .field("backend", &self.backend.is_some())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// VFSRouter — kernel-owned mount registry
// ---------------------------------------------------------------------------

pub struct VFSRouter {
    pub mount_namespace: std::sync::OnceLock<Arc<MountNamespace>>,
    entries: DashMap<String, MountEntry>,
    binding_revision: std::sync::atomic::AtomicU64,
}

impl Default for VFSRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl VFSRouter {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            binding_revision: Default::default(),
            mount_namespace: Default::default(),
        }
    }

    fn registered(&self, entry: &MountEntry) -> bool {
        self.mount_namespace.get().is_none() || entry.is_local_binding()
    }

    fn binding_changed(&self) {
        self.binding_revision
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    // ── Write ops (called by DLC.mount/unmount) ────────────────────────

    /// Upsert the backend-side fields of a mount entry under its
    /// zone-canonical key. The metastore slot is **never** written here —
    /// it is owned by `install_metastore`.
    ///
    /// Orthogonal-slot contract: each mount entry has two independent
    /// slots — backend-side (backend, is_external, target_zone_id) and
    /// metastore. `add` (and its wrappers `add_mount` /
    /// `add_federation_mount`) own the first; `install_metastore` owns
    /// the second. Neither operation clobbers the other's slot, so the
    /// federation bootstrap order — `attach_raft_zone_to_kernel` installs
    /// the metastore at `/` first, the root DLC mount adds the backend
    /// later (or vice versa) — converges to the same final state without
    /// any preserve-on-conflict heuristic.
    ///
    /// Atomic via `DashMap::entry()` — the read-decide-write sequence
    /// runs under one shard write lock, so a concurrent `install_metastore`
    /// for the same key cannot interleave.
    pub fn add(&self, mount_point: &str, zone_id: &str, entry: MountEntry) {
        debug_assert!(
            entry.metastore.is_none(),
            "VFSRouter::add ignores the metastore slot; callers must use \
             install_metastore (orthogonal-slot contract)",
        );
        self.publish_mount(mount_point, zone_id, entry);
    }

    /// Publish one captured route. An omitted metastore preserves bootstrap's
    /// existing slot; an explicit metastore replaces it with the backend under
    /// the same entry lock, so readers always capture a complete storage pair.
    fn publish_mount(&self, mount_point: &str, zone_id: &str, mut entry: MountEntry) {
        let canonical = canonicalize_mount_path(mount_point, zone_id);
        match self.entries.entry(canonical) {
            Entry::Occupied(mut occ) => {
                if entry.metastore.is_none() {
                    entry.metastore = occ.get().metastore.clone();
                }
                if self.registered(occ.get()) != self.registered(&entry) {
                    self.binding_changed();
                }
                *occ.get_mut() = entry;
            }
            Entry::Vacant(vac) => {
                if self.registered(&entry) {
                    self.binding_changed();
                }
                vac.insert(entry);
            }
        }
    }

    /// Register backend-side mount fields while preserving the metastore slot.
    pub fn add_mount(
        &self,
        mount_point: &str,
        zone_id: &str,
        backend: Option<Arc<dyn ObjectStore>>,
        is_external: bool,
    ) {
        self.add(
            mount_point,
            zone_id,
            MountEntry::new(backend).with_is_external(is_external),
        );
    }

    /// Install a caller-supplied storage pair as one routing-table update.
    pub(crate) fn add_mount_with_metastore(
        &self,
        mount_point: &str,
        zone_id: &str,
        backend: Option<Arc<dyn ObjectStore>>,
        metastore: Option<Arc<dyn MetaStore>>,
        is_external: bool,
    ) {
        let mut entry = MountEntry::new(backend).with_is_external(is_external);
        entry.metastore = metastore;
        self.publish_mount(mount_point, zone_id, entry);
    }

    /// Federation variant: install a mount that carries an explicit
    /// `target_zone_id` and the subtree of it this mount exposes. Routing
    /// through this mount resolves to the target zone, not the caller's
    /// ambient one — so writes tag inode metadata with the owning zone and
    /// `federation_share` can derive `(parent_zone, zone-relative prefix)`
    /// from a global path.
    ///
    /// `target_subtree` takes `"/"` for the whole zone. It is a parameter here,
    /// beside `target_zone_id`, because the two are one declaration: the caller
    /// that knows which zone a mount points into is the caller that knows which
    /// part of it. Splitting them let a mount be wired with a zone but no
    /// subtree, which is the state nexi-lab/nexus-vfs#361 describes.
    pub fn add_federation_mount(
        &self,
        mount_point: &str,
        zone_id: &str,
        backend: Option<Arc<dyn ObjectStore>>,
        target_zone_id: &str,
        target_subtree: &str,
        is_external: bool,
    ) {
        self.add(
            mount_point,
            zone_id,
            MountEntry::new(backend)
                .with_is_external(is_external)
                .with_target_zone(target_zone_id)
                .with_target_subtree(target_subtree),
        );
    }

    /// Remove a mount. Returns `true` if it existed.
    pub fn remove(&self, mount_point: &str, zone_id: &str) -> bool {
        let canonical = canonicalize_mount_path(mount_point, zone_id);
        if let Entry::Occupied(entry) = self.entries.entry(canonical) {
            if self.registered(entry.get()) {
                self.binding_changed();
            }
            entry.remove();
            true
        } else {
            false
        }
    }

    /// Replace (or set) the per-mount metastore on an entry.
    ///
    /// Upsert semantics: if no entry exists under ``canonical_key`` yet,
    /// a bare placeholder entry (no backend) is created and tagged with
    /// the metastore. This lets federation bootstrap attach a
    /// ``ZoneMetaStore`` at ``/`` before the root DLC mount registers its
    /// backend — when the backend mount arrives later, ``add`` preserves
    /// the already-installed metastore.
    ///
    /// Atomic via `DashMap::entry()` — the get-or-insert sequence runs
    /// under one shard write lock, so a concurrent `add` cannot create
    /// an entry between the lookup-miss and the insert and have its
    /// content clobbered.
    pub fn install_metastore(&self, canonical_key: &str, metastore: Arc<dyn MetaStore>) {
        match self.entries.entry(canonical_key.to_string()) {
            Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if !entry
                    .metastore
                    .as_ref()
                    .is_some_and(|store| Arc::ptr_eq(store, &metastore))
                {
                    entry.retire_observer();
                }
                entry.metastore = Some(metastore);
            }
            Entry::Vacant(vac) => {
                let mut entry = MountEntry::new(None);
                entry.metastore = Some(metastore);
                self.binding_changed();
                vac.insert(entry);
            }
        }
    }

    // ── Read ops ───────────────────────────────────────────────────────
    //
    // Returning `dashmap::mapref::one::Ref` (lifetime-tied to the table)
    // keeps the syscall hot path zero-allocation. Callers use the guard
    // immediately and let it drop.

    /// Borrow the entry under an exact canonical key.
    pub fn get_canonical(
        &self,
        canonical_key: &str,
    ) -> Option<dashmap::mapref::one::Ref<'_, String, MountEntry>> {
        self.entries.get(canonical_key)
    }

    /// Borrow the entry for `(mount_point, zone_id)`.
    pub fn get(
        &self,
        mount_point: &str,
        zone_id: &str,
    ) -> Option<dashmap::mapref::one::Ref<'_, String, MountEntry>> {
        let canonical = canonicalize_mount_path(mount_point, zone_id);
        self.entries.get(&canonical)
    }

    /// True if a mount exists under `(mount_point, zone_id)`.
    pub fn has(&self, mount_point: &str, zone_id: &str) -> bool {
        let canonical = canonicalize_mount_path(mount_point, zone_id);
        self.entries.contains_key(&canonical)
    }

    /// Borrow every entry mutably. Used by ``Kernel::release_metastores``
    /// (Issue #3765 Cat-5/6) to drop per-mount ``Arc<dyn MetaStore>`` so the
    /// underlying redb file handles are released on kernel close.
    pub fn entries_iter_mut(
        &self,
    ) -> impl Iterator<Item = dashmap::mapref::multiple::RefMutMulti<'_, String, MountEntry>> {
        self.entries.iter_mut()
    }

    /// Sorted zone-canonical mount keys. Fallible consumers can use `visit_mount_keys`
    /// to distinguish an incomplete namespace from an empty registry.
    pub fn canonical_keys(&self) -> Vec<String> {
        let mut keys = std::collections::BTreeSet::new();
        if let Err(error) = self.visit_mount_keys(|key| {
            keys.insert(key);
            std::ops::ControlFlow::Continue(())
        }) {
            tracing::warn!(%error, "mount registry enumeration incomplete");
        }
        keys.into_iter().collect()
    }

    /// Currently resolvable mount spellings of a zone-local path.
    pub fn project_zone_path(&self, zone: &str, path: &str) -> Vec<(String, String)> {
        let mut result: Vec<_> = self
            .zone_routes(zone, path)
            .filter_map(|result| match result {
                Ok(projection) => Some((projection.lookup_zone, projection.visible)),
                Err(error) => {
                    tracing::warn!(%zone, %error, "mount path enumeration incomplete");
                    None
                }
            })
            .collect();
        result.sort();
        result
    }

    pub(crate) fn zone_routes<'a>(
        &'a self,
        zone: &'a str,
        path: &'a str,
    ) -> projection::ZoneRoutes<'a> {
        projection::ZoneRoutes::new(self, zone, path)
    }

    fn driver_paths(&self, zone: &str, path: &str) -> std::collections::BTreeSet<(String, String)> {
        self.entries
            .iter()
            .filter_map(|entry| {
                if !self.registered(&entry) {
                    return None;
                }
                let (lookup_zone, mount) = extract_zone_from_canonical(entry.key());
                let target = entry.target_zone_id.as_deref().unwrap_or(&lookup_zone);
                if target != zone {
                    return None;
                }
                let visible = if entry.target_zone_id.is_some() {
                    project_zone_key(&mount, entry.target_subtree.as_deref().unwrap_or("/"), path)?
                } else if mount == "/"
                    || path == mount
                    || path
                        .strip_prefix(&mount)
                        .is_some_and(|tail| tail.starts_with('/'))
                {
                    path.to_owned()
                } else {
                    return None;
                };
                Some((lookup_zone, visible))
            })
            .collect()
    }

    /// Snapshot every non-empty backend registered on the mount table.
    ///
    /// Used by `KernelBlobFetcher` to resolve `ReadBlob` by content hash
    /// without caring which mount the blob originally landed on — CAS
    /// backends are content-addressed, so any local mount with the right
    /// blob satisfies the request.
    pub fn backends(&self) -> Vec<Arc<dyn ObjectStore>> {
        self.entries
            .iter()
            .filter_map(|e| e.backend.as_ref().map(Arc::clone))
            .collect()
    }

    /// Rebind `new_backend` into every entry matching `should_rebind`.
    /// Returns the number of entries touched.
    ///
    /// The router stays federation-agnostic — it only provides the
    /// "iterate + atomically update backend + refresh `is_cas`"
    /// mechanism. The caller (currently `Kernel::add_mount` on the
    /// root mount, which has the federation context) supplies the
    /// policy (predicate) that decides which entries should receive
    /// the new backend.
    ///
    pub fn rebind_missing_backends(
        &self,
        new_backend: &Arc<dyn ObjectStore>,
        should_rebind: impl Fn(&MountEntry) -> bool,
    ) -> usize {
        let new_is_cas = new_backend.as_cas().is_some();
        let mut rebound = 0;
        for mut entry in self.entries.iter_mut() {
            if should_rebind(entry.value()) {
                let registered = self.registered(&entry);
                if !entry
                    .backend
                    .as_ref()
                    .is_some_and(|old| Arc::ptr_eq(old, new_backend))
                {
                    entry.retire_observer();
                }
                entry.backend = Some(Arc::clone(new_backend));
                if self.registered(&entry) != registered {
                    self.binding_changed();
                }
                entry.is_cas = new_is_cas;
                rebound += 1;
            }
        }
        rebound
    }

    /// All user-facing mount points (zone prefix stripped, sorted).
    pub fn mount_points(&self) -> Vec<String> {
        let mut points: Vec<String> = self
            .canonical_keys()
            .into_iter()
            .map(|key| extract_zone_from_canonical(&key).1)
            .collect();
        points.sort();
        points
    }

    /// User-facing mount points STRICTLY nested under `parent_path`, visible
    /// from `zone_id` — the zone's own mounts plus root-zone mounts, matching
    /// [`Self::route`]'s zone-then-root fallback. Sorted + deduped; never
    /// includes `parent_path` itself or the root mount `/`.
    ///
    /// Recursive `sys_readdir` descends into each so a whole-subtree scan
    /// crosses local mount boundaries: a mount's metastore holds only its own
    /// entries, so the covering mount's prefix scan stops at a nested mount's
    /// root — the nested subtree is reached by scanning that mount too.
    pub fn child_mounts_under(&self, parent_path: &str, zone_id: &str) -> Vec<String> {
        let parent = parent_path.trim_end_matches('/');
        let is_root = parent.is_empty();
        let needle = if is_root {
            String::from("/")
        } else {
            format!("{parent}/")
        };
        let mut out: Vec<String> = self
            .entries
            .iter()
            .filter_map(|e| {
                if e.backend_role == BackendRole::ContentStorage {
                    return None;
                }
                let (mz, mp) = extract_zone_from_canonical(e.key());
                if mz != zone_id && mz != contracts::ROOT_ZONE_ID {
                    return None;
                }
                // Strict descendant of `parent` (never `parent` itself, never
                // the root mount "/"). `starts_with(needle)` where needle ends
                // in '/' enforces strictness.
                if mp == "/" {
                    None
                } else if is_root || mp.starts_with(&needle) {
                    Some(mp)
                } else {
                    None
                }
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// User-facing mount points whose per-mount metastore reports the
    /// given ``coherence_key``.
    ///
    /// Each crosslink has its own ``ZoneMetaStore`` allocation, so Arc
    /// identity does not group crosslinks of the same zone — each zone
    /// needs a storage-level identity that survives per-mount wrapping.
    /// ``MetaStore::coherence_key`` exposes that identity (stable
    /// integer; state-machine Arc pointer for raft-backed zones,
    /// ``None`` for standalone ``LocalMetaStore``).
    ///
    /// Kernel stays federation-agnostic — ``coherence_key`` is just an
    /// opaque ``usize``; the kernel never learns "zone id" or any other
    /// federation concept. Apply-side cache coherence fans out through
    /// this primitive: federation passes the state-machine identity,
    /// kernel returns every surface currently bound to it.
    pub fn mount_points_for_coherence_key(&self, key: usize) -> Vec<String> {
        let mut points: Vec<String> = self
            .entries
            .iter()
            .filter_map(|e| {
                e.value().metastore.as_ref().and_then(|existing| {
                    (existing.coherence_key() == Some(key))
                        .then(|| extract_zone_from_canonical(e.key()).1)
                })
            })
            .collect();
        points.sort();
        points
    }

    /// Number of mounted entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if the table has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    // ── LPM routing ────────────────────────────────────────────────────

    /// Longest-prefix-match routing within a zone, with fallback to the
    /// root zone's mounts.
    ///
    /// Walks zone-canonical mount keys from deepest to shallowest. If the
    /// caller's zone has no matching mount, retries once under the root
    /// zone — root mounts are the global default visible to every zone
    /// (federation or standalone). Pure routing — access control
    /// (read-only, admin-only, RBAC) lives in rebac, not here.
    ///
    /// `Ok(None)` means no mount covers the path. The miss reason is
    /// always the same ("no mount"), so callers construct their own
    /// caller-shaped error (`KernelError::FileNotFound`,
    /// `KernelError::PermissionDenied`, …) at the call site.
    ///
    /// `Err` means this node has no route to give: a zone is still opening,
    /// mount declarations are not applied yet, the replica is behind, or
    /// another volume serves the mount ([`Self::locate_path`] names it). It
    /// never means that the path is unmounted, so a caller reports it and
    /// does not continue as if no mount covered the path.
    pub fn try_route(
        &self,
        path: &str,
        zone_id: &str,
    ) -> Result<Option<RouteResult>, crate::meta_store::MetaStoreError> {
        self.locate_path(path, zone_id)?.local()
    }

    /// Resolve the current machine's part of a path, including its selected remote hop.
    pub fn locate_path(
        &self,
        path: &str,
        zone_id: &str,
    ) -> Result<PathLocation, crate::meta_store::MetaStoreError> {
        self.route_with_open(path, zone_id, true)
    }

    /// Apply-time lookup. A state machine publishing its image cannot open another group.
    pub fn route_resident(&self, path: &str, zone_id: &str) -> Option<RouteResult> {
        self.route_with_open(path, zone_id, false)
            .ok()?
            .local()
            .ok()
            .flatten()
    }

    fn route_with_open(
        &self,
        path: &str,
        zone_id: &str,
        allow_open: bool,
    ) -> Result<PathLocation, crate::meta_store::MetaStoreError> {
        let Some(ns) = self.mount_namespace.get() else {
            return Ok(PathLocation::Local(self.host_route(path, zone_id)));
        };
        let root = contracts::ROOT_ZONE_ID;
        if zone_id != root {
            if let Some(local) = self.route_matching(path, zone_id, true) {
                return Ok(PathLocation::Local(Some(local)));
            }
        }
        let resolution = ns.resolve(path, allow_open)?;
        self.location(ns, path, resolution, true)
    }

    /// Resume at the physical volume instance that confirmed the parent grant.
    pub fn resume_mount_path(
        &self,
        selected: &RemoteMountPath,
        subtree: &str,
        storage_identity: usize,
    ) -> Result<PathLocation, crate::meta_store::MetaStoreError> {
        let ns = self.mount_namespace.get().ok_or_else(|| {
            crate::meta_store::MetaStoreError::Unavailable("mount namespace unavailable".into())
        })?;
        let resolution = ns.resume(selected, subtree, storage_identity)?;
        self.location(ns, &selected.visible_path(), resolution, false)
    }

    fn location(
        &self,
        ns: &MountNamespace,
        path: &str,
        resolution: namespace::Resolution,
        from_root: bool,
    ) -> Result<PathLocation, crate::meta_store::MetaStoreError> {
        let root = contracts::ROOT_ZONE_ID;
        let local_route = || {
            from_root
                .then(|| self.route_matching(path, root, true))
                .flatten()
        };
        let local = match resolution {
            namespace::Resolution::Remote(selected) => {
                let local = local_route();
                if shadows_surface(&local, &canonicalize_mount_path(&selected.surface, root)) {
                    return Ok(PathLocation::Local(local));
                }
                return Ok(PathLocation::Remote(selected));
            }
            namespace::Resolution::Driver(site) => Some(site.route(self, ns, path)?),
            namespace::Resolution::Local => local_route(),
            namespace::Resolution::Federation {
                surface,
                target,
                image,
                export,
            } => {
                let local = local_route();
                let mount_point = canonicalize_mount_path(&surface, root);
                if shadows_surface(&local, &mount_point) {
                    return Ok(PathLocation::Local(local));
                }
                if let Some(disk) = export {
                    return disk
                        .route(&image, &surface, target)
                        .map(|r| PathLocation::Local(Some(r)));
                }
                let storage = image.storage(&surface, &target.subtree)?;
                let backend_path = zone_relative_path(path, &surface, Some(&target.subtree));
                let backend = self
                    .get("/", contracts::ROOT_ZONE_ID)
                    .and_then(|root| root.backend.clone());
                let metastore = storage.metadata;
                Some(RouteResult {
                    observer: Default::default(),
                    file_publication: storage.publisher,
                    driver_zone_path: None,
                    backend_role: BackendRole::ContentStorage,
                    mount_point,
                    backend_path,
                    zone_id: target.zone.clone(),
                    is_external: false,
                    is_cas: backend
                        .as_ref()
                        .is_some_and(|store| store.as_cas().is_some()),
                    backend,
                    target_zone_id: Some(target.zone),
                    metastore: Some(metastore),
                })
            }
        };
        Ok(PathLocation::Local(local))
    }

    fn host_route(&self, path: &str, zone_id: &str) -> Option<RouteResult> {
        let initial = self.route_in_zone(path, zone_id).or_else(|| {
            (zone_id != contracts::ROOT_ZONE_ID)
                .then(|| self.route_in_zone(path, contracts::ROOT_ZONE_ID))
                .flatten()
        })?;

        // Federation-mount recursion: when the LPM hit is a
        // federation_mount (resolved_zone != lookup zone), retry the
        // route inside the target zone's namespace.  Operator-installed
        // driver mounts (e.g. `--mount-driver
        // local-connector:sharedzone:/shared/cc-tasks/founder:{...}`)
        // are keyed under their own zone (`/sharedzone/...`), so an
        // initial root-zone LPM walks through the parent federation
        // mount (`/root/shared` → sharedzone) and hands back the
        // root_backend the federation install carries.  Without this
        // recursion the more-specific driver mount in the target zone
        // is unreachable, and reads/writes against paths under it
        // silently route through root's PathLocal instead of the
        // operator-configured backend.
        //
        // Cost is amortised at most one extra LPM walk per syscall, and
        // ONLY when the first walk actually resolves into a different
        // zone (i.e. the path crosses a federation mount) — the
        // overwhelming hit pattern (`/root/...` paths in the local zone)
        // takes a single walk and the early-return below skips the
        // second.
        if initial.zone_id != zone_id {
            if let Some(deeper) = self.route_in_zone(path, &initial.zone_id) {
                // Only prefer the deeper hit when it's *strictly more
                // specific* than the federation mount we routed
                // through — same canonical mount point means the
                // federation mount itself; keep the initial answer.
                if deeper.mount_point != initial.mount_point {
                    return Some(deeper);
                }
            }
        }

        Some(initial)
    }

    fn route_in_zone(&self, path: &str, zone_id: &str) -> Option<RouteResult> {
        self.route_matching(path, zone_id, false)
    }

    fn route_matching(&self, path: &str, zone_id: &str, local_only: bool) -> Option<RouteResult> {
        // Stack-buffered canonical key — zero-alloc for typical paths
        // (<192 chars after `/{zone_id}/{path}` expansion). The buffer
        // lives for the function body so `canonical` borrows can outlast
        // the LPM walk's iterative reslices.
        let mut buf: CanonKey = SmallVec::new();
        canonicalize_into(&mut buf, path, zone_id);
        // Inputs are `&str` (validated UTF-8) and we only inject ASCII
        // `'/'`; the byte buffer is necessarily valid UTF-8. Validation
        // is cheap (memchr) but unnecessary work on the hot path —
        // `unwrap` documents the invariant without a release-build
        // branch surviving optimization.
        let canonical: &str = std::str::from_utf8(&buf).expect("UTF-8 by construction");
        let mut current = canonical;

        loop {
            if let Some(entry) = self
                .entries
                .get(current)
                .filter(|entry| !local_only || entry.is_local_binding())
            {
                let mount_point = current.to_string();
                // Subtree-anchored, so the content address and the metadata key
                // agree for every mount of a shared zone.
                let backend_path =
                    zone_relative_path(canonical, current, entry.target_subtree.as_deref());
                let is_external = entry.is_external;
                // CAS-ness is cached at backend-set time (`MountEntry::new` /
                // `rebind_missing_backends`); the hot path just reads.
                let is_cas = entry.is_cas;
                let resolved_zone = entry
                    .target_zone_id
                    .clone()
                    .unwrap_or_else(|| zone_id.to_string());
                let metastore = entry.metastore.as_ref().map(Arc::clone);
                let backend = entry.backend.as_ref().map(Arc::clone);
                let target_zone_id = entry.target_zone_id.clone();
                let backend_role = entry.backend_role;
                let observer =
                    if backend_role == BackendRole::MountedFilesystem && backend.is_some() {
                        entry.observer.reference()
                    } else {
                        MountObserverRef::default()
                    };
                drop(entry);

                return Some(RouteResult {
                    observer,
                    file_publication: None,
                    driver_zone_path: None,
                    backend_role,
                    mount_point,
                    backend_path,
                    zone_id: resolved_zone,
                    is_external,
                    is_cas,
                    metastore,
                    backend,
                    target_zone_id,
                });
            }

            if current == "/" {
                break;
            }
            match current.rfind('/') {
                Some(0) => current = "/",
                Some(pos) => current = &canonical[..pos],
                None => break,
            }
        }
        None
    }

    // Backend-operation dispatch happens at the call site through the
    // pre-resolved ``RouteResult::backend`` Arc (see ``try_route()``).  The
    // syscall layer in ``kernel/io.rs`` always has a fresh ``RouteResult``
    // in scope, so no second DashMap lookup is needed to reach the
    // backend trait method.
}

// ---------------------------------------------------------------------------
// Path helpers — kernel-public so external crates (e.g. `rust/raft`) can
// produce keys consistent with the table.
// ---------------------------------------------------------------------------

/// Build the zone-canonical key `/{zone_id}{mount_point}`.
///
/// Examples:
/// - `("/workspace/file.txt", "root")` → `"/root/workspace/file.txt"`
/// - `("/", "zone-beta")` → `"/zone-beta"`
pub fn canonicalize_mount_path(path: &str, zone_id: &str) -> String {
    let stripped = path.trim_start_matches('/');
    if stripped.is_empty() {
        format!("/{}", zone_id)
    } else {
        format!("/{}/{}", zone_id, stripped)
    }
}

/// Inverse of [`canonicalize_mount_path`]: split a canonical key back into
/// `(zone_id, mount_point)`.
///
/// Examples:
/// - `"/root/workspace/file.txt"` → `("root", "/workspace/file.txt")`
/// - `"/zone-beta"` → `("zone-beta", "/")`
pub fn extract_zone_from_canonical(canonical: &str) -> (String, String) {
    let (zone, surface) = canonical_parts(canonical);
    (zone.to_owned(), surface.to_owned())
}

fn canonical_parts(canonical: &str) -> (&str, &str) {
    let key = canonical.trim_start_matches('/');
    key.find('/')
        .map_or((key, "/"), |start| key.split_at(start))
}

/// Convert a zone-relative path back to a global (user-facing) path using
/// the zone-canonical mount point.
///
/// Inverse of the zone-key transformation performed by
/// [`Kernel::zone_key`](crate::kernel::Kernel::zone_key): given the
/// canonical mount point and a zone-relative metastore key, reconstruct
/// the global path a user would pass to a syscall.
///
/// Examples:
/// - `("/root/corp", "/eng/foo.txt")` → `"/corp/eng/foo.txt"`
/// - `("/root", "/workspace/file.txt")` → `"/workspace/file.txt"`
/// - `("", "/workspace/file.txt")` → `"/workspace/file.txt"` (no-mount fallback)
pub fn zone_to_global(mount_point: &str, zone_path: &str) -> String {
    if mount_point.is_empty() {
        return zone_path.to_string();
    }
    let (_, user_mp) = extract_zone_from_canonical(mount_point);
    if user_mp == "/" {
        zone_path.to_string()
    } else {
        format!("{}{}", user_mp, zone_path)
    }
}

/// The part of `path` that sits under `mount_point`, borrowed, no leading
/// slash. `""` when `path` IS the mount point.
///
/// **Precondition:** `mount_point` is an LPM prefix of `path` aligned on a `/`
/// boundary (or `mount_point == path`, or `mount_point == "/"`).
/// [`VFSRouter::route_in_zone`] enforces this by construction — its walk only
/// inspects ancestors at `/` boundaries via `rfind('/')` — but the precondition
/// is implicit, so the `debug_assert!` spells it out and catches future misuse:
/// `path="/root/data2/x"` with `mount_point="/root/data"` would otherwise
/// silently produce `"2/x"` instead of a routing miss.
///
/// Stated once, here, rather than in each of the rules built on it. Release
/// mode degrades to the whole path instead of panicking: `path.get` rather than
/// `path[..]` keeps a precondition violation from taking the kernel down on a
/// non-UTF-8 boundary.
#[must_use]
pub fn mount_relative_path<'a>(path: &'a str, mount_point: &str) -> &'a str {
    debug_assert!(
        path == mount_point
            || mount_point == "/"
            || path
                .strip_prefix(mount_point)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
        "mount_relative_path called with non-LPM mount_point: path={path:?} \
         mount_point={mount_point:?}",
    );
    if path == mount_point {
        ""
    } else if mount_point == "/" {
        path.trim_start_matches('/')
    } else {
        path.get(mount_point.len()..)
            .unwrap_or(path)
            .trim_start_matches('/')
    }
}

/// Where `path` sits inside the zone its mount points into: the mount prefix
/// removed, re-anchored under the subtree the mount exposes. No leading slash.
///
/// **The one definition of a path's zone-relative location**, and the reason it
/// is one: a mount's content address ([`RouteResult::backend_path`]) and its
/// metadata key have to agree. They were computed separately — this function's
/// job here, and a near-copy in the per-mount metastore — and when only the
/// copy learned about subtrees, metadata keys became disjoint while content
/// kept colliding. Callers that need the metadata key use this too, so the two
/// cannot drift again (nexi-lab/nexus-vfs#361).
///
/// `target_subtree` of `None` or `"/"` means the mount exposes the whole zone:
/// the path reduces to its mount-relative form, which is what every mount did
/// before subtrees existed.
///
/// One allocation on either branch. `try_route` calls this for every syscall, and
/// stripping to an owned mount-relative path before joining the subtree onto it
/// would allocate twice — hence [`mount_relative_path`] borrows.
#[must_use]
pub fn zone_relative_path(path: &str, mount_point: &str, target_subtree: Option<&str>) -> String {
    let rest = mount_relative_path(path, mount_point);
    let Some(subtree) = target_subtree
        .map(|s| s.trim_start_matches('/'))
        .filter(|s| !s.is_empty())
    else {
        return rest.to_string();
    };
    if rest.is_empty() {
        subtree.to_string()
    } else {
        format!("{subtree}/{rest}")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Inverse of `zone_relative_path`: expose a backing key through a mount.
/// A key outside the mounted subtree has no spelling through that mount.
pub fn project_zone_key(mount: &str, subtree: &str, key: &str) -> Option<String> {
    let relative = if subtree.is_empty() || subtree == "/" {
        key
    } else if key == subtree {
        "/"
    } else {
        let suffix = key.strip_prefix(subtree)?;
        if !suffix.starts_with('/') {
            return None;
        }
        suffix
    };
    Some(if mount.is_empty() || mount == "/" {
        relative.to_owned()
    } else if relative == "/" {
        mount.to_owned()
    } else {
        format!("{mount}{relative}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> MountEntry {
        MountEntry::new(None)
    }

    #[test]
    fn test_canonicalize_mount_path() {
        assert_eq!(
            canonicalize_mount_path("/workspace/file.txt", "root"),
            "/root/workspace/file.txt"
        );
        assert_eq!(canonicalize_mount_path("/", "root"), "/root");
        assert_eq!(canonicalize_mount_path("/a/b/c", "zone-1"), "/zone-1/a/b/c");
    }

    #[test]
    fn mount_point_comparison_uses_the_complete_visible_path() {
        let router = VFSRouter::new();
        router.add_mount("/", "root", None, false);
        router.add_mount("/desk/shelf", "root", None, false);
        let root = router.try_route("/", "root").unwrap().unwrap();
        assert!(root.is_mount_point("/"));
        assert!(!root.is_mount_point("/root"));
        let shelf = router.try_route("/desk/shelf", "root").unwrap().unwrap();
        assert!(shelf.is_mount_point("/desk/shelf/"));
        assert!(!shelf.is_mount_point("/shelf"));
        assert!(!shelf.is_mount_point("/desk/shelf/file"));
    }

    #[test]
    fn test_extract_zone_from_canonical() {
        assert_eq!(
            extract_zone_from_canonical("/root/workspace/file.txt"),
            ("root".into(), "/workspace/file.txt".into())
        );
        assert_eq!(
            extract_zone_from_canonical("/root"),
            ("root".into(), "/".into())
        );
        assert_eq!(
            extract_zone_from_canonical("/zone-1/a/b"),
            ("zone-1".into(), "/a/b".into())
        );
    }

    #[test]
    fn whole_zone_mounts_reduce_to_the_mount_relative_path() {
        for subtree in [None, Some("/"), Some("")] {
            assert_eq!(
                zone_relative_path("/root/workspace/data/file.txt", "/root/workspace", subtree),
                "data/file.txt"
            );
            assert_eq!(
                zone_relative_path("/root/workspace", "/root/workspace", subtree),
                ""
            );
            assert_eq!(zone_relative_path("/root/a/b", "/root", subtree), "a/b");
            assert_eq!(zone_relative_path("/a/b", "/", subtree), "a/b");
        }
    }

    /// The property #361 was: several mounts of ONE zone must land on disjoint
    /// zone-relative paths. Whole-zone mounts cannot (`None` throws the prefix
    /// away by design); a declared subtree is what keeps them apart.
    #[test]
    fn mounts_of_one_zone_only_stay_disjoint_when_they_declare_subtrees() {
        let aliased: Vec<String> = ["/agents", "/conversations", "/sessions"]
            .iter()
            .map(|mp| zone_relative_path(&format!("{mp}/win-ai"), mp, None))
            .collect();
        assert_eq!(aliased, ["win-ai", "win-ai", "win-ai"], "the bug");

        let declared: Vec<String> = ["/agents", "/conversations", "/sessions"]
            .iter()
            .map(|mp| zone_relative_path(&format!("{mp}/win-ai"), mp, Some(mp)))
            .collect();
        assert_eq!(
            declared,
            ["agents/win-ai", "conversations/win-ai", "sessions/win-ai"]
        );
    }

    /// A mount's own path is the subtree root, not the zone root — otherwise
    /// `readdir` of one prefix would list the whole zone.
    #[test]
    fn the_mount_point_itself_is_the_subtree_root() {
        assert_eq!(
            zone_relative_path("/agents", "/agents", Some("/agents")),
            "agents"
        );
        assert_eq!(zone_relative_path("/agents", "/agents", None), "");
    }

    /// The local mount path and the declared subtree are independent: `join
    /// <peer>:/<zone> <local-path>` lets two nodes expose one subtree at
    /// different paths, and they must still agree on the key.
    #[test]
    fn the_subtree_is_declared_not_derived_from_the_local_mount_path() {
        assert_eq!(
            zone_relative_path("/peer/a/win-ai", "/peer/a", Some("/agents")),
            "agents/win-ai"
        );
        assert_eq!(
            zone_relative_path("/elsewhere/win-ai", "/elsewhere", Some("/agents")),
            "agents/win-ai"
        );
    }

    #[test]
    fn test_basic_route() {
        let table = VFSRouter::new();
        table.add("/", "root", entry());
        table.add("/workspace", "root", entry());

        let r = table
            .try_route("/workspace/file.txt", "root")
            .unwrap()
            .unwrap();
        assert_eq!(r.mount_point, "/root/workspace");
        assert_eq!(r.backend_path, "file.txt");
    }

    #[test]
    fn test_route_falls_back_to_root() {
        let table = VFSRouter::new();
        table.add("/", "root", entry());

        let r = table.try_route("/unknown/path", "root").unwrap().unwrap();
        assert_eq!(r.mount_point, "/root");
        assert_eq!(r.backend_path, "unknown/path");
    }

    #[test]
    fn test_cross_zone_isolation() {
        let table = VFSRouter::new();
        table.add("/", "root", entry());
        table.add("/shared", "zone-beta", entry());

        // root zone falls back to root mount
        let r = table
            .try_route("/workspace/file.txt", "root")
            .unwrap()
            .unwrap();
        assert_eq!(r.mount_point, "/root");

        // zone-beta sees its own mount
        let r = table
            .try_route("/shared/doc.txt", "zone-beta")
            .unwrap()
            .unwrap();
        assert_eq!(r.mount_point, "/zone-beta/shared");
    }

    #[test]
    fn test_install_metastore_late() {
        use crate::meta_store::{FileMetadata, MetaStoreError};

        // Trivial in-memory MetaStore impl for the test.
        struct DummyMs;
        impl MetaStore for DummyMs {
            fn get(&self, _: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
                Ok(None)
            }
            fn put(&self, _: &str, _: FileMetadata) -> Result<(), MetaStoreError> {
                Ok(())
            }
            fn delete(&self, _: &str) -> Result<bool, MetaStoreError> {
                Ok(false)
            }
            fn list(&self, _: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
                Ok(vec![])
            }
            fn exists(&self, _: &str) -> Result<bool, MetaStoreError> {
                Ok(false)
            }
        }

        let table = VFSRouter::new();
        table.add("/data", "root", entry());
        let canonical = canonicalize_mount_path("/data", "root");

        // Initially no metastore.
        assert!(table.get_canonical(&canonical).unwrap().metastore.is_none());

        table.install_metastore(&canonical, Arc::new(DummyMs));
        assert!(table.get_canonical(&canonical).unwrap().metastore.is_some());
    }

    #[test]
    fn test_mount_management() {
        let table = VFSRouter::new();
        table.add("/data", "root", entry());
        assert!(table.has("/data", "root"));
        assert!(!table.has("/data", "other"));

        assert_eq!(table.canonical_keys(), vec!["/root/data"]);

        assert!(table.remove("/data", "root"));
        assert!(!table.has("/data", "root"));
    }

    // ── zone_to_global tests ─────────────────────────────────────────

    #[test]
    fn zone_to_global_root_mount() {
        // Root zone at "/" → zone-relative = global (no-op)
        assert_eq!(
            zone_to_global("/root", "/workspace/file.txt"),
            "/workspace/file.txt"
        );
        assert_eq!(zone_to_global("/root", "/"), "/");
    }

    #[test]
    fn zone_to_global_non_root_mount() {
        // Mount at "/corp" in root zone → zone-relative "/eng/foo.txt" → global "/corp/eng/foo.txt"
        assert_eq!(
            zone_to_global("/root/corp", "/eng/foo.txt"),
            "/corp/eng/foo.txt"
        );
        assert_eq!(zone_to_global("/root/corp", "/"), "/corp/");
    }

    #[test]
    fn zone_to_global_nested_mount() {
        // Nested mount at "/corp/eng" → zone-relative "/readme.md" → global "/corp/eng/readme.md"
        assert_eq!(
            zone_to_global("/root/corp/eng", "/readme.md"),
            "/corp/eng/readme.md"
        );
    }

    #[test]
    fn zone_to_global_empty_mount_fallback() {
        // No-mount fallback (empty mount_point) → pass-through
        assert_eq!(
            zone_to_global("", "/workspace/file.txt"),
            "/workspace/file.txt"
        );
    }

    #[test]
    fn zone_to_global_round_trip() {
        // canonicalize → route → zone_key → zone_to_global should recover original
        let table = VFSRouter::new();
        table.add("/corp", "root", entry());

        let global = "/corp/eng/foo.txt";
        let route = table.try_route(global, "root").unwrap().unwrap();
        let zone_path = if route.backend_path.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", route.backend_path)
        };
        let recovered = zone_to_global(&route.mount_point, &zone_path);
        assert_eq!(recovered, global);
    }

    /// Federation topology: two DISTINCT ``ZoneMetaStore`` Arcs (with
    /// different ``mount_point``s) can back the same zone's state
    /// machine — they share the same ``coherence_key``. The reverse
    /// lookup must return every surface with that key, and must NOT
    /// match a metastore with a different key (or ``None`` — single-node).
    #[test]
    fn mount_points_for_coherence_key_finds_direct_and_crosslinks() {
        /// Test stub — reports a caller-configured coherence key.
        /// Coherence keys are ``usize``, not ``Arc`` identity, so two
        /// distinct Arcs that report the same key represent two surfaces
        /// of the same underlying storage.
        struct KeyedStub {
            key: Option<usize>,
        }
        impl crate::meta_store::MetaStore for KeyedStub {
            fn get(
                &self,
                _: &str,
            ) -> Result<Option<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>
            {
                Ok(None)
            }
            fn put(
                &self,
                _: &str,
                _: crate::meta_store::FileMetadata,
            ) -> Result<(), crate::meta_store::MetaStoreError> {
                Ok(())
            }
            fn delete(&self, _: &str) -> Result<bool, crate::meta_store::MetaStoreError> {
                Ok(false)
            }
            fn list(
                &self,
                _: &str,
            ) -> Result<Vec<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>
            {
                Ok(Vec::new())
            }
            fn exists(&self, _: &str) -> Result<bool, crate::meta_store::MetaStoreError> {
                Ok(false)
            }
            fn coherence_key(&self) -> Option<usize> {
                self.key
            }
        }

        const CORP_KEY: usize = 0xC0;
        const FAMILY_KEY: usize = 0xFA;

        let corp_a: Arc<dyn MetaStore> = Arc::new(KeyedStub {
            key: Some(CORP_KEY),
        });
        let corp_b: Arc<dyn MetaStore> = Arc::new(KeyedStub {
            key: Some(CORP_KEY),
        }); // DISTINCT Arc, same coherence key — crosslink of the same zone.
        let family: Arc<dyn MetaStore> = Arc::new(KeyedStub {
            key: Some(FAMILY_KEY),
        });

        let table = VFSRouter::new();
        // Orthogonal-slot contract: add_mount fills backend-side, install_metastore
        // fills metastore. Order is irrelevant by construction.
        table.add_mount("/corp", "root", None, false);
        table.install_metastore(&canonicalize_mount_path("/corp", "root"), corp_a);
        table.add_mount("/family/work", "root", None, false);
        table.install_metastore(&canonicalize_mount_path("/family/work", "root"), corp_b);
        table.add_mount("/family", "root", None, false);
        table.install_metastore(&canonicalize_mount_path("/family", "root"), family);

        let mut corp_points = table.mount_points_for_coherence_key(CORP_KEY);
        corp_points.sort();
        assert_eq!(corp_points, vec!["/corp", "/family/work"]);

        let family_points = table.mount_points_for_coherence_key(FAMILY_KEY);
        assert_eq!(family_points, vec!["/family"]);

        // Unknown key → empty.
        assert!(table.mount_points_for_coherence_key(0xDEAD).is_empty());
    }

    #[test]
    fn child_mounts_under_returns_strict_visible_descendants() {
        let table = VFSRouter::new();
        table.add_mount("/", "root", None, false);
        table.add_mount("/repo", "root", None, false);
        table.add_mount("/repo/sub", "root", None, false);
        table.add_mount("/repo/rooted", "root", None, false);
        table.add_mount("/other", "root", None, false);
        // A mount registered ONLY in zone-beta.
        table.add_mount("/repo/zoned", "zone-beta", None, false);

        // Root readdir: every mount except "/" itself, root-zone only.
        let under_root = table.child_mounts_under("/", "root");
        assert!(under_root.contains(&"/repo".to_string()));
        assert!(under_root.contains(&"/repo/sub".to_string()));
        assert!(under_root.contains(&"/other".to_string()));
        assert!(
            !under_root.iter().any(|m| m == "/"),
            "never the root mount itself: {under_root:?}"
        );
        assert!(
            !under_root.contains(&"/repo/zoned".to_string()),
            "a zone-beta mount is invisible to a root-zone caller: {under_root:?}"
        );

        // Nested readdir: strict descendants of /repo only.
        let under_repo = table.child_mounts_under("/repo", "root");
        assert!(under_repo.contains(&"/repo/sub".to_string()));
        assert!(under_repo.contains(&"/repo/rooted".to_string()));
        assert!(
            !under_repo.contains(&"/repo".to_string()),
            "never the parent itself: {under_repo:?}"
        );
        assert!(
            !under_repo.contains(&"/other".to_string()),
            "not a descendant: {under_repo:?}"
        );

        // A zone-beta caller sees root-zone mounts (fallback) PLUS its own.
        let under_repo_beta = table.child_mounts_under("/repo", "zone-beta");
        assert!(
            under_repo_beta.contains(&"/repo/zoned".to_string()),
            "own-zone mount visible: {under_repo_beta:?}"
        );
        assert!(
            under_repo_beta.contains(&"/repo/sub".to_string()),
            "root-zone mount visible via fallback: {under_repo_beta:?}"
        );
    }

    // ── RouteResult federation behavior method pins ─────────────────────
    //
    // Two halves of the contract introduced by the FederationPeerClient
    // HAL collapse:
    //   * Non-federation routes (no `target_zone_id`, or with a local
    //     backend) — `via_federation_*` returns `None`, `supplement_*`
    //     is a no-op.  The coordinator MUST NOT be invoked.
    //   * Federation-peer-mount routes (no backend, target_zone_id set)
    //     — methods MUST delegate to the matching
    //     `DistributedCoordinator::peer_*` with the right (target_zone,
    //     path, ...) args.  Silent dispatch failure here would surface
    //     as the Mac↔Win Direction-A wedge.
    //
    // The fake coordinator records each call as a single canonical
    // string — the asserts read like the call site they protect.

    use crate::abc::meta_store::MetaStore;
    use crate::abc::object_store::BackendStat;
    use crate::hal::distributed_coordinator::{
        ClusterInfo, CoordinatorResult, DistributedCoordinator, ShareInfo,
    };
    use contracts::lock_state::Locks;
    use parking_lot::Mutex;

    #[derive(Default)]
    struct RecordingCoordinator {
        calls: Mutex<Vec<String>>,
    }

    impl RecordingCoordinator {
        fn record(&self, line: String) {
            self.calls.lock().push(line);
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().clone()
        }
    }

    impl DistributedCoordinator for RecordingCoordinator {
        // Non-peer-* trait methods are unused by these pins; supply
        // minimal Ok/empty stubs so the trait is satisfied.
        fn list_zones(&self, _kernel: &crate::kernel::Kernel) -> Vec<String> {
            Vec::new()
        }
        fn cluster_info(
            &self,
            _kernel: &crate::kernel::Kernel,
            _zone_id: &str,
        ) -> CoordinatorResult<ClusterInfo> {
            Err("not used by RouteResult pins".into())
        }
        fn create_zone(
            &self,
            _kernel: &crate::kernel::Kernel,
            _zone_id: &str,
        ) -> CoordinatorResult<()> {
            Err("not used by RouteResult pins".into())
        }
        fn remove_zone(
            &self,
            _kernel: &crate::kernel::Kernel,
            _zone_id: &str,
            _force: bool,
        ) -> CoordinatorResult<()> {
            Err("not used by RouteResult pins".into())
        }
        fn join_zone(
            &self,
            _kernel: &crate::kernel::Kernel,
            _zone_id: &str,
            _as_learner: bool,
        ) -> CoordinatorResult<()> {
            Err("not used by RouteResult pins".into())
        }
        fn wire_mount(
            &self,
            _kernel: &crate::kernel::Kernel,
            _parent_zone: &str,
            _mount_path: &str,
            _target_zone: &str,
        ) -> CoordinatorResult<()> {
            Err("not used by RouteResult pins".into())
        }
        fn unwire_mount(
            &self,
            _kernel: &crate::kernel::Kernel,
            _parent_zone: &str,
            _mount_path: &str,
        ) -> CoordinatorResult<()> {
            Err("not used by RouteResult pins".into())
        }
        fn share_zone(
            &self,
            _kernel: &crate::kernel::Kernel,
            _local_path: &str,
            _new_zone_id: &str,
        ) -> CoordinatorResult<ShareInfo> {
            Err("not used by RouteResult pins".into())
        }
        fn lookup_share(
            &self,
            _kernel: &crate::kernel::Kernel,
            _remote_path: &str,
        ) -> CoordinatorResult<Option<ShareInfo>> {
            Ok(None)
        }
        fn metastore_for_zone(
            &self,
            _kernel: &crate::kernel::Kernel,
            _zone_id: &str,
        ) -> CoordinatorResult<Arc<dyn MetaStore>> {
            Err("not used by RouteResult pins".into())
        }
        fn locks_for_zone(
            &self,
            _kernel: &crate::kernel::Kernel,
            _zone_id: &str,
        ) -> CoordinatorResult<Arc<dyn Locks>> {
            Err("not used by RouteResult pins".into())
        }

        // Peer-* overrides we DO observe — every call records the
        // (op, target_zone, key args) so the test asserts read like
        // the call site they protect.
        fn peer_stat(
            &self,
            _kernel: &crate::kernel::Kernel,
            target_zone: &str,
            peer_path: &str,
        ) -> Result<Option<BackendStat>, crate::kernel::KernelError> {
            self.record(format!("peer_stat(target={target_zone}, path={peer_path})"));
            Ok(Some(BackendStat {
                size: 42,
                is_dir: false,
            }))
        }
        fn peer_delete_file(
            &self,
            _kernel: &crate::kernel::Kernel,
            target_zone: &str,
            peer_path: &str,
        ) -> bool {
            self.record(format!(
                "peer_delete_file(target={target_zone}, path={peer_path})"
            ));
            true
        }
        fn peer_mkdir(
            &self,
            _kernel: &crate::kernel::Kernel,
            target_zone: &str,
            peer_path: &str,
            parents: bool,
            exist_ok: bool,
        ) -> bool {
            self.record(format!(
                "peer_mkdir(target={target_zone}, path={peer_path}, parents={parents}, exist_ok={exist_ok})"
            ));
            true
        }
        fn peer_rename(
            &self,
            _kernel: &crate::kernel::Kernel,
            target_zone: &str,
            old_path: &str,
            new_path: &str,
        ) -> bool {
            self.record(format!(
                "peer_rename(target={target_zone}, old={old_path}, new={new_path})"
            ));
            true
        }
        fn peer_setattr(
            &self,
            _kernel: &crate::kernel::Kernel,
            target_zone: &str,
            peer_path: &str,
            _mime_type: Option<&str>,
            _content_id: Option<&str>,
            _modified_at_ms: Option<i64>,
            _created_at_ms: Option<i64>,
            size: Option<u64>,
            _version: Option<u32>,
        ) -> bool {
            self.record(format!(
                "peer_setattr(target={target_zone}, path={peer_path}, size={:?})",
                size
            ));
            true
        }
    }

    fn install_recording_coordinator(kernel: &crate::kernel::Kernel) -> Arc<RecordingCoordinator> {
        let fake = Arc::new(RecordingCoordinator::default());
        kernel.set_distributed_coordinator(fake.clone() as Arc<dyn DistributedCoordinator>);
        fake
    }

    fn route_non_federation() -> RouteResult {
        // No backend + no target_zone_id — plain local mount that
        // never wired federation.  Both predicates fail.
        RouteResult {
            observer: Default::default(),
            file_publication: None,
            driver_zone_path: None,
            backend_role: BackendRole::MountedFilesystem,
            mount_point: "/root".to_string(),
            backend_path: "x".to_string(),
            zone_id: "root".to_string(),
            is_external: false,
            is_cas: false,
            metastore: None,
            backend: None,
            target_zone_id: None,
        }
    }

    fn route_federation_peer() -> RouteResult {
        // No backend + target_zone_id Some — placeholder MountEntry
        // shape installed by `wire_mount_core` on non-SSOT voters.
        RouteResult {
            observer: Default::default(),
            file_publication: None,
            driver_zone_path: None,
            backend_role: BackendRole::MountedFilesystem,
            mount_point: "/sharedzone".to_string(),
            backend_path: "x".to_string(),
            zone_id: "sharedzone".to_string(),
            is_external: false,
            is_cas: false,
            metastore: None,
            backend: None,
            target_zone_id: Some("sharedzone".to_string()),
        }
    }

    #[test]
    fn route_via_federation_stat_non_peer_returns_none_without_invoking_coordinator() {
        let kernel = crate::kernel::Kernel::new();
        let fake = install_recording_coordinator(&kernel);
        assert!(route_non_federation()
            .via_federation_stat(&kernel, "/x")
            .unwrap()
            .is_none());
        assert!(
            fake.calls().is_empty(),
            "non-federation route must not reach the coordinator: got {:?}",
            fake.calls()
        );
    }

    #[test]
    fn route_via_federation_stat_peer_route_calls_coordinator_with_target_zone() {
        let kernel = crate::kernel::Kernel::new();
        let fake = install_recording_coordinator(&kernel);
        let stat = route_federation_peer()
            .via_federation_stat(&kernel, "/x")
            .unwrap()
            .expect("peer dispatch should surface the coordinator hit");
        assert_eq!(stat.size, 42);
        assert_eq!(fake.calls(), vec!["peer_stat(target=sharedzone, path=/x)"]);
    }

    // `via_federation_write` tests removed under the uniform
    // local-first sys_write contract (PR #98).  Federation-peer-mount
    // placeholders no longer dispatch writes to a peer; they write to
    // the kernel-global federation-cache backend instead.  The
    // federation cache wiring + last-writer-aware read fallback are
    // pinned in [[federation_cache_e2e_pins]] / sys_read tests.

    #[test]
    fn only_a_remote_filesystem_supplies_directory_names_over_federation() {
        let mut remote = route_federation_peer();
        assert_eq!(remote.remote_filesystem_zone(), Some("sharedzone"));
        remote.backend_role = BackendRole::ContentStorage;
        assert_eq!(remote.remote_filesystem_zone(), None);
        assert_eq!(route_non_federation().remote_filesystem_zone(), None);
    }

    #[test]
    fn route_via_federation_unlink_wraps_dispatch_bool_in_some() {
        let kernel = crate::kernel::Kernel::new();
        let _fake = install_recording_coordinator(&kernel);
        let result = route_federation_peer().via_federation_unlink(&kernel, "/x");
        assert_eq!(result, Some(true));
    }

    #[test]
    fn route_supplement_mkdir_non_peer_route_is_noop() {
        let kernel = crate::kernel::Kernel::new();
        let fake = install_recording_coordinator(&kernel);
        route_non_federation().supplement_mkdir(&kernel, "/d", true, false);
        assert!(
            fake.calls().is_empty(),
            "non-federation supplement_mkdir must not invoke coordinator"
        );
    }

    #[test]
    fn route_supplement_mkdir_peer_route_threads_args_to_coordinator() {
        let kernel = crate::kernel::Kernel::new();
        let fake = install_recording_coordinator(&kernel);
        route_federation_peer().supplement_mkdir(&kernel, "/d", true, false);
        assert_eq!(
            fake.calls(),
            vec!["peer_mkdir(target=sharedzone, path=/d, parents=true, exist_ok=false)"]
        );
    }

    #[test]
    fn route_supplement_rename_peer_route_threads_old_and_new_paths() {
        let kernel = crate::kernel::Kernel::new();
        let fake = install_recording_coordinator(&kernel);
        route_federation_peer().supplement_rename(&kernel, "/a", "/b");
        assert_eq!(
            fake.calls(),
            vec!["peer_rename(target=sharedzone, old=/a, new=/b)"]
        );
    }

    #[test]
    fn route_supplement_setattr_peer_route_threads_size_arg() {
        let kernel = crate::kernel::Kernel::new();
        let fake = install_recording_coordinator(&kernel);
        route_federation_peer().supplement_setattr(
            &kernel,
            "/f",
            None,
            None,
            None,
            None,
            Some(99),
            None,
        );
        assert_eq!(
            fake.calls(),
            vec!["peer_setattr(target=sharedzone, path=/f, size=Some(99))"]
        );
    }
}
