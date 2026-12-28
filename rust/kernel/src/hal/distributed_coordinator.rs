//! `DistributedCoordinator` HAL trait — Control-Plane HAL §3.B.1.
//!
//! The kernel reaches distributed namespace state — zones, mounts, share
//! registry, per-zone metastore + locks — through this trait so
//! federation-aware syscalls dispatch via `kernel.distributed_coordinator()`
//! rather than naming raft types directly. Distributed state
//! (`ZoneManager`, `ZoneRaftRegistry`, tokio runtime, cross-zone mounts
//! reverse index) lives on the concrete impl, which the host binary
//! installs by calling
//! `nexus_raft::distributed_coordinator::RaftDistributedCoordinator::
//! install_with_kernel` at startup.
//!
//! Linux analogue: kernel's `struct super_operations` — the filesystem
//! abstraction surface that lets the VFS layer talk to any concrete
//! filesystem driver without knowing the driver type.
//!
//! ## Method shape
//!
//! Every method takes `kernel: &Kernel` so the trait impl can reach
//! kernel-side state (zone_manager, peer_client, dcache, vfs_router)
//! without holding its own back-references. Implementations are
//! therefore unit / lightweight structs that delegate into the
//! kernel's federation primitives.
//!
//! ## Trait surface (11 methods, four families)
//!
//! - **Introspection (2):** `list_zones`, `cluster_info`.
//! - **Zone lifecycle (3):** `create_zone`, `remove_zone`, `join_zone`.
//! - **Mount wiring (2):** `wire_mount` / `unwire_mount`.
//! - **Share registry (2):** `share_zone`, `lookup_share`.
//! - **Per-zone dispatch (2):** `metastore_for_zone`, `locks_for_zone`.
//!
//! Boot-time setup is the inherent `RaftDistributedCoordinator::
//! install_with_kernel` method — a once-per-process hook that wires
//! the slot and folds in DI plumbing (self-address, blob-fetcher slot
//! stash, apply-cb install, replay) outside the runtime trait surface.

use std::sync::Arc;

use crate::abc::meta_store::MetaStore;
use crate::abc::object_store::BackendStat;
use contracts::lock_state::Locks;

/// Result type used across the Control-Plane HAL. String errors carry
/// the raft / gRPC status messages verbatim from the underlying impl.
pub type CoordinatorResult<T> = Result<T, String>;

/// Opaque handle stashed by the coordinator install hook so the
/// raft-tier blob-fetcher handler can drain it. Kernel stores and
/// returns the handle so `nexus_raft::blob_fetcher_handler::install`
/// downcasts to the concrete type during boot wiring.
pub type BlobFetcherSlot = Box<dyn std::any::Any + Send + Sync>;

/// Bundled cluster status for one zone — typed return from
/// [`DistributedCoordinator::cluster_info`].
///
/// Fields cover the full set of introspection probes a caller might
/// want in one round-trip: leader identity, raft term, replication
/// counts, mount link count.
#[derive(Debug, Clone)]
pub struct ClusterInfo {
    pub zone_id: String,
    pub node_id: u64,
    pub has_store: bool,
    pub is_leader: bool,
    pub leader_id: u64,
    pub term: u64,
    pub commit_index: u64,
    pub applied_index: u64,
    pub voter_count: usize,
    pub witness_count: usize,
    /// Count of cross-zone mounts pointing at this zone across the cluster.
    pub links_count: i64,
}

/// Share-registry entry — typed return from
/// [`DistributedCoordinator::share_zone`] and
/// [`DistributedCoordinator::lookup_share`].
///
/// `share_zone` populates `copied_entries` with the count of metadata
/// entries copied during the atomic share operation. `lookup_share`
/// leaves it at `0` since lookups read the registry without copying.
#[derive(Debug, Clone)]
pub struct ShareInfo {
    pub zone_id: String,
    pub copied_entries: u64,
}

/// Consistency mode for a replicated write — a generic CAP-level contract at
/// the distributed-coordination boundary, deliberately independent of any
/// consensus mechanism. It names WHAT guarantee the caller wants, not HOW a
/// particular backend achieves it.
///
/// - `Sc` (strong) — linearizable: the write is not acknowledged until it is
///   durably accepted by a quorum. CP under CAP — becomes unavailable when a
///   quorum cannot be formed.
/// - `Ec` (eventual) — the write is accepted locally and propagated
///   asynchronously, converging on every replica over time. AP under CAP —
///   remains available under partition.
///
/// How each mode is realized (consensus round, gossip, async fan-out, …) is
/// entirely the DC implementor's concern; the kernel only names the contract.
/// Single SSOT — downstream tiers (e.g. the raft crate) re-export this rather
/// than defining their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consistency {
    /// Strong (linearizable) — acknowledged only after quorum-durable accept.
    Sc,
    /// Eventual — accepted locally, replicated asynchronously, converges.
    Ec,
}

/// Control-Plane HAL §3.B.1 trait — distributed namespace coordination.
///
/// Implementor: `nexus_raft::distributed_coordinator::RaftDistributedCoordinator`.
///
/// `Send + Sync + 'static` so the `Arc<dyn DistributedCoordinator>` can
/// be shared across syscall threads and the host binary's tokio
/// runtime without per-call cloning of trait objects.
pub trait DistributedCoordinator: Send + Sync + 'static {
    // ── Introspection ──────────────────────────────────────────────────

    /// List zone IDs the coordinator knows about. Returns an empty
    /// `Vec` when federation is inactive, so callers (e.g.
    /// `sys_listdir("/__zones__")`) get a stable shape regardless of
    /// federation state.
    fn list_zones(&self, kernel: &crate::kernel::Kernel) -> Vec<String>;

    /// Whether the coordinator's boot wiring has completed.
    ///
    /// This is the readiness signal for "the coordinator can accept
    /// zone-lifecycle calls" — independent of whether any zones have
    /// been loaded yet.  The two states differ in dynamic-bootstrap
    /// mode, where the daemon comes up with zero zones and waits for
    /// an explicit `create_zone("root")` or `JoinZone` RPC.
    ///
    /// Default impl falls back to `!list_zones().is_empty()` so
    /// existing implementations (e.g. the `Noop` shim) keep working
    /// without being forced to track a separate readiness flag.  The
    /// real Raft impl overrides this to return its `bootstrap_done`
    /// atomic — a strict superset of "has zones" that also captures
    /// the dynamic-bootstrap awaiting state.
    fn is_initialized(&self, kernel: &crate::kernel::Kernel) -> bool {
        !self.list_zones(kernel).is_empty()
    }

    /// Bundled cluster status for `zone_id` — leader identity, raft
    /// term, replication counts, mount link count. Single round-trip
    /// for all introspection fields.
    fn cluster_info(
        &self,
        kernel: &crate::kernel::Kernel,
        zone_id: &str,
    ) -> CoordinatorResult<ClusterInfo>;

    /// Peer endpoints (`host:port`) for every node in `zone_id`,
    /// **excluding** the local node and witness peers (witnesses don't
    /// serve content, only votes).
    ///
    /// Used by the kernel's sys_read backend-miss fan-out: when a
    /// federated zone's local backend has no bytes for a path, the
    /// kernel tries each peer's `BlobFetcher::read` via the
    /// `PeerBlobClient`.  Empty for non-federated zones or unknown
    /// zone ids, which makes the fan-out loop a natural no-op.
    ///
    /// Default impl returns `Vec::new()` so shim coordinators
    /// (`Noop` in tests / WASM) keep federation-disabled behavior
    /// without being forced to override.
    fn zone_peers(&self, _kernel: &crate::kernel::Kernel, _zone_id: &str) -> Vec<String> {
        Vec::new()
    }

    /// The same content peers, for callers that cannot infer absence from an
    /// incomplete address book. Only an authoritative roster can certify zero.
    fn complete_zone_peers(
        &self,
        _kernel: &crate::kernel::Kernel,
        _zone_id: &str,
    ) -> CoordinatorResult<Vec<String>> {
        Err("complete zone membership is unavailable".into())
    }

    // ── Zone lifecycle ────────────────────────────────────────────────

    /// Create (or look up an existing) raft zone with `zone_id`.
    /// Idempotent — repeat calls return the same zone. Wires the
    /// kernel-side apply-cb so DT_MOUNT events on the new zone
    /// propagate to the VFSRouter + Python DLC.
    fn create_zone(&self, kernel: &crate::kernel::Kernel, zone_id: &str) -> CoordinatorResult<()>;

    /// Remove a raft zone, cascade-unmounting every cross-zone mount
    /// pointing to it first. `force=true` honors the POSIX-style
    /// `unlink while i_links > 0` bypass for the case where the
    /// cascade can't fully drain references (raft replication race
    /// on a follower, partial unmount, …).
    fn remove_zone(
        &self,
        kernel: &crate::kernel::Kernel,
        zone_id: &str,
        force: bool,
    ) -> CoordinatorResult<()>;

    /// Join an existing raft zone as a voter (`as_learner=false`) or
    /// learner (`as_learner=true`). Used by `federation_join` to
    /// pull a zone advertised by a peer into the local node.
    fn join_zone(
        &self,
        kernel: &crate::kernel::Kernel,
        zone_id: &str,
        as_learner: bool,
    ) -> CoordinatorResult<()>;

    /// Join an existing raft cluster across nodes.
    ///
    /// Triggered by `sys_setattr DT_MOUNT` when the caller provides a
    /// non-empty `source` (semantically `mount remote-addr:/zone-id
    /// /local-path`).  Implementation:
    ///
    /// 1. Set up a local raft replica for `zone_id` with
    ///    `skip_bootstrap=true` and the leader at `leader_addr` in the
    ///    initial peer map.  No ConfState is bootstrapped locally —
    ///    the leader's snapshot is authoritative.
    /// 2. Send the `JoinZone` RPC to `leader_addr` carrying this
    ///    node's effective `node_id` + advertise address.  Followers
    ///    self-redirect via `JoinZoneResponse.leader_address`.
    /// 3. Leader proposes `ConfChangeV2 AddNode(self_id,
    ///    self_address)`.  When committed, the leader pushes a
    ///    snapshot with the authoritative ConfState, and this node's
    ///    raft instance applies it — `coordinator.list_zones` now
    ///    contains `zone_id`.
    ///
    /// Default impl returns `Err("not supported")` so shim impls (the
    /// noop coordinator) keep working without forcing them to wire
    /// the cross-node RPC plumbing.
    #[allow(unused_variables)]
    fn join_cluster(
        &self,
        kernel: &crate::kernel::Kernel,
        zone_id: &str,
        leader_addr: &str,
        as_learner: bool,
    ) -> CoordinatorResult<()> {
        Err("join_cluster not supported by this coordinator".to_string())
    }

    // ── Mount wiring ──────────────────────────────────────────────────

    /// Release the selected cross-zone mount through its physical parent.
    /// A parent using plain directory entries leaves the unlink to its metastore.
    fn release_mount(
        &self,
        _parent_zone: &str,
        _store_id: usize,
        _key: &str,
        _target_zone: &str,
    ) -> CoordinatorResult<bool> {
        Ok(false)
    }

    /// Wire a federation mount: register the dcache coherence callback,
    /// install the per-mount metastore, and seed the DCache entry.
    /// Leader-side fast-path; the apply-cb on the state machine is
    /// the correctness guarantee, this is the optimization.
    fn wire_mount(
        &self,
        kernel: &crate::kernel::Kernel,
        parent_zone: &str,
        mount_path: &str,
        target_zone: &str,
    ) -> CoordinatorResult<()>;

    /// Reverse the bookkeeping done by `wire_mount` — drop the
    /// VFSRouter slot, evict the DCache seed, remove the reverse-index
    /// entry. Paired with `wire_mount` for symmetric leader-side
    /// fast-path; the apply-cb is the correctness guarantee.
    fn unwire_mount(
        &self,
        kernel: &crate::kernel::Kernel,
        parent_zone: &str,
        mount_path: &str,
    ) -> CoordinatorResult<()>;

    // ── Share registry ────────────────────────────────────────────────

    /// Atomic share: copy a subtree from `local_path` into a freshly
    /// created `new_zone_id`, register the `local_path → new_zone_id`
    /// mapping in the raft-replicated share registry. Returns a
    /// [`ShareInfo`] with the new zone_id and copied-entry count.
    ///
    /// Single-call replacement for the older two-step
    /// `zone_share + register_share` orchestration.
    fn share_zone(
        &self,
        kernel: &crate::kernel::Kernel,
        local_path: &str,
        new_zone_id: &str,
    ) -> CoordinatorResult<ShareInfo>;

    /// Look up a previously-registered share by remote path. Returns
    /// `None` when the path was never shared on any cluster member;
    /// `Some(ShareInfo)` carries the resolved `zone_id` (with
    /// `copied_entries=0` since lookups do not copy).
    fn lookup_share(
        &self,
        kernel: &crate::kernel::Kernel,
        remote_path: &str,
    ) -> CoordinatorResult<Option<ShareInfo>>;

    // ── Per-zone dispatch ─────────────────────────────────────────────

    /// Construct a per-zone `MetaStore` impl backed by the federation's
    /// Raft state machine. Used by `Kernel::add_mount` when wiring a
    /// federation-mounted zone — the returned `Arc<dyn MetaStore>`
    /// goes onto the mount entry so all path lookups under that mount
    /// route through Raft.
    fn metastore_for_zone(
        &self,
        kernel: &crate::kernel::Kernel,
        zone_id: &str,
    ) -> CoordinatorResult<Arc<dyn MetaStore>>;

    /// Construct a per-zone distributed-lock backend. Replaces the
    /// kernel's default `LocalLocks` for the given zone so lock
    /// acquisitions replicate via `Command::AcquireLock` on every
    /// peer.
    fn locks_for_zone(
        &self,
        kernel: &crate::kernel::Kernel,
        zone_id: &str,
    ) -> CoordinatorResult<Arc<dyn Locks>>;

    // ── Cross-node peer dispatch ─────────────────────────────────────
    //
    // Federation-peer-mount sites in the syscall layer (sys_read /
    // sys_stat / sys_readdir / sys_unlink / sys_write / sys_mkdir /
    // sys_rename / sys_setattr) reach the SSOT peer through these
    // methods.  Each impl owns the iteration over `zone_peers`, the
    // self_addr filter, error accumulation, and the operator-visible
    // warn-loud observability for the three silent-failure paths
    // (target_zone unknown / zone_peers empty / all-peers RPC failed).
    // The actual per-peer gRPC call goes through an internal
    // `FederationGrpcOps` arc the coordinator's constructor receives
    // (see [`crate::federation::grpc_ops`]); kernel callers never
    // name that trait.
    //
    // `Option<T>` return shapes:
    //   * `Some(value)` — at least one non-self peer returned `Ok(Some(value))`.
    //   * `None`        — no peer hit (true miss, silent-failure path
    //                     surfaced via tracing::warn, or default Noop impl).

    /// Fetch bytes from the SSOT peer for the federation mount whose
    /// target zone is `target_zone`.  Pure-defer pattern — caller does
    /// NOT also run a local read, since the local placeholder mount
    /// has no backend.
    #[allow(unused_variables)]
    fn peer_read(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
        offset: u64,
    ) -> Option<Vec<u8>> {
        None
    }

    /// Stat a path on the SSOT peer.  Pure-defer pattern.
    #[allow(unused_variables)]
    fn peer_stat(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
    ) -> Result<Option<BackendStat>, crate::kernel::KernelError> {
        Err(crate::kernel::KernelError::Federation(
            "peer Stat is unavailable".into(),
        ))
    }

    /// A responding peer can supply an empty directory. Failure to observe
    /// a remote directory is reported to the checked caller.
    #[allow(unused_variables)]
    fn peer_list_dir(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
    ) -> Result<Vec<(String, u8)>, crate::kernel::KernelError> {
        Err(crate::kernel::KernelError::Federation(
            "peer directory listing is unavailable".into(),
        ))
    }

    /// Delete a regular file on the SSOT peer.  Pure-defer pattern.
    /// Returns `true` when at least one non-self peer's Delete
    /// succeeded.
    #[allow(unused_variables)]
    fn peer_delete_file(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
    ) -> bool {
        false
    }

    /// Remove a directory on the SSOT peer (recursive flag honored
    /// per `DRIVER_RMDIR` ABI).  Pure-defer pattern.
    #[allow(unused_variables)]
    fn peer_rmdir(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
        recursive: bool,
    ) -> bool {
        false
    }

    // `peer_write` removed under the uniform local-first sys_write
    // contract (PR #98).  Every voter writes bytes through its own
    // kernel-global federation-cache backend; cross-peer reads use
    // `peer_read` on the writer's address (resolved via
    // `FileMetadata.last_writer_address`).  No syscall site dispatches
    // a write to a peer anymore.

    /// Create a directory on the SSOT peer (parents / exist_ok flags
    /// honored).  SUPPLEMENT pattern — caller ALSO runs the local
    /// `metastore.put` for the DT_DIR row so the joiner's VFSRouter
    /// can route children of the new directory immediately.
    /// See [[feedback_defer_to_peer_only_for_byte_ops]].
    #[allow(unused_variables)]
    fn peer_mkdir(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
        parents: bool,
        exist_ok: bool,
    ) -> bool {
        false
    }

    /// Rename a file or directory on the SSOT peer.  SUPPLEMENT —
    /// caller ALSO runs the local `metastore.rename_path` so the
    /// VFSRouter observes the rename immediately and child ops on
    /// the new path route correctly.
    #[allow(unused_variables)]
    fn peer_rename(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        old_path: &str,
        new_path: &str,
    ) -> bool {
        false
    }

    /// Update DT_REG metadata on the SSOT peer.  SUPPLEMENT — caller
    /// ALSO runs the local `metastore.put` for the row.  Restricted
    /// to DT_REG entries; DT_MOUNT / DT_PIPE / DT_STREAM / DT_DIR /
    /// DT_LINK setattr branches are node-local.
    #[allow(clippy::too_many_arguments, unused_variables)]
    fn peer_setattr(
        &self,
        kernel: &crate::kernel::Kernel,
        target_zone: &str,
        peer_path: &str,
        mime_type: Option<&str>,
        content_id: Option<&str>,
        modified_at_ms: Option<i64>,
        created_at_ms: Option<i64>,
        size: Option<u64>,
        version: Option<u32>,
    ) -> bool {
        false
    }
}

/// No-op fallback used at `Kernel::new` so the coordinator slot is
/// always populated — Rust tests + embedders that don't run
/// federation keep the same call shape. Each method returns an
/// empty/`None` value or errors out with a clear
/// "DistributedCoordinator not installed" message; the host
/// binary's `install_distributed_coordinator` boot path replaces
/// this with the real `RaftDistributedCoordinator` impl before any
/// federation syscall fires.
pub struct NoopDistributedCoordinator;

impl DistributedCoordinator for NoopDistributedCoordinator {
    fn list_zones(&self, _kernel: &crate::kernel::Kernel) -> Vec<String> {
        Vec::new()
    }

    fn cluster_info(
        &self,
        _kernel: &crate::kernel::Kernel,
        _zone_id: &str,
    ) -> CoordinatorResult<ClusterInfo> {
        Err("DistributedCoordinator not installed".into())
    }

    fn create_zone(
        &self,
        _kernel: &crate::kernel::Kernel,
        _zone_id: &str,
    ) -> CoordinatorResult<()> {
        Err("DistributedCoordinator not installed".into())
    }

    fn remove_zone(
        &self,
        _kernel: &crate::kernel::Kernel,
        _zone_id: &str,
        _force: bool,
    ) -> CoordinatorResult<()> {
        Err("DistributedCoordinator not installed".into())
    }

    fn join_zone(
        &self,
        _kernel: &crate::kernel::Kernel,
        _zone_id: &str,
        _as_learner: bool,
    ) -> CoordinatorResult<()> {
        Err("DistributedCoordinator not installed".into())
    }

    fn wire_mount(
        &self,
        _kernel: &crate::kernel::Kernel,
        _parent_zone: &str,
        _mount_path: &str,
        _target_zone: &str,
    ) -> CoordinatorResult<()> {
        Err("DistributedCoordinator not installed".into())
    }

    fn unwire_mount(
        &self,
        _kernel: &crate::kernel::Kernel,
        _parent_zone: &str,
        _mount_path: &str,
    ) -> CoordinatorResult<()> {
        Err("DistributedCoordinator not installed".into())
    }

    fn share_zone(
        &self,
        _kernel: &crate::kernel::Kernel,
        _local_path: &str,
        _new_zone_id: &str,
    ) -> CoordinatorResult<ShareInfo> {
        Err("DistributedCoordinator not installed".into())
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
        Err("DistributedCoordinator not installed".into())
    }

    fn locks_for_zone(
        &self,
        _kernel: &crate::kernel::Kernel,
        _zone_id: &str,
    ) -> CoordinatorResult<Arc<dyn Locks>> {
        Err("DistributedCoordinator not installed".into())
    }
}

impl NoopDistributedCoordinator {
    pub fn arc() -> Arc<dyn DistributedCoordinator> {
        Arc::new(NoopDistributedCoordinator)
    }
}
