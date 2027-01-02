//! Concrete `DistributedCoordinator` implementation.
//!
//! `RaftDistributedCoordinator` is the raft-crate impl of the
//! `DistributedCoordinator` trait the kernel exposes. The Cargo edge
//! runs `raft → kernel`; the kernel installs an
//! `Arc<dyn DistributedCoordinator>` into its `federation` slot from
//! the binary boot path, and federation-aware syscalls dispatch through
//! the trait.
//!
//! ## Provider shape
//!
//! `RaftDistributedCoordinator` owns the federation-side state:
//!
//! * `Arc<ZoneManager>` — per-zone Raft groups + gRPC server.
//! * `Arc<ZoneRaftRegistry>` — zone-id → ZoneConsensus lookup.
//! * `tokio::runtime::Handle` — kernel-shared runtime for raft proposes.
//! * `mount_reconciliation_done` — the "federation bootstrap finished"
//!   atomic flag previously read by `/healthz/ready`.
//!
//! Trait methods receive `kernel: &Kernel` so they can reach kernel-side
//! primitives (vfs_router, dcache, peer_client, set_self_address) without
//! holding back-references; the provider only owns the raft-side state.
// A discarded `Result` on this surface is how federation fails silently: the
// mount is committed but not wired, the zone is joined remotely but not
// locally, the trust set is refreshed into the void. Denying the discard here
// forces every site to say which it is — handled, or deliberately idempotent.
#![deny(clippy::let_underscore_must_use)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use contracts::lock_state::Locks;
use dashmap::DashMap;
use kernel::abc::meta_store::MetaStore;
use kernel::abc::object_store::BackendStat;
use kernel::core::vfs_router::canonicalize_mount_path as canonicalize;
use kernel::federation::grpc_ops::FederationGrpcOps;
use kernel::hal::distributed_coordinator::{
    ClusterInfo, CoordinatorResult, DistributedCoordinator, ShareInfo,
};
use kernel::kernel::Kernel;

use crate::prelude::{FullStateMachine, ZoneConsensus};
use crate::transport::NodeAddress;
use crate::zone_meta_store::ResidentMountDeclarations;
use crate::zone_meta_store::ZoneMetaStore;
use crate::{ZoneHandle, ZoneManager};

/// Node-level random ID filename — opaque random u64 minted at first
/// daemon boot, persisted across restarts, regenerated after a wipe.
///
/// Format: 8 bytes BE u64.  Absent = fresh daemon — mint a new ID
/// and persist.  Present = restart — reuse the persisted ID.
///
/// Architecture: `docs/architecture/federation-memo.md` § 6.3.1.
const NODE_ID_FILE: &str = crate::node_storage::ID_FILE;

/// Cadence for `bootstrap_or_join_zone`'s JoinZone retry loop when
/// every peer in NEXUS_PEERS is unreachable.  Indefinite by design —
/// the daemon waits for the operator to bring up the first peer with
/// `NEXUS_BOOTSTRAP_NEW=1`; any deadline here would just make the
/// failure mode "silently exit on misconfig" instead of "stay up and
/// retry".
const JOIN_ZONE_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Per-attempt timeout for the JoinZone RPC during bootstrap.
const JOIN_ZONE_RPC_TIMEOUT_SECS: u64 = 5;
const FOUNDER_REJOIN_PROBE_ATTEMPTS: u32 = 3;

/// Upper bound on the post-`JoinZone` wait for the joiner's local
/// replica to apply the ConfState that names it.  Bounds offline
/// `nexusd-cluster join` so a stuck leader / lossy network terminates the
/// CLI with a clear error rather than silently writing a half-baked data
/// dir.  10 s easily covers the typical 10 ms tick + replication
/// round-trip; a stalled AppendEntries past that point is
/// operator-actionable.
const JOIN_ZONE_APPLY_WAIT: Duration = Duration::from_secs(10);

/// Join rounds every terminating join (the offline `join` CLI, a boot
/// joiner's federation and control zones, the coordinator's follower
/// `create_zone`, the typed ZoneJoin RPC) spends on failures before it gives
/// up — about 30 s at
/// [`JOIN_ZONE_RETRY_INTERVAL`], enough to absorb a leader election on the
/// remote. A round that finds this node a learner the leader is still
/// catching up spends nothing.
pub const BOUNDED_JOIN_ATTEMPTS: u32 = 15;
const JOIN_ZONE_APPLY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// A route derived from a persisted DT_MOUNT, indexed by target zone.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CrossZoneMount {
    parent_zone_id: String,
    zone_path: String,
    global_path: String,
    target_subtree: String,
}

/// Which form a DT_MOUNT path arrives in.
///
/// Both forms reach the wiring, and they are NOT distinguishable by looking
/// at the string: a zone-relative `/shared/cc-tasks` and a global
/// `/shared/cc-tasks` are the same characters. The wiring used to guess with a
/// prefix test, which is decidable only while each zone has exactly one mount
/// point — mount a zone at a second path and the guess is wrong under every
/// mount point except the one the string happens to match.
///
/// So the producer says which it has. The leader knows it holds the global
/// path because that is what `sys_setattr` was called with; a raft apply event
/// knows it holds the zone-relative one because the metastore stripped the
/// parent prefix before replicating it.
#[derive(Debug, Clone, Copy)]
enum MountPath<'a> {
    /// The global VFS path, as the leader's `sys_setattr` saw it.
    Global(&'a str),
    /// Stripped to the parent zone's metastore form, as a raft apply event
    /// delivers it (`/cc-tasks/founder` for a row written at global
    /// `/shared/cc-tasks/founder`).
    ZoneRelative(&'a str),
}

/// Raft-backed `DistributedCoordinator` impl.
///
/// All state is `OnceLock` so the provider is `Send + Sync + 'static`
/// without interior mutability noise.  [`Self::install_with_kernel`]
/// populates the slots; subsequent calls observe a stable snapshot.
pub struct RaftDistributedCoordinator {
    zone_manager: OnceLock<Arc<ZoneManager>>,
    runtime: OnceLock<tokio::runtime::Handle>,
    bootstrap_done: AtomicBool,
    /// Reverse index `target_zone_id → mount projections`, including subtree.
    /// — derived cache for `wire_mount` reconstruction logic, populated as
    /// federation mounts get wired.  Node-local: replication SSOT lives in
    /// the DT_MOUNT entries on the metastore, this is only a fast-lookup
    /// shadow; rebuilt from scratch on process restart by the reconcile loop.
    ///
    /// Wrapped in `Arc` so the apply-cb closures (one per parent zone)
    /// can capture a cheap clone — they can't borrow from `&self`.
    cross_zone_mounts: Arc<DashMap<String, Vec<CrossZoneMount>>>,
    /// DT_MOUNT entries seen but not yet wireable, as
    /// `(parent_zone, zone_relative_mount_path, target_zone)`.
    ///
    /// A nested mount cannot be wired before its parent's mount is in
    /// `cross_zone_mounts` (that is what reconstructs its global path), and
    /// zones now become resident in whatever order they are touched — so
    /// "wire what you can, keep what you can't, retry on the next zone" is the
    /// ordering mechanism. It replaces a rescan of every zone per newly wired
    /// zone, which was quadratic in zone count.
    /// `(parent_zone, mount_path, decl)` — the declaration carries the target
    /// zone AND its subtree, so a deferred wire re-applies the same mount
    /// rather than a whole-zone guess at it.
    deferred_mounts: Arc<parking_lot::Mutex<Vec<(String, String, crate::raft::MountDecl)>>>,
    /// Per-peer typed-RPC client used by `peer_*` to dispatch
    /// `NexusVFSService.{Read,Write,Stat,Readdir,Delete,Mkdir,Rename,Setattr}`
    /// against zone voters.  Set by `install_with_kernel`; unset means
    /// the coordinator's `peer_*` impls warn-loud and return None
    /// (every dispatch surfaces as a silent miss via the PR #94
    /// observability path — caller's empty-result fallback fires).
    grpc_ops: OnceLock<Arc<dyn FederationGrpcOps>>,
}

impl RaftDistributedCoordinator {
    pub fn new() -> Self {
        Self {
            zone_manager: OnceLock::new(),
            runtime: OnceLock::new(),
            bootstrap_done: AtomicBool::new(false),
            cross_zone_mounts: Arc::new(DashMap::new()),
            deferred_mounts: Arc::new(parking_lot::Mutex::new(Vec::new())),
            grpc_ops: OnceLock::new(),
        }
    }

    /// Canonical boot wiring for the cluster-profile binary
    /// (`nexusd-cluster`).
    ///
    /// Wires this provider against an already-built kernel, zone
    /// manager, and tokio runtime, then activates every DT_MOUNT
    /// entry on disk, publishes the kernel's federation self-address,
    /// hands the blob-fetcher slot to the raft gRPC server, and marks
    /// the coordinator initialised.  Idempotent.
    ///
    /// Without this method:
    ///   * the DT_MOUNT apply-cb is never installed on `root` (or any
    ///     other loaded zone) — DT_MOUNT entries committed via
    ///     `share --mount-at` / `join` / `apply_topology` write into
    ///     raft state but never make it into [`VFSRouter`];
    ///   * the kernel's `self_address` slot stays `None`, so every
    ///     write records `last_writer_address = None` and federation
    ///     reads on other nodes fail the `try_remote_fetch` origin
    ///     check before any RPC fires;
    ///   * the raft gRPC server's `BlobFetcherSlot` stays empty, so
    ///     ZoneApi/ReadBlob can't serve content even when peers know
    ///     where to fetch from;
    ///   * `bootstrap_done` stays `false`, so [`Self::is_initialized`]
    ///     reports the coordinator unready and `Kernel::setattr_mount`
    ///     silently falls through to self-bootstrap on operator
    ///     `mount source-addr:/zone /local` requests.
    ///
    /// The outbound side (`Kernel::peer_client`, i.e. the
    /// `PeerBlobClient` impl peers use to actually pull bytes) is
    /// wired separately by the caller via
    /// `transport::peer_blob::install`, kept out of this method
    /// because the `transport` crate sits above `raft` in the dep
    /// graph.
    ///
    /// Caller invariants:
    ///   * `zm.list_zones()` already includes every zone whose mounts
    ///     should be replayed — call this **after** the
    ///     restart/bootstrap dispatch that loads zones from disk.
    ///   * `runtime` is the tokio runtime that owns the zone manager's
    ///     transport loops (typically `zm.runtime_handle()`).
    ///   * `self_address` matches the address other nodes will use to
    ///     reach this node's raft / blob-fetch RPCs (typically
    ///     `<hostname>:<bind_port>`).
    pub fn install_with_kernel(
        self: &Arc<Self>,
        zm: Arc<ZoneManager>,
        runtime: tokio::runtime::Handle,
        self_address: &str,
        kernel: &Arc<Kernel>,
        grpc_ops: Arc<dyn FederationGrpcOps>,
    ) {
        // Slots are `OnceLock`: the first wiring wins, so installing twice
        // with the same wiring is a no-op rather than an error. Every set is
        // attempted (no short-circuit) — a partially-armed coordinator would
        // be far worse than a re-armed one — and a second install is reported,
        // because "who installed the coordinator twice?" is a real question
        // when federation behaves as if it were wired to something else.
        let already_armed = [
            self.zone_manager.set(zm.clone()).is_err(),
            self.runtime.set(runtime).is_err(),
            self.grpc_ops.set(grpc_ops).is_err(),
        ];
        if already_armed.iter().any(|armed| *armed) {
            tracing::debug!(
                zone_manager = already_armed[0],
                runtime = already_armed[1],
                grpc_ops = already_armed[2],
                "coordinator re-installed; these slots kept their first wiring",
            );
        }

        // Federation self-identity — every subsequent write records
        // `last_writer_address`, the origin pointer that powers
        // `Kernel::try_remote_fetch` on peers.
        kernel.set_self_address(self_address);
        let zone_registry = zm.registry();
        let handle = self.runtime.get().expect("coordinator runtime").clone();
        let _ = kernel.vfs_router_arc().mount_namespace.get_or_init(|| {
            let projection = zm.mount_projection.clone();
            Arc::new(kernel::vfs_router::MountNamespace::with_route_reader(
                projection.clone(),
                move |previous, zone, request| {
                    use kernel::vfs_router::{ZoneImage, ZoneLookup};
                    let lookup = |name: &str| {
                        zone_registry.resident_resource(name, |node| {
                            ResidentMountDeclarations::new(node, &projection, &handle)
                        })
                    };
                    let mut rows = lookup(zone);
                    if rows.is_none() && !matches!(request, ZoneLookup::Resident) {
                        zone_registry.try_get_node(zone).map_err(|e| {
                            kernel::abc::meta_store::MetaStoreError::Unavailable(e.to_string())
                        })?;
                        rows = lookup(zone);
                    }
                    if rows.is_none() && zone_registry.hosts(zone) {
                        return Ok(ZoneImage::Cold);
                    }
                    if !matches!(request, ZoneLookup::Resident) {
                        if let Some(rows) = rows.as_ref() {
                            rows.ensure_image(&handle)?;
                        }
                    }
                    if let ZoneLookup::Through(source) = request {
                        let parent = lookup(source.zone).ok_or_else(|| {
                            kernel::meta_store::MetaStoreError::Unavailable(
                                "mount parent has retired".into(),
                            )
                        })?;
                        return parent.through(previous, &source, zone, rows.as_deref(), &handle);
                    }
                    Ok(match rows {
                        Some(rows) => ZoneImage::Ready(rows.image.clone()),
                        None => ZoneImage::Unhosted,
                    })
                },
            ))
        });

        // Hand the raft gRPC server's `BlobFetcherSlot` up to the
        // kernel; `blob_fetcher_handler::install` below drains it and
        // wires the kernel-backed `KernelBlobFetcher` that serves
        // ZoneApi/ReadBlob.
        kernel.stash_blob_fetcher_slot(Box::new(zm.blob_fetcher_slot()));

        // Per-zone wiring rides each zone's own materialization from here on:
        // a zone becomes resident whenever something first touches it, so
        // "walk the zones and wire each" is no longer a thing boot can do
        // once and be done with. Registering the hook FIRST, then wiring the
        // zones that are already resident (root, plus anything an eager boot
        // opened), covers both halves with no window in between — a zone
        // materialized by an inbound raft message a microsecond later gets
        // wired by the hook.
        //
        // `install_apply_cb_for_zone` bakes the DT_MOUNT replay into the
        // install (atomic "install + catch up" — see its docstring), so
        // nothing has to remember to replay afterwards.
        {
            let me = Arc::downgrade(self);
            let kernel_weak = Arc::downgrade(kernel);
            zm.registry().add_on_materialized(Arc::new(
                move |zone_id: &str, _consensus: &ZoneConsensus<FullStateMachine>| {
                    // Weak both ways: production holds kernel → coordinator →
                    // zone manager → registry → this closure, so an Arc here
                    // would be a cycle that leaks both for the process's life.
                    let (Some(me), Some(kernel)) = (me.upgrade(), kernel_weak.upgrade()) else {
                        return;
                    };
                    me.install_apply_cb_for_zone(&kernel, zone_id);
                },
            ));
        }
        for zone_id in zm.registry().resident_zones() {
            self.install_apply_cb_for_zone(kernel, &zone_id);
        }

        // Drain the pending blob-fetcher slot stashed above and bind
        // the kernel-backed `KernelBlobFetcher` to the raft gRPC
        // server's slot so peer ReadBlob RPCs route through this
        // node's VFSRouter.
        crate::blob_fetcher_handler::install(kernel);

        // Mark the coordinator initialised — `is_initialized()` reads
        // this flag, and `Kernel::setattr_mount` gates the operator-
        // driven joiner branch (`mount source-addr:/zone /path`) on it.
        // Without this store the cluster binary's coordinator never
        // reports ready and that branch silently falls through to
        // self-bootstrap semantics — same failure class as the
        // `last_writer_address` gap closed above.
        self.bootstrap_done.store(true, Ordering::Release);

        // Wire the kernel's `DistributedCoordinator` slot to this
        // provider — every accessor `kernel.distributed_coordinator()`
        // (sys_setattr DT_MOUNT's `federation_active`, the WAL stream
        // metastore lookup, `sys_read`'s cold cross-node fan-out via
        // `zone_peers`, the synthetic-view `/__sys__/zones` synthesiser, …)
        // resolves through this slot.  Mirrors `set_peer_client`
        // (wired separately by `transport::peer_blob::install`); both
        // are required for the kernel's federation surface to behave.
        //
        // Done LAST so the federation-active guard above flips at the
        // same moment the slot becomes the real impl — callers polling
        // `is_initialized()` never observe a "ready but routes still
        // through Noop" half-state where create_zone / zone_peers /
        // metastore_for_zone return errors / empties.
        //
        // Federation E2E never exercised this path because its workflow
        // resolves cross-node reads through `Kernel::peer_client`'s
        // `try_remote_fetch` (slot wired separately by
        // `transport::peer_blob::install`); the kernel's DC slot
        // accessors aren't on that hot path.  cc-tasks-share's
        // host-fs-direct write workflow is the first to hit the cold
        // cross-node fan-out arm (`sys_read → zone_peers`), surfacing
        // the missing wiring.
        kernel.set_distributed_coordinator(Arc::clone(self) as Arc<dyn DistributedCoordinator>);

        // Coordinator wired ⇒ arm the StreamManager miss-materializer, so a cold
        // read/write of a wal DT_STREAM created on a peer (entries replicated in,
        // local handle never built) resolves instead of `StreamNotFound`. Armed
        // HERE, at the same moment the coordinator becomes real, so the two are
        // wired together and neither can be forgotten independently.
        kernel.arm_stream_materializer();
    }

    fn zm(&self) -> Option<&Arc<ZoneManager>> {
        self.zone_manager.get()
    }

    /// Install the DT_MOUNT apply-cb on `zone_id`'s consensus AND
    /// catch up on any DT_MOUNT entries already applied to the state
    /// machine.  Atomic "install + catch up" semantics — callers can
    /// never forget the pairing because the function does both.
    ///
    /// Why both: the apply-cb only fires on FUTURE log applies, but
    /// snapshots-from-leader (`join_cluster`) and disk-restore at
    /// boot deliver DT_MOUNT entries that applied BEFORE the cb was
    /// installed.  Without the catch-up scan, every cross-node
    /// sys_readdir / sys_stat / sys_unlink / sys_write against a
    /// snapshot-delivered federation mount silently fell through to
    /// root.  This was the cc-tasks-share Docker E2E regression
    /// fixed in PR #72 — originally as explicit
    /// per-caller mount-replay calls, then DRY'd
    /// into the install function so the bug is impossible to
    /// reintroduce.
    ///
    /// Idempotent: the apply-cb install replaces any existing
    /// closure on the same `coherence_id`; the replay's
    /// `wire_mount_core` no-ops on entries whose route is already
    /// installed (`vfs_router.has(...)` guard).
    fn install_apply_cb_for_zone(&self, kernel: &Kernel, zone_id: &str) {
        let Some(zm) = self.zm() else {
            return;
        };
        let Some(runtime) = self.runtime.get() else {
            return;
        };
        let Some(consensus) = zm.registry().get_node(zone_id) else {
            tracing::debug!(zone_id = %zone_id, "install_apply_cb_for_zone: zone not loaded yet");
            return;
        };
        let vfs_router = kernel.vfs_router_arc();
        let lock_manager = kernel.lock_manager_arc();
        install_mount_apply_cb_impl(
            &zm.mount_projection,
            &vfs_router,
            &lock_manager,
            &zm.registry(),
            runtime,
            &self.cross_zone_mounts,
            zone_id,
            &consensus,
        );
        // Catch up on this zone's past-applied DT_MOUNT entries. The apply-cb
        // only fires on FUTURE applies, but a snapshot from a leader
        // (`join_cluster`) and a disk restore both deliver entries that
        // applied before the cb existed; without this catch-up every
        // cross-node sys_readdir / sys_stat / sys_unlink / sys_write against
        // such a mount silently falls through to root (the cc-tasks-share
        // Docker E2E regression fixed in PR #72).
        self.replay_mounts_for_zone(kernel, zone_id, &consensus);
    }

    /// Re-wire the DT_MOUNT entries already applied in ONE zone's state
    /// machine, then try everything that was waiting on a parent.
    ///
    /// Called as each zone materializes. Scanning only the zone that just
    /// arrived — instead of re-scanning every resident zone each time, which
    /// made boot quadratic in zone count — is possible because the entries
    /// that cannot be wired yet are kept in [`Self::deferred_mounts`] and
    /// retried whenever a later zone supplies the parent they were missing.
    fn replay_mounts_for_zone(
        &self,
        kernel: &Kernel,
        zone_id: &str,
        consensus: &ZoneConsensus<FullStateMachine>,
    ) {
        let Some(runtime) = self.runtime.get() else {
            return;
        };
        // Wait for restored entries to apply before replaying the mount table.
        //
        // The budget measures STALL, not total: a joiner replaying a founder's
        // whole history takes as long as the history is (7317 entries at ~200/s
        // is half a minute), and cutting that short scanned a partial state
        // machine and reported "no mounts" — the exact silent-unwired outcome
        // this wait exists to prevent.
        if !crate::raft::wait_until_caught_up(consensus, zone_id, crate::raft::RESUME_STALL_BUDGET)
        {
            tracing::error!(
                zone = %zone_id,
                "skipping DT_MOUNT replay: apply stalled, so a scan now would report \
                 'no mounts' for a zone that has them. The mounts stay unwired until \
                 the apply loop recovers."
            );
            return;
        }
        match consensus.iter_dt_mount_entries(runtime) {
            Ok(entries) if !entries.is_empty() => {
                let mut deferred = self.deferred_mounts.lock();
                for (path, decl) in entries {
                    deferred.push((zone_id.to_string(), path, decl));
                }
            }
            Ok(_) => {}
            Err(error) => tracing::error!(zone = zone_id, %error, "cannot replay applied mounts"),
        }
        self.drain_deferred_mounts(kernel);
    }

    /// Wire everything wireable in [`Self::deferred_mounts`], repeating while a
    /// pass makes progress (each wired parent can unblock its children).
    ///
    /// The list is taken out of the lock for the duration of a pass, and never
    /// held across `wire_mount_core`: wiring a mount can materialize its target
    /// zone, whose materialization hook re-enters this function, and holding
    /// the lock across that would deadlock. A re-entrant pass simply works on
    /// whatever it added; the outer pass merges its own leftovers back and
    /// retries.
    fn drain_deferred_mounts(&self, kernel: &Kernel) {
        let Some(zm) = self.zm() else {
            return;
        };
        let Some(runtime) = self.runtime.get() else {
            return;
        };
        let registry = zm.registry();
        let vfs_router = kernel.vfs_router_arc();
        let lock_manager = kernel.lock_manager_arc();

        loop {
            let batch: Vec<(String, String, crate::raft::MountDecl)> = {
                let mut guard = self.deferred_mounts.lock();
                std::mem::take(&mut *guard)
            };
            if batch.is_empty() {
                return;
            }
            let mut progressed = false;
            let mut still_deferred: Vec<(String, String, crate::raft::MountDecl)> = Vec::new();
            for (parent_zone_id, mount_path, decl) in batch {
                let target_zone_id = decl.zone.clone();
                match wire_mount_core(
                    &vfs_router,
                    &lock_manager,
                    &registry,
                    runtime,
                    &self.cross_zone_mounts,
                    &parent_zone_id,
                    // Deferred from an apply event, so still zone-relative.
                    MountPath::ZoneRelative(&mount_path),
                    &target_zone_id,
                    &decl.subtree,
                ) {
                    Ok(true) => progressed = true,
                    Ok(false) => {
                        // This declaration is not currently exposed. Another
                        // declaration targeting the same zone does not make
                        // it reachable; keep it for a future parent mount.
                        still_deferred.push((parent_zone_id, mount_path, decl));
                    }
                    // Permanent failure: dropping it matches the previous
                    // behaviour — a retry would fail identically.
                    Err(e) => tracing::warn!(
                        parent_zone = %parent_zone_id,
                        mount_path = %mount_path,
                        target_zone = %target_zone_id,
                        error = %e,
                        "mount replay: permanent wire failure, dropping the entry",
                    ),
                }
            }
            if !still_deferred.is_empty() {
                self.deferred_mounts.lock().extend(still_deferred);
            }
            if !progressed {
                let left = self.deferred_mounts.lock().len();
                if left > 0 {
                    tracing::warn!(
                        pending = left,
                        "mount replay: {left} entries left unwired (likely a parent zone this \
                         node does not host yet); they retry as zones materialize",
                    );
                }
                return;
            }
        }
    }
}

impl Default for RaftDistributedCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl RaftDistributedCoordinator {
    /// Generic per-syscall federation-peer dispatch.
    ///
    /// Iterates non-self voters of `target_zone` (via the trait's own
    /// `zone_peers` accessor — same SSOT raft uses elsewhere) and runs
    /// `op` against each one with the installed grpc_ops arc + the
    /// peer address.  The closure encodes which typed `NexusVFSService`
    /// method to call.  Returns the first successful hit; transport
    /// errors are logged at debug and the next peer is tried.
    ///
    /// Returns `None` when:
    ///   * grpc_ops is not installed (coordinator was constructed via
    ///     `new()` but `install_with_kernel` was never called — caller
    ///     sees the silent miss with a warn-level log line);
    ///   * the zone has no peers loaded yet (federation discovery
    ///     pending — caller falls through to local not-found);
    ///   * every peer errored or returned `Ok(None)` (no SSOT-side
    ///     copy of the path under any voter).
    ///
    /// PR #94 observability — every silent-failure path emits a
    /// `tracing::warn!` line that an operator can grep for without
    /// enabling per-module trace logging.  Three failure shapes are
    /// distinguished:
    ///   * `grpc_ops not installed`
    ///   * `zone_peers returned empty`
    ///   * `every non-self voter's RPC failed`
    fn dispatch_to_peers<T, F>(
        &self,
        kernel: &Kernel,
        op_name: &'static str,
        target_zone: &str,
        peer_path: &str,
        op: F,
    ) -> Option<T>
    where
        F: FnMut(&Arc<dyn FederationGrpcOps>, &str) -> Result<Option<T>, String>,
    {
        self.try_dispatch_to_peers(kernel, op_name, target_zone, peer_path, op)
            .ok()
            .flatten()
    }

    fn try_dispatch_to_peers<T, F>(
        &self,
        kernel: &Kernel,
        op_name: &'static str,
        target_zone: &str,
        peer_path: &str,
        op: F,
    ) -> Result<Option<T>, String>
    where
        F: FnMut(&Arc<dyn FederationGrpcOps>, &str) -> Result<Option<T>, String>,
    {
        let client = self.grpc_ops.get().ok_or_else(|| {
            let reason = format!("peer {op_name} unavailable in zone {target_zone}");
            tracing::warn!(%reason);
            reason
        })?;
        let peers = self.zone_peers(kernel, target_zone);
        let self_addr = kernel.self_address_string();
        dispatch_to_peer_addrs(
            client,
            op_name,
            target_zone,
            peer_path,
            &peers,
            self_addr.as_deref(),
            op,
        )
    }
}

/// A hit resolves the lookup. Absence requires a response from every eligible peer.
fn dispatch_to_peer_addrs<T, F>(
    client: &Arc<dyn FederationGrpcOps>,
    op_name: &'static str,
    target_zone: &str,
    peer_path: &str,
    peers: &[String],
    self_addr: Option<&str>,
    mut op: F,
) -> Result<Option<T>, String>
where
    F: FnMut(&Arc<dyn FederationGrpcOps>, &str) -> Result<Option<T>, String>,
{
    let mut errors: Vec<String> = Vec::new();
    let mut attempted = 0usize;
    for peer_addr in peers {
        if let Some(s) = self_addr {
            if s == peer_addr {
                continue;
            }
        }
        attempted += 1;
        match op(client, peer_addr) {
            Ok(Some(result)) => return Ok(Some(result)),
            Ok(None) => continue,
            Err(e) => {
                tracing::debug!(
                    op = op_name,
                    peer = %peer_addr,
                    path = %peer_path,
                    error = %e,
                    "federation peer dispatch failed; trying next voter"
                );
                errors.push(format!("{peer_addr}: {e}"));
            }
        }
    }
    if attempted == 0 || !errors.is_empty() {
        let failures = errors.join(" | ");
        let reason = format!(
            "peer {op_name} in zone {target_zone} could not resolve {peer_path} ({attempted} attempted): {failures}"
        );
        tracing::warn!(%reason);
        return Err(reason);
    }
    Ok(None)
}

// S3 Phase G (2026-07-05): the operator-declared `BootstrapMode` enum
// + `validate_bootstrap_mode` fn were deleted.  Boot decision-making
// is now the sole responsibility of `nexus_raft::bootstrap::plan_boot_action`,
// which reads the authoritative signals (`data_dir_has_root`,
// `identity.persisted_peers`, `identity.zones`, `--peers`,
// `NEXUS_FEDERATION_ZONES`/`_MOUNTS`) and dispatches deterministically.
// The two-layer decision model (this fn + `plan_boot_action`) was a
// documented contract-complexity smell: this fn rejected `--peers`
// combinations that Phase A's row 3 needed, silently disabling
// DiscoverZones-based fresh-joiner auto-discovery.  See
// `docs/federation-architecture.md` § 6.3.1 for the unified matrix.

/// Load this data directory's Raft node ID, publishing a fresh nonzero ID on first boot.
/// Concurrent initializers return the ID whose complete eight-byte file won publication.
pub fn read_or_mint_node_id(zones_dir: &str) -> Result<u64, String> {
    use std::io::Write;

    let dir = Path::new(zones_dir);
    if let Some(id) = read_node_id(dir)? {
        tracing::info!(local_node_id = id, "local_node_id loaded from disk");
        return Ok(id);
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("create zones dir for node id '{}': {e}", dir.display(),))?;
    // raft-rs reserves 0 as "no node" — retry once on the
    // astronomically rare 1/2^64 collision.
    let mut id = rand::random::<u64>();
    if id == 0 {
        id = rand::random::<u64>();
        if id == 0 {
            return Err("rand::random() returned 0 twice".to_string());
        }
    }
    let final_path = dir.join(NODE_ID_FILE);
    let mut staged = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| format!("stage node id in '{}': {e}", dir.display()))?;
    staged
        .write_all(&id.to_be_bytes())
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|e| format!("write staged node id for '{}': {e}", final_path.display()))?;
    match staged.persist_noclobber(&final_path) {
        Ok(_) => {}
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            return read_node_id(dir)?.ok_or_else(|| {
                format!(
                    "node id disappeared after publication at '{}'",
                    final_path.display()
                )
            });
        }
        Err(e) => {
            return Err(format!(
                "publish node id '{}': {}",
                final_path.display(),
                e.error
            ))
        }
    }
    #[cfg(unix)]
    lib::file_durability::sync_directory(dir).map_err(|e| {
        format!(
            "sync directory after publishing node id '{}': {e}",
            dir.display()
        )
    })?;
    tracing::info!(local_node_id = id, "local_node_id minted and persisted");
    Ok(id)
}

/// Read the persisted node ID without minting one: `None` for a data
/// directory that has never booted. Read-only callers (`doctor`) use this;
/// boot uses [`read_or_mint_node_id`], which shares it.
pub use crate::node_storage::read_node_id;

/// Return the seed addresses with any entry that resolves to
/// `self_address` removed, warning once per dropped entry.
///
/// Contract under PR #3996+: the seed addresses list OTHER nodes only.
/// Self joins the ConfState via `create_zone(self)` on the founder or
/// `AddNode(self)` on a joiner — never via a seed. A self-entry can
/// still appear two ways: an operator lists self in `NEXUS_PEERS`/`--peers`, or
/// a stale learned entry survives in the persisted identity (e.g. a node that
/// briefly learned its own advertise address round-trips it through
/// `persist_peers`). Either way it is a routing no-op at best and a
/// JoinZone-self stall at worst.
///
/// This EXCLUDES self and warns rather than refusing to boot. An earlier
/// version hard-failed to surface operator misconfiguration, but that made a
/// stale persisted self-entry BRICK a restart (the daemon could never boot
/// again without a manual identity edit) — a far worse failure than a filtered
/// warning. Excluding self is always the correct interpretation: self is never
/// a transport peer. Raft membership (self as a voter) lives in `ConfState` and
/// is untouched here — this shapes only the seed addresses.
pub fn peers_excluding_self(peer_addrs: &[NodeAddress], self_address: &str) -> Vec<NodeAddress> {
    peer_addrs
        .iter()
        .filter(|peer| {
            let peer_hostport = peer
                .endpoint
                .trim_start_matches("https://")
                .trim_start_matches("http://");
            if peer_hostport == self_address {
                tracing::warn!(
                    self_address,
                    "seed addresses contain self — excluding it; self joins \
                     via bootstrap / AddNode-on-leader, not a seed \
                     (PR #3996 opaque-ID contract). A stale self-entry is \
                     filtered, not fatal."
                );
                false
            } else {
                true
            }
        })
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyStorageBootstrapPlan {
    FoundImmediately,
    ProbePeersThenFound,
    JoinPeers,
}

fn empty_storage_bootstrap_plan(
    bootstrap_new: bool,
    peer_addrs: &[NodeAddress],
) -> EmptyStorageBootstrapPlan {
    if peer_addrs.is_empty() {
        EmptyStorageBootstrapPlan::FoundImmediately
    } else if bootstrap_new {
        EmptyStorageBootstrapPlan::ProbePeersThenFound
    } else {
        EmptyStorageBootstrapPlan::JoinPeers
    }
}

fn create_founder_zone(
    zm: &ZoneManager,
    zone_id: &str,
    node_id: u64,
    self_address: &str,
    bootstrap_new: bool,
    peers_empty: bool,
) -> Result<(), String> {
    // D9 (R12): a recorded deprovision that outranks this replica's
    // creation epoch outranks a `--cluster-init` declaration — re-founding
    // a deleted zone from a stale topology file would resurrect it.
    // Fail-open: skip THIS zone with an ERROR (the rest of boot proceeds).
    // Escape hatch for an operator who really means it:
    // NEXUS_FORCE_DELETED_ZONE_RECREATE=1 (set by the daemon's `--force`
    // flag), which also bumps the local creation epoch so the re-found
    // survives later sweeps.
    if crate::raft::deleted_zone_recreate_forced() {
        tracing::warn!(
            zone = %zone_id,
            "force escape hatch active — re-founding a zone the registry records as deleted"
        );
        zm.bump_creation_epoch(zone_id);
    } else if zm.deleted_newer_than_disk(zone_id) {
        tracing::error!(
            zone = %zone_id,
            "refusing to re-found a deprovisioned zone (fail-open: skipping this zone; \
             set NEXUS_FORCE_DELETED_ZONE_RECREATE=1 to override)"
        );
        return Ok(());
    }
    tracing::info!(
        local_node_id = node_id,
        zone = %zone_id,
        self_address = %self_address,
        bootstrap_new,
        peers_empty,
        // Deliberately NOT "other nodes JoinZone here", which is what this said and
        // what sent an operator hunting: a joiner cannot find this zone by being
        // pointed at this node. `DiscoverZones` answers with the root zone's DT_MOUNT
        // entries, so what a peer can discover is whatever is MOUNTED — never this
        // founding itself. What this node ends up publishing is reported once at the
        // convergence gate (`report_published_federation_zones`), where the count is
        // final; saying anything prescriptive here would be a guess about flags whose
        // effects land later in boot.
        "founder path — creating 1-voter zone. Founding a zone does not publish it: \
         what a peer discovers is what is MOUNTED in the root zone, reported at the \
         end of boot.",
    );
    zm.found_federation_zone(zone_id)
        .map_err(|e| format!("create_zone({zone_id}): {e}"))
        .map(|_| ())
}

/// Remove the local replica of `zone_id` that a join set up, if no leader
/// ever reached it — no log entry, no leader contact, no ConfState naming
/// this node — through the zone's ordinary local removal. Such a replica
/// holds nothing; one a leader reached may already be a member's, and stays.
/// `lost_before` says the join found the zone's store lost: the replica then
/// stood where one that held the zone had stood, and the node stays recorded
/// as having begun the zone. Returns whether no replica of the zone remains.
fn discard_unadmitted_replica(zm: &ZoneManager, zone_id: &str, lost_before: bool) -> bool {
    let zone = match zm.try_get_zone(zone_id) {
        Ok(Some(zone)) => zone,
        Ok(None) => return true,
        Err(error) => {
            tracing::warn!(zone = %zone_id, %error, "Cannot establish whether the unadmitted replica is empty");
            return false;
        }
    };
    let node = zone.consensus_node();
    let reached = node.last_index() > 0
        || node.leader_contact_age().is_some()
        || node.is_replication_member(node.id());
    drop((node, zone));
    if reached {
        return false;
    }
    let removed = if lost_before {
        zm.remove_local_replica(zone_id, true)
    } else {
        zm.remove_unadmitted_replica(zone_id)
    };
    match removed {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(zone = %zone_id, %error, "unadmitted join replica not removed");
            false
        }
    }
}

/// Operator-experience integrity check on a loaded zone before
/// short-circuiting `bootstrap_or_join_zone` to "resume from ConfState".
///
/// **Resumability invariant (this commit ships condition (a) only — see
/// commit body for (b)/(c) follow-up):**
///
/// (a) `last_log_index() >= 1` — every successful raft bootstrap or join
///     advances log_last past 0.  Founder writes `AddNode(self)` to log
///     index 1 during bootstrap (nexus-vfs#33).  Joiner receives the
///     leader's snapshot (which sets log_last to `snapshot.last_included_index`)
///     or the AppendEntries containing the AddNode/AddLearnerNode entry —
///     either way log_last lands at >= 1 by the time a successful join
///     CLI exits.  A zone whose log_last is still 0 at daemon restart
///     means the ConfState was persisted but the log entries that
///     followed were not — the half-installed state that wedged the
///     Mac↔Win L1 smoke for 8 hours.
///
/// Returns `Ok(())` when state is safely resumable, `Err(reason)`
/// otherwise.  Caller decides whether to refuse-and-error (daemon
/// restart with no peers — operator must repair) or fall-through to
/// re-JoinZone (CLI invocation with peer addresses).
fn check_zone_resumable(zh: &ZoneHandle) -> Result<(), String> {
    check_zone_resumable_from_indices(zh.last_log_index())
}

/// Pure-data variant for unit testing — the integrity invariants do
/// not depend on anything that isn't already an atomic-cached scalar
/// on `ZoneHandle`, so the check is reducible to a function over those
/// scalars.
///
/// Public so the `nexusd-cluster doctor` subcommand can cross-check
/// every persisted zone against the same invariant Branch 1 uses
/// (single SSOT for "resumable state").
pub fn check_zone_resumable_from_indices(last_log_index: u64) -> Result<(), String> {
    if last_log_index == 0 {
        return Err(
            "log_last_index = 0 (no persisted entries); ConfState may exist on disk \
             but no log entry has been fsynced past it — the half-installed state \
             that follows a crashed `nexusd-cluster join` between snapshot install \
             and log fsync"
                .to_string(),
        );
    }
    Ok(())
}

/// Whether this node's applied ConfState names it in the role a join asked
/// for: a voter, or — for a learner join — a member of either kind (the
/// leader never demotes a sitting voter).
fn is_member_as(zh: &ZoneHandle, node_id: u64, as_learner: bool) -> bool {
    let node = zh.consensus_node();
    if as_learner {
        node.is_replication_member(node_id)
    } else {
        node.voters().contains(&node_id)
    }
}

/// Wait until the leader's committed membership change reached this node:
/// its replica knows the leader and its applied ConfState names it as
/// requested. JoinZone succeeds once the change commits on the LEADER; until
/// the entry or snapshot applies here, this data dir still holds the
/// pre-join `skip_bootstrap` registration, and a restart would treat the zone
/// as a solo cluster of self. Only after this wait may a join report this
/// node a member.
fn wait_for_membership(
    zh: &ZoneHandle,
    zone_id: &str,
    node_id: u64,
    as_learner: bool,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if zh.leader_id().is_some() && is_member_as(zh, node_id, as_learner) {
            tracing::info!(
                zone = %zone_id,
                leader_id = ?zh.leader_id(),
                last_log_index = zh.last_log_index(),
                "ConfState naming this node installed; local raft state follows the leader",
            );
            return Ok(());
        }
        std::thread::sleep(JOIN_ZONE_APPLY_POLL_INTERVAL);
    }
    Err(format!(
        "JoinZone RPC succeeded on the leader but this node's replica did not apply \
         a ConfState naming it as a {} within {timeout:?} (leader_id={:?}, \
         last_log_index={}). Data dir would be left in a pre-membership state — \
         refusing to report a join that has not reached this node.",
        if as_learner { "member" } else { "voter" },
        zh.leader_id(),
        zh.last_log_index(),
    ))
}

/// How far the leader has replicated to a joining learner.
///
/// The pair a retry decision needs: `applied_index` chasing `commit_index`.
#[derive(Debug, Clone, Copy)]
struct LearnerCatchUp {
    commit_index: u64,
    applied_index: u64,
}

/// Why one JoinZone round did not succeed.
///
/// `progress` separates the two conditions the retry budget used to conflate.
/// `None` is a real failure — unreachable peers, no founder declared, quorum
/// lost — and the budget exists for it. `Some` means a peer answered "you are a
/// learner and I am still replicating to you", which is the cluster WORKING;
/// counting it was what made a founder's own busyness lock new nodes out.
#[derive(Debug, Clone)]
struct JoinRoundFailure {
    message: String,
    progress: Option<LearnerCatchUp>,
}

impl From<String> for JoinRoundFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            progress: None,
        }
    }
}

/// Begin this node's replica of a zone whose store it lost, ahead of a join
/// round.
///
/// The zone's leader still counts the lost replica: a vote, if the node was
/// a voter, and the log it acknowledged, by which the leader decides what to
/// send it next and whether it has caught up. An empty replica under the
/// same id would stand for both. So the leader first takes the node out of
/// the zone's membership, which a quorum that does not count this node
/// commits. The empty replica begins on that leader's answer, in the role the
/// join asks for (`as_learner`) and in the term the leader reports, and the
/// join goes on as a first join does.
fn leave_after_store_loss(
    zm: &ZoneManager,
    zone_id: &str,
    node_id: u64,
    peer_addrs: &[NodeAddress],
    join_runtime: &tokio::runtime::Handle,
    rpc_timeout_secs: u64,
    as_learner: bool,
) -> Result<(), String> {
    let left = join_runtime
        .block_on(crate::transport::leave_zone_round(
            peer_addrs.iter().map(|peer| peer.endpoint.clone()),
            zone_id,
            node_id,
            &zm.registry().shared_tls(),
            rpc_timeout_secs,
        ))
        .map_err(|refusals| {
            format!(
                "this node holds no store of '{zone_id}', and no leader took it out of the \
                 zone's membership: {refusals}"
            )
        })?;
    let at = crate::raft::LeftAt {
        term: left.term,
        leader: left.leader,
    };
    zm.rejoin_zone(zone_id, as_learner, at)
        .map_err(|e| format!("local join_zone setup failed: {e}"))?;
    tracing::info!(
        zone = %zone_id,
        local_node_id = node_id,
        endpoint = %left.endpoint,
        term = left.term,
        "this node lost the zone's store, and the leader took the node out of the zone's \
         membership; it begins an empty replica and joins the zone anew",
    );
    Ok(())
}

// Same rationale as `bootstrap_or_join_zone` above — every arg is a
// primitive descriptor the caller already names, bundling them adds
// boilerplate without expressive gain.
#[allow(clippy::too_many_arguments)]
fn attempt_join_zone_round(
    zm: &ZoneManager,
    zone_id: &str,
    node_id: u64,
    self_address: &str,
    peer_addrs: &[NodeAddress],
    join_runtime: &tokio::runtime::Handle,
    rpc_timeout_secs: u64,
    as_learner: bool,
) -> Result<(), JoinRoundFailure> {
    // Register locally with skip_bootstrap FIRST so this node's gRPC server
    // can serve append-entries from the leader once AddNode commits. A node
    // that lost the zone's store registers once the leader has taken it out
    // of the zone's membership.
    if zm
        .try_get_zone(zone_id)
        .map_err(|e| e.to_string())?
        .is_none()
    {
        if zm.lost_store(zone_id).map_err(|e| e.to_string())? {
            leave_after_store_loss(
                zm,
                zone_id,
                node_id,
                peer_addrs,
                join_runtime,
                rpc_timeout_secs,
                as_learner,
            )?;
        } else {
            zm.join_zone(zone_id, as_learner)
                .map_err(|e| format!("local join_zone setup failed: {e}"))?;
        }
    }
    let round = join_runtime.block_on(crate::transport::join_zone_round(
        peer_addrs.iter().map(|peer| peer.endpoint.clone()),
        zone_id,
        node_id,
        self_address,
        as_learner,
        &zm.registry().shared_tls(),
        rpc_timeout_secs,
    ));
    match round {
        crate::transport::JoinRound::Admitted { endpoint } => {
            tracing::info!(
                endpoint = %endpoint,
                zone = %zone_id,
                local_node_id = node_id,
                "joined zone via leader — waiting for ConfState install",
            );
            // The leader's `AddNode`/`AddLearnerNode` commit is asynchronous
            // w.r.t. our local raft state. Block here until the resulting
            // entry or snapshot applies on this node, so the join ends with
            // the authoritative ConfState persisted and naming this node —
            // see `wait_for_membership`.
            let zh = zm
                .try_get_zone(zone_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    format!(
                        "zone '{zone_id}' missing from registry after successful JoinZone — \
                     internal invariant broken",
                    )
                })?;
            wait_for_membership(&zh, zone_id, node_id, as_learner, JOIN_ZONE_APPLY_WAIT)?;
            Ok(())
        }
        crate::transport::JoinRound::Refused {
            refusals,
            catching_up,
        } => Err(JoinRoundFailure {
            message: refusals,
            progress: catching_up.map(|(commit_index, applied_index)| LearnerCatchUp {
                commit_index,
                applied_index,
            }),
        }),
    }
}

/// Fold one round's outcome into the retry budget.
///
/// `high_water` is the furthest the leader has been seen to replicate to this
/// joiner, and it is what makes the budget honest. A round that reports
/// PROGRESS does not spend an attempt: the cluster is replicating to us, and
/// the only sane thing to do is keep waiting, however long the backlog is. A
/// round that reports the SAME position as the last one does spend one, so a
/// learner that has genuinely stopped being fed still fails loud.
///
/// Before this, one budget served both, sized for the symmetric-boot mistake it
/// was written for (two fresh nodes, neither a declared founder — ~2 min, then
/// fail). A founder driven for a day had 7317 log entries, a joiner applies at
/// roughly 200/s, and the attempts ran out mid-replay. The effect was a cliff:
/// past a few hundred entries a founder could never be joined again, and the
/// error blamed "leader unreachable or quorum lost" while the leader was
/// healthy and actively feeding the joiner.
fn record_join_attempt(
    attempt: Result<(), JoinRoundFailure>,
    attempts: &mut u32,
    max_attempts: Option<u32>,
    zone_id: &str,
    high_water: &mut u64,
) -> Result<bool, String> {
    match attempt {
        Ok(()) => Ok(true),
        Err(failure) => {
            if let Some(progress) = failure.progress {
                if progress.applied_index > *high_water {
                    *high_water = progress.applied_index;
                    tracing::info!(
                        zone = %zone_id,
                        commit_index = progress.commit_index,
                        applied_index = progress.applied_index,
                        "JoinZone: catching up and ADVANCING — waiting rather than spending a retry",
                    );
                    return Ok(false);
                }
                *attempts = attempts.saturating_add(1);
                if let Some(max) = max_attempts {
                    if *attempts >= max {
                        return Err(format!(
                            "JoinZone({zone_id}): accepted as a learner, but replication STALLED at applied_index={} of commit_index={} for {} consecutive attempts. The leader is reachable — investigate its apply loop and this node's inbound raft traffic.",
                            progress.applied_index, progress.commit_index, *attempts,
                        ));
                    }
                }
                return Ok(false);
            }
            let last_err = failure.message;
            *attempts = attempts.saturating_add(1);
            if let Some(max) = max_attempts {
                if *attempts >= max {
                    return Err(format!(
                        "JoinZone({zone_id}): no peer accepted after {} attempts; leader unreachable or quorum lost on remote zone. Last error: {last_err}",
                        *attempts,
                    ));
                }
            }
            Ok(false)
        }
    }
}

/// Bring a zone online — dispatch table for the three bootstrap
/// branches under the opaque-ID contract.  Generalised over `zone_id`
/// so the same SSOT machinery serves:
///
///   * `nexusd-cluster::run_daemon` for the root zone
///     (`zone_id="root"`, `max_attempts=None` — daemon boot path
///     wants forever-retry on misconfig).
///   * `nexusd-cluster::run_join` for non-root zones via the offline
///     `join` subcommand (`zone_id=<remote_zone>`,
///     `max_attempts=Some(N)` — CLI must terminate, so cap retries).
///   * Future Python `nexusd` `federation_create_zone` /
///     `federation_join` RPC handlers can call the same helper.
///
/// Branches:
///
///   1. **Restart** — `zm.get_zone(zone_id).is_some()` means
///      `open_existing_zones_from_disk` already loaded the local
///      replica from `<zones_dir>/<zone_id>/raft/raft.redb`.  Persisted
///      ConfState is authoritative; we just resume from it.
///
///   2. **Fresh create** — `bootstrap_new=true`.  Create a 1-voter
///      cluster consisting of `self.node_id` only.  Other nodes will
///      land in branch 3 and JoinZone here.  Without the operator
///      flag this path is forbidden — accidentally creating a second
///      1-voter cluster on a joiner would partition the federation.
///
///   3. **Wait-and-join** — empty storage, no flag.  Loop calling
///      JoinZone RPC against each peer in the address book.  The
///      leader's response commits a `ConfChangeV2(AddNode(self))`;
///      we locally `join_zone(skip_bootstrap=true)` first so the
///      leader's snapshot installs the authoritative ConfState.
///      `max_attempts=None` retries forever (daemon boot — misconfig
///      surfaces as "daemon stays up retrying" rather than a silent
///      exit); `max_attempts=Some(N)` bounds the loop to N rounds
///      (CLI — operator command must terminate).
///
/// Returns `Err` with a descriptive string if `max_attempts` was
/// exhausted without a successful JoinZone — caller surfaces this to
/// the operator.
///
/// `as_learner` selects the membership role on the **joiner** branch
/// (branch 3) — the leader proposes `AddLearnerNode` instead of
/// `AddNode`, so the new node receives full replication but does not
/// count toward quorum.  Picking the right value is a contract
/// distinction, not an operator knob:
///
///   * **`as_learner=false`** (voter) — root zone bootstrap OR
///     symmetric-peer subtree share (cc-tasks-share-style).  Every
///     voter can propose `sys_setattr` writes through raft consensus
///     — the joiner forwards to whichever voter currently holds
///     leadership.  Quorum is essential for any write; for root
///     clusters use ≥3 voters (+optional witness) so single-node
///     loss does not lose quorum.  Symmetric-peer 2-voter setups
///     work as long as both peers stay online together; once one is
///     unreachable the other can't commit until it returns.
///   * **`as_learner=true`** — owner-pattern subtree share / mount.
///     One authoritative voter (the `share` creator); joiners receive
///     full replication but cannot propose writes (every `vfs_write`
///     on a learner surfaces `NotLeader`).  Wipe-rejoin safe by
///     construction — losing a learner has zero quorum impact, so
///     SSD swap / OS reinstall / device migration cannot strand the
///     zone in `not leader` deadlock the way a 2-voter pattern can.
///     A per-call EC opt-in (`zone_handle::set_metadata(.., Consistency::Ec)`)
///     lets a learner write metadata without quorum when the caller
///     can tolerate async cross-node visibility — not the kernel hot
///     path yet (see `ZoneMetaStore` module docstring).
///
/// The branch-1 (restart) and branch-2 (founder) paths ignore
/// `as_learner` — restart resumes from persisted ConfState (which
/// already reflects historical role assignments), and a founder
/// always seeds itself as the 1-voter author of the cluster.
// `clippy::too_many_arguments`: every argument here is a primitive
// boot-time descriptor (zone id, node id, address, peer list, three
// flags).  Bundling them into a struct would force every caller —
// `run_daemon`, `run_join`, future boot paths — to import that
// struct just to populate the fields one by one with the same
// names.  Net readability loss for zero expressive gain, so we keep
// the explicit signature and silence the lint locally.
#[allow(clippy::too_many_arguments)]
pub fn bootstrap_or_join_zone(
    zm: &ZoneManager,
    zone_id: &str,
    node_id: u64,
    self_address: &str,
    peer_addrs: &[NodeAddress],
    bootstrap_new: bool,
    max_attempts: Option<u32>,
    as_learner: bool,
) -> Result<(), String> {
    // D9 (R12) fail-open: a zone whose recorded deletion outranks this
    // replica's creation epoch is SKIPPED (resume, rejoin and found paths
    // all refuse it) — an auto-rejoin against a stale identity entry must
    // not resurrect the zone NOR abort the rest of boot. Escape hatch
    // (founder re-founding): NEXUS_FORCE_DELETED_ZONE_RECREATE, which also
    // bumps the local creation epoch so the re-found survives later sweeps.
    if crate::raft::deleted_zone_recreate_forced() {
        zm.bump_creation_epoch(zone_id);
    } else if zm.deleted_newer_than_disk(zone_id) {
        tracing::error!(
            zone = %zone_id,
            "refusing to bootstrap/resume/join a deprovisioned zone (fail-open: skipping \
             this zone; set NEXUS_FORCE_DELETED_ZONE_RECREATE=1 to override)"
        );
        return Ok(());
    }
    // Root-SOLO invariant: every nexus daemon owns its own per-node `root`
    // zone (1-voter, local namespace).  Federation between independent
    // nodes happens through NAMED zones (e.g. `sharedzone`) joined via
    // the `nexusd-cluster join` sidecar — never by adding another node
    // into a peer's root cluster.
    //
    // Reject peers-against-root at the only kernel-internal entry point
    // that could JOIN root into a peer's cluster, so the operator-facing
    // misconfig surfaces here with a clear error instead of cascading
    // through ConfChange / heartbeat / clamping / cross-federation
    // pollution.  The common misuse this catches is setting
    // `NEXUS_PEERS=<peer-addr>` on a node that intended to federate
    // with `<peer-addr>` over a named zone — `NEXUS_PEERS` is consumed
    // by the boot path that calls this function with `zone_id="root"`,
    // and a non-empty list there would trigger `JoinPeers` /
    // `ProbePeersThenFound`, sending `JoinZone(root)` to the peer.
    //
    // Same-zone restart (Branch 1 below) is unaffected: zone loaded
    // from disk resumes via persisted ConfState regardless of this
    // gate, so an existing multi-voter root data dir (legacy) still
    // boots — only NEW JoinZone / Found probes are rejected.  Named
    // federation zones (non-root) pass through unchanged.
    if zone_id == contracts::ROOT_ZONE_ID && !peer_addrs.is_empty() {
        let peer_list: Vec<String> = peer_addrs
            .iter()
            .map(NodeAddress::to_operator_str)
            .collect();
        return Err(format!(
            "root zone is per-node SOLO by design (each nexus daemon owns its \
             own 1-voter root namespace).  NEXUS_PEERS={peer_list:?} was \
             applied to root, which would JoinZone(root) into the peer's \
             cluster — that's misuse for federation.  Fix: leave NEXUS_PEERS \
             empty on this node, then federate via a named zone \
             (`nexusd-cluster join <host:port> <named-zone> <mount-path>` \
             sidecar, or `--mount-driver local-connector:<named-zone>:...`).  \
             See docs/federation-architecture.md §6.3.1."
        ));
    }

    // Branch 1: zone already loaded from disk.  Resume only when the
    // persisted state is consistent — the previous short-circuit accepted
    // any registered zone, which silently admitted half-installed states
    // (e.g. ConfState set by a crashed `nexusd-cluster join` whose log
    // entries weren't fsynced).  See `check_zone_resumable` for the
    // invariant set.
    if let Some(zh) = zm.try_get_zone(zone_id).map_err(|e| e.to_string())? {
        match check_zone_resumable(zh.as_ref()) {
            Ok(()) => {
                tracing::info!(
                    local_node_id = node_id,
                    zone = %zone_id,
                    last_log_index = zh.last_log_index(),
                    "zone loaded from persisted storage; resuming from ConfState",
                );
                return Ok(());
            }
            Err(reason) => {
                if peer_addrs.is_empty() {
                    return Err(format!(
                        "loaded {zone_id} state is not safely resumable ({reason}).  \
                         This typically indicates a previous `nexusd-cluster join` \
                         crashed between updating ConfState and fsyncing the log entries \
                         that followed.  Daemon restart cannot self-repair without peer \
                         addresses to re-JoinZone against — to recover, either:\n  \
                         (a) stop the daemon, run `nexusd-cluster join \
                         <leader_host:port> {zone_id} /<mount> \
                         --data-dir <data_dir> --no-tls`, then restart in restart mode; or\n  \
                         (b) restart the daemon with the address of a member of the zone \
                         in `--peers`: it asks that member's leader for the zone again."
                    ));
                }
                tracing::warn!(
                    local_node_id = node_id,
                    zone = %zone_id,
                    reason = %reason,
                    "loaded zone state not safely resumable; falling through to JoinZone \
                     against the configured peers (substrate will re-install ConfState + \
                     log entries from the leader)",
                );
                // Fall through to Branch 3 — the existing JoinZone loop
                // re-sends the RPC and re-installs state from the leader.
                // Branch 3 sees `get_zone()` still returns Some and skips
                // local registration, which is exactly what we want
                // (preserve the live driver / msg channel).
            }
        }
    }

    if as_learner && (bootstrap_new || peer_addrs.is_empty()) {
        return Err(format!(
            "cannot initialize learner for zone {zone_id}: joining requires an existing group and a peer address"
        ));
    }

    // Branch 2: founder — either operator explicit (`bootstrap_new`)
    // or implicit (empty peers = single-node alone).
    //
    // Every raft cluster starts as a 1-voter group; whether the
    // operator declares founder intent via the flag or by simply
    // not configuring peers, the next step is the same: create the
    // zone with self as the only voter.  Other nodes will JoinZone
    // here later.
    //
    //   * `bootstrap_new=true`  → explicit founder declaration.
    //     Required for multi-node deployments where the founder
    //     does list peer addresses (so it can dial them once they
    //     come up) but is the one originating the cluster.
    //   * `peer_addrs.is_empty()` → no peers configured = alone.
    //     Single-node default — create own root.
    let plan = empty_storage_bootstrap_plan(bootstrap_new, peer_addrs);
    if matches!(plan, EmptyStorageBootstrapPlan::FoundImmediately) {
        create_founder_zone(
            zm,
            zone_id,
            node_id,
            self_address,
            bootstrap_new,
            peer_addrs.is_empty(),
        )?;
        return Ok(());
    }

    // Branch 3: peers configured, no flag, storage empty — joiner.
    if matches!(plan, EmptyStorageBootstrapPlan::ProbePeersThenFound) {
        tracing::info!(
            local_node_id = node_id,
            zone = %zone_id,
            peer_count = peer_addrs.len(),
            attempts = FOUNDER_REJOIN_PROBE_ATTEMPTS,
            "founder path — probing peers for an existing live cluster before creating local root",
        );
        let join_runtime = join_runtime()?;
        let lost_before = zm.lost_store(zone_id).map_err(|e| e.to_string())?;
        let mut last_err = String::new();
        for _ in 0..FOUNDER_REJOIN_PROBE_ATTEMPTS {
            match attempt_join_zone_round(
                zm,
                zone_id,
                node_id,
                self_address,
                peer_addrs,
                join_runtime.handle(),
                JOIN_ZONE_RPC_TIMEOUT_SECS,
                as_learner,
            ) {
                Ok(()) => return Ok(()),
                // This probe only reports WHETHER a cluster was found, so the
                // catch-up detail is not part of its question.
                Err(e) => last_err = e.message,
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        tracing::info!(
            local_node_id = node_id,
            zone = %zone_id,
            last_error = %last_err,
            "founder probe found no existing cluster; creating local 1-voter zone",
        );
        if !discard_unadmitted_replica(zm, zone_id, lost_before) {
            return Err(format!(
                "the {zone_id} replica the founder probe set up was reached by a leader \
                 without admitting this node; refusing to found the zone over it"
            ));
        }
        create_founder_zone(
            zm,
            zone_id,
            node_id,
            self_address,
            bootstrap_new,
            peer_addrs.is_empty(),
        )?;
        return Ok(());
    }
    join_zone_via_peers(
        zm,
        zone_id,
        node_id,
        self_address,
        peer_addrs,
        max_attempts,
        as_learner,
    )
    .map_err(|error| error.to_string())
}

/// Why [`join_zone_via_peers`] ended without this node's membership.
#[derive(Debug)]
pub enum JoinZoneError {
    /// This node refused to host the zone's replica: a deprovisioned zone,
    /// storage admission, an unusable data dir.
    Local(crate::raft::RaftError),
    /// No leader admitted this node within the join budget.
    NotAdmitted(String),
}

impl std::fmt::Display for JoinZoneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(error) => write!(f, "local zone setup refused: {error}"),
            Self::NotAdmitted(reason) => f.write_str(reason),
        }
    }
}

/// Request membership of `zone_id` through JoinZone against `peer_addrs`
/// (operator seeds) until a leader admits this node and its replica applies
/// the ConfState naming it — as a learner, or as a voter through the
/// leader's learner-then-promote. The one join loop: daemon boot, the
/// offline `join` CLI and the typed ZoneJoin RPC all go through it. It never
/// founds the zone.
///
/// The local replica is registered with `skip_bootstrap=true` before the
/// first JoinZone so the leader's snapshot has somewhere to install; when
/// the join ends unadmitted, a replica this call registered and no leader
/// reached is removed again. `max_attempts=None` retries forever (daemon
/// boot — misconfig surfaces as "daemon stays up retrying"); `Some(n)`
/// bounds the failed rounds (see [`BOUNDED_JOIN_ATTEMPTS`]).
pub fn join_zone_via_peers(
    zm: &ZoneManager,
    zone_id: &str,
    node_id: u64,
    self_address: &str,
    peer_addrs: &[NodeAddress],
    max_attempts: Option<u32>,
    as_learner: bool,
) -> Result<(), JoinZoneError> {
    tracing::info!(
        local_node_id = node_id,
        zone = %zone_id,
        peer_count = peer_addrs.len(),
        max_attempts = ?max_attempts,
        "requesting zone membership through JoinZone",
    );
    let created = zm
        .try_get_zone(zone_id)
        .map_err(JoinZoneError::Local)?
        .is_none();
    // A node that lost the zone's store registers its replica in the round,
    // once the zone's leader has taken it out of the membership.
    let lost_before = created && zm.lost_store(zone_id).map_err(JoinZoneError::Local)?;
    if created && !lost_before {
        zm.join_zone(zone_id, as_learner)
            .map_err(JoinZoneError::Local)?;
    }
    let join_runtime = join_runtime().map_err(JoinZoneError::NotAdmitted)?;
    let mut attempts: u32 = 0;
    // Furthest the leader has been seen to replicate to us. The budget is spent
    // on STALL, not on elapsed attempts — see `record_join_attempt`.
    let mut replication_high_water: u64 = 0;
    loop {
        let joined = record_join_attempt(
            attempt_join_zone_round(
                zm,
                zone_id,
                node_id,
                self_address,
                peer_addrs,
                join_runtime.handle(),
                JOIN_ZONE_RPC_TIMEOUT_SECS,
                as_learner,
            ),
            &mut attempts,
            max_attempts,
            zone_id,
            &mut replication_high_water,
        );
        match joined {
            Ok(true) => return Ok(()),
            Ok(false) => std::thread::sleep(JOIN_ZONE_RETRY_INTERVAL),
            Err(reason) => {
                if created {
                    discard_unadmitted_replica(zm, zone_id, lost_before);
                }
                return Err(JoinZoneError::NotAdmitted(reason));
            }
        }
    }
}

/// A small runtime for the JoinZone RPCs. ZoneManager owns the long-lived
/// runtime, but `block_on` on its handle from this thread (the kernel boot
/// thread, a CLI, an RPC's blocking worker) is unsafe if the thread is itself
/// a worker of an outer runtime; a fresh one-worker runtime sidesteps that.
fn join_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .thread_name("nexus-bootstrap-join")
        .build()
        .map_err(|e| format!("bootstrap join runtime: {e}"))
}

/// The members that serve content to this node: not itself, and no witness,
/// which only votes.
fn content_endpoints(roster: Vec<(u64, String, String, bool)>, local_id: u64) -> Vec<String> {
    roster
        .into_iter()
        .filter(|(id, _, _, is_witness)| !is_witness && *id != local_id)
        .map(|(_, _, endpoint, _)| endpoint)
        .collect()
}

impl DistributedCoordinator for RaftDistributedCoordinator {
    fn release_mount(
        &self,
        parent_zone: &str,
        store_id: usize,
        key: &str,
        target_zone: &str,
    ) -> CoordinatorResult<bool> {
        let manager = self.zm().ok_or("federation not active")?;
        let parent = manager
            .try_get_zone(parent_zone)
            .map_err(|e| e.to_string())?
            .filter(|p| p.consensus_node().coherence_id() == store_id)
            .ok_or_else(|| format!("mount parent {parent_zone} changed"))?;
        manager
            .withdraw_mount(
                &parent,
                key,
                Some(target_zone),
                crate::raft::mount_parent::Disposition::Unlink,
            )
            .map(|target| target.is_some())
            .map_err(|e| e.to_string())
    }

    fn list_zones(&self, _kernel: &Kernel) -> Vec<String> {
        self.zm().map(|zm| zm.list_zones()).unwrap_or_default()
    }

    fn is_initialized(&self, _kernel: &Kernel) -> bool {
        // SSOT — `bootstrap_done` is set at the end of
        // [`Self::install_with_kernel`] regardless of whether any zones
        // were bootstrapped.  The default trait impl falls back to
        // `!list_zones().is_empty()`, which is a SHADOW of init
        // readiness that misclassifies dynamic-bootstrap mode (init
        // complete, zones empty until `create_zone("root")` is
        // invoked).  Override it.
        self.bootstrap_done.load(Ordering::Acquire)
    }

    fn zone_peers(&self, _kernel: &Kernel, zone_id: &str) -> Vec<String> {
        // SSOT — `ZoneManager::zone_peers` enumerates the ConfState
        // roster, as far as its members have a route.
        let Some(zm) = self.zm() else {
            tracing::debug!(zone = %zone_id, "zone_peers: zm not available, returning empty");
            return Vec::new();
        };
        let local_id = zm.node_id();
        let raw = zm.zone_peers(zone_id);
        let raw_len = raw.len();
        let filtered = content_endpoints(raw, local_id);
        tracing::debug!(
            zone = %zone_id,
            local_id,
            raw_peer_count = raw_len,
            filtered_count = filtered.len(),
            peers = ?filtered,
            "zone_peers: result"
        );
        filtered
    }

    fn complete_zone_peers(
        &self,
        _kernel: &Kernel,
        zone_id: &str,
    ) -> CoordinatorResult<Vec<String>> {
        let manager = self.zm().ok_or("federation not active")?;
        let node = manager
            .try_get_node(zone_id)
            .map_err(|error| error.to_string())?
            .ok_or("zone membership is unavailable")?;
        let roster = manager.zone_peers(zone_id);
        if !node.covers_membership(roster.iter().map(|entry| entry.0)) {
            return Err("zone routes do not cover the current membership".into());
        }
        Ok(content_endpoints(roster, node.id()))
    }

    fn metastore_for_zone(
        &self,
        _kernel: &Kernel,
        zone_id: &str,
    ) -> CoordinatorResult<Arc<dyn MetaStore>> {
        let zm = self.zm().ok_or("federation not active")?;
        let consensus = zm
            .try_get_node(zone_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("zone {zone_id} not loaded"))?;
        let runtime = self.runtime.get().cloned().ok_or("runtime missing")?;
        // Mount point: root zone shows under "/", named zones under "/<id>".
        let mount_point = if zone_id == "root" {
            "/".to_string()
        } else {
            format!("/{zone_id}")
        };
        let store: Arc<dyn MetaStore> = Arc::new(crate::zone_meta_store::ZoneMetaStore::new(
            consensus,
            runtime,
            mount_point,
        ));
        Ok(store)
    }

    fn locks_for_zone(&self, _kernel: &Kernel, zone_id: &str) -> CoordinatorResult<Arc<dyn Locks>> {
        let zm = self.zm().ok_or("federation not active")?;
        let runtime = self
            .runtime
            .get()
            .ok_or("federation runtime not initialised")?;
        let consensus = zm
            .try_get_node(zone_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("zone '{zone_id}' not loaded locally"))?;
        let backend = crate::federation::DistributedLocks::new(consensus, runtime.clone());
        Ok(Arc::new(backend))
    }

    fn wire_mount(
        &self,
        kernel: &Kernel,
        parent_zone: &str,
        mount_path: &str,
        target_zone: &str,
    ) -> CoordinatorResult<()> {
        // Whole zone: this is the kernel-side `DistributedCoordinator` trait
        // method, reached from `sys_setattr DT_MOUNT`, and an operator creating
        // a mount that way is asking for the zone. The paths that DO declare a
        // subtree carry it in the DT_MOUNT record and arrive through the apply
        // observer or the replay, both of which read it from there — so this is
        // the only mount route that cannot express one, and it does not need to.
        wire_mount_impl(
            self,
            kernel,
            parent_zone,
            mount_path,
            target_zone,
            contracts::VFS_ROOT,
        )
    }

    fn unwire_mount(
        &self,
        kernel: &Kernel,
        parent_zone: &str,
        mount_path: &str,
    ) -> CoordinatorResult<()> {
        let vfs_router = kernel.vfs_router_arc();
        unwire_mount_core(
            &vfs_router,
            &self.cross_zone_mounts,
            parent_zone,
            mount_path,
        );
        Ok(())
    }

    /// Create or join a federation zone at runtime.
    ///
    /// Coordinated through the root-zone leader to avoid split-brain
    /// under the opaque-ID contract — random data-plane node IDs make
    /// hostname-derived ConfState convergence (the old contract's
    /// implicit serializer) impossible.
    ///
    ///   - **Root-zone leader**: founder.  Creates `zone_id` as a
    ///     1-voter cluster locally.  Subsequent JoinZone calls from
    ///     followers grow the voter set.
    ///   - **Root-zone follower**: joiner.  Requests membership through
    ///     the seed addresses ([`join_zone_via_peers`]) until the leader
    ///     has created the zone and admitted this node.  Bounded by
    ///     [`BOUNDED_JOIN_ATTEMPTS`] so syscall callers see a fail rather
    ///     than hang forever; operators re-issue.
    #[allow(clippy::result_large_err)]
    fn create_zone(&self, kernel: &Kernel, zone_id: &str) -> CoordinatorResult<()> {
        let zm = self.zm().ok_or("federation not active")?;
        if zm
            .try_get_zone(zone_id)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            self.install_apply_cb_for_zone(kernel, zone_id);
            return Ok(());
        }
        // ONLY past that gate is an id being CHOSEN, so this is where the format
        // is refused. Ahead of it the call is idempotent re-entry for a zone
        // that already exists — including ids this rule refuses: `root` and
        // `__control__` are reserved (the kernel makes them by other paths), and
        // a deployment predating the rule can hold a non-conforming id whose
        // only migration is a copy. Refusing those here would turn a lint into
        // an outage and contradict the rule the check serves: refuse where an id
        // is chosen, warn where an id is learned.
        //
        // Deliberately NOT in `ZoneRegistry::create_zone`, which is also how a
        // zone that ALREADY exists elsewhere gets materialised locally
        // (`wire_mount` auto-join). Refusing there would make one malformed id
        // somewhere in the cluster stop THIS node replicating a zone everyone
        // else has — a partition wearing a validation's clothes.
        contracts::zone_id::validate_zone_id(zone_id)
            .map_err(|e| format!("create_zone({zone_id}): {e}"))?;
        let runtime = self
            .runtime
            .get()
            .ok_or("federation runtime not initialised")?;
        let self_id = zm.node_id();
        let registry = zm.registry();
        let self_address = registry.self_address();

        // Root-leader path: founder creates 1-voter cluster locally.
        let am_root_leader = zm
            .try_get_zone("root")
            .map_err(|e| e.to_string())?
            .is_some_and(|h| h.is_leader());
        if am_root_leader {
            let zone_handle = zm
                .found_federation_zone(zone_id)
                .map_err(|e| format!("create_zone({zone_id}): {e}"))?;
            self.install_apply_cb_for_zone(kernel, zone_id);

            // This node is the new zone's only voter, so it leads the zone
            // from its creation and takes the AddNode proposals below.
            let consensus = zone_handle.consensus_node();

            // Auto-invite witness voters among the seed addresses.  The
            // witness's id is hostname-derived (well-known per F3) so
            // the leader can address it directly without waiting for
            // JoinZone.  Without this, witness never receives raft
            // traffic for new federation zones (its ConfState lacks
            // them) and the cluster loses witness's quorum-1
            // protection on every dynamically-created zone.
            //
            // If the witness is unreachable at create time the AddNode
            // still commits (1-voter quorum on this leader) but the
            // resulting 2-voter ConfState raises quorum-required to
            // 2/2 until witness comes up — same exposure as the OLD
            // hostname-deterministic ConfState bootstrap, operationally
            // equivalent.
            for peer in zm.seed_peers() {
                if !peer.hostname.to_ascii_lowercase().starts_with("witness") {
                    continue;
                }
                let address_bytes = peer.endpoint.as_bytes().to_vec();
                let fut = consensus.propose_conf_change(
                    raft::eraftpb::ConfChangeType::AddNode,
                    peer.id,
                    address_bytes,
                );
                let result = if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::task::block_in_place(|| runtime.block_on(fut))
                } else {
                    runtime.block_on(fut)
                };
                if let Err(e) = result {
                    tracing::warn!(
                        zone = %zone_id,
                        witness_id = peer.id,
                        endpoint = %peer.endpoint,
                        error = %e,
                        "auto-invite witness AddNode failed; cluster proceeds 1-voter",
                    );
                } else {
                    tracing::info!(
                        zone = %zone_id,
                        witness_id = peer.id,
                        endpoint = %peer.endpoint,
                        "Witness auto-invited as voter on federation zone create",
                    );
                }
            }
            return Ok(());
        }

        // Follower path: membership through the seed addresses, by the one
        // join loop — bounded, so a syscall caller sees a failure rather than
        // a hang; operators re-issue.
        let candidates = peers_excluding_self(&zm.seed_peers(), &self_address);
        if candidates.is_empty() {
            return Err(format!(
                "create_zone({zone_id}): not root-leader and no peers known",
            ));
        }
        let join = || {
            join_zone_via_peers(
                zm,
                zone_id,
                self_id,
                &self_address,
                &candidates,
                Some(BOUNDED_JOIN_ATTEMPTS),
                /* as_learner */ false,
            )
        };
        let joined = if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(join)
        } else {
            join()
        };
        joined.map_err(|e| format!("create_zone({zone_id}): {e}"))?;
        self.install_apply_cb_for_zone(kernel, zone_id);
        Ok(())
    }

    fn remove_zone(&self, _kernel: &Kernel, zone_id: &str, force: bool) -> CoordinatorResult<()> {
        let zm = self.zm().ok_or("federation not active")?;
        let runtime = self
            .runtime
            .get()
            .ok_or("federation runtime not initialised")?;
        // Cascade-unmount every DT_MOUNT pointing at `zone_id` BEFORE
        // dropping the consensus.  Apply-cb on each parent zone fires
        // `unwire_mount_core` so VFSRouter / DCache cleanup propagates
        // to every peer via raft.  Without this, parents keep stale
        // routing entries and reads under the dead mount-point silently
        // succeed against the (now-orphaned) target consensus Arc.
        let mounts = self
            .cross_zone_mounts
            .get(zone_id)
            .map(|v| v.clone())
            .unwrap_or_default();
        tracing::debug!(
            zone_id = %zone_id,
            force = force,
            mount_count = mounts.len(),
            "remove_zone cascade-unmount entry"
        );
        for mount in &mounts {
            let parent_zone_id = &mount.parent_zone_id;
            let mount_path = &mount.zone_path;
            if let Some(parent) = zm.registry().get_node(parent_zone_id) {
                if let Err(e) =
                    crate::zone_manager::propose_delete_metadata(runtime, &parent, mount_path)
                {
                    if !force {
                        return Err(format!(
                            "cascade-unmount {parent_zone_id}:{mount_path} failed: {e}"
                        ));
                    }
                    tracing::warn!(
                        parent = %parent_zone_id,
                        mount = %mount_path,
                        error = %e,
                        "remove_zone(force=true): DT_MOUNT delete propose failed; continuing"
                    );
                }
            }
        }
        zm.remove_zone(zone_id, force).map_err(|e| e.to_string())
    }

    fn join_zone(&self, kernel: &Kernel, zone_id: &str, as_learner: bool) -> CoordinatorResult<()> {
        let zm = self.zm().ok_or("federation not active")?;
        zm.join_zone(zone_id, as_learner)
            .map_err(|e| e.to_string())?;
        // install_apply_cb_for_zone now atomically pairs the cb
        // install with a DT_MOUNT replay scan (see its docstring),
        // so snapshot-delivered entries that applied before this
        // call wire correctly without a separate replay step.
        self.install_apply_cb_for_zone(kernel, zone_id);
        Ok(())
    }

    fn join_cluster(
        &self,
        kernel: &Kernel,
        zone_id: &str,
        leader_addr: &str,
        as_learner: bool,
    ) -> CoordinatorResult<()> {
        let zm = self.zm().ok_or("federation not active")?;
        let runtime = self
            .runtime
            .get()
            .ok_or("federation runtime not initialised")?;
        if leader_addr.trim().is_empty() {
            return Err("join_cluster: leader_addr must not be empty".to_string());
        }

        // One join round against the leader — a follower redirects once —
        // the same round every join runs, so the local replica is set up first
        // and must apply the ConfState naming this node before the zone is
        // wired. The leader's verdict is surfaced verbatim: for a voter join it
        // is the actionable learner-then-promote deferral.
        let self_id = zm.node_id();
        let self_address = kernel
            .self_address_string()
            .ok_or("join_cluster: self_address not published — federation not initialised")?;
        attempt_join_zone_round(
            zm,
            zone_id,
            self_id,
            &self_address,
            &[NodeAddress::new(0, leader_addr)],
            runtime,
            10,
            as_learner,
        )
        .map_err(|failure| format!("join_cluster: {}", failure.message))?;
        tracing::info!(
            zone_id = %zone_id,
            self_id,
            as_learner,
            "join_cluster: joined zone ({})",
            if as_learner {
                "as learner"
            } else {
                "promoted to voter (raft learner-then-promote)"
            }
        );
        // install_apply_cb_for_zone atomically pairs the cb install with a
        // DT_MOUNT replay scan, so the leader's snapshot-delivered entries that
        // applied before this call wire correctly on the joiner.
        self.install_apply_cb_for_zone(kernel, zone_id);
        Ok(())
    }

    fn share_zone(
        &self,
        kernel: &Kernel,
        local_path: &str,
        new_zone_id: &str,
    ) -> CoordinatorResult<ShareInfo> {
        let zm = self.zm().ok_or("federation not active")?;
        // D9 (R12), same judgment as create_founder_zone: a `get_or_create`
        // over a deprovisioned id would write a FRESH creation epoch that
        // outranks the recorded deletion — the zone resurrects and the
        // purge/materialize gates never suppress it again. Escape hatch:
        // NEXUS_FORCE_DELETED_ZONE_RECREATE (the daemon's --force), which
        // bumps the local creation epoch.
        if crate::raft::deleted_zone_recreate_forced() {
            zm.bump_creation_epoch(new_zone_id);
        } else if zm.deleted_newer_than_disk(new_zone_id) {
            return Err(format!(
                "zone '{new_zone_id}' was deprovisioned (recorded deletion outranks this \
                 replica); sharing into it is refused. Re-use of the id requires an \
                 operator-supervised recovery (founder boot with --force)."
            ));
        }
        // Atomic create + copy + register: materialise the zone first
        // so it is visible to followers before content lands.
        zm.found_federation_zone(new_zone_id)
            .map_err(|e| e.to_string())?;
        self.install_apply_cb_for_zone(kernel, new_zone_id);
        // Decompose `local_path` via VFSRouter — the closest mount
        // point's zone_id is the parent, and the path tail under that
        // mount is the prefix passed to `share_subtree_core`.
        let route = kernel
            .vfs_router_arc()
            .try_route(local_path, contracts::ROOT_ZONE_ID)
            .map_err(|e| format!("share_zone route '{local_path}': {e}"))?
            .ok_or_else(|| format!("share_zone route '{local_path}': no mount covers path"))?;
        let parent_zone = route.zone_id.clone();
        let prefix = if route.backend_path.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", route.backend_path)
        };
        let copied = zm
            .share_subtree_core(&parent_zone, &prefix, new_zone_id)
            .map_err(|e| e.to_string())?;
        zm.register_share(local_path, new_zone_id)
            .map_err(|e| e.to_string())?;
        Ok(ShareInfo {
            zone_id: new_zone_id.to_string(),
            copied_entries: copied as u64,
        })
    }

    fn lookup_share(
        &self,
        _kernel: &Kernel,
        remote_path: &str,
    ) -> CoordinatorResult<Option<ShareInfo>> {
        let zm = self.zm().ok_or("federation not active")?;
        let zone_id = zm.lookup_share(remote_path).map_err(|e| e.to_string())?;
        Ok(zone_id.map(|zid| ShareInfo {
            zone_id: zid,
            copied_entries: 0,
        }))
    }

    fn cluster_info(&self, _kernel: &Kernel, zone_id: &str) -> CoordinatorResult<ClusterInfo> {
        let zm = self.zm().ok_or("federation not active")?;
        let status = zm.cluster_status(zone_id);
        // links_count comes from the coordinator's reverse index
        // (mounts pointing at `zone_id`). Node-local cache derived
        // from DT_MOUNT entries — matches what `wire_mount` populates
        // as apply-cb fires.
        let links_count = self
            .cross_zone_mounts
            .get(zone_id)
            .map(|v| v.len() as i64)
            .unwrap_or(0);
        Ok(ClusterInfo {
            zone_id: status.zone_id,
            node_id: status.node_id,
            has_store: status.has_store,
            is_leader: status.is_leader,
            leader_id: status.leader_id,
            term: status.term,
            commit_index: status.commit_index,
            applied_index: status.applied_index,
            voter_count: status.voter_count,
            witness_count: status.witness_count,
            links_count,
        })
    }

    // ── Cross-node peer dispatch ─────────────────────────────────────
    //
    // Each `peer_*` override resolves the SSOT peer via
    // `dispatch_to_peers` (the generic iteration helper) and runs
    // the typed `FederationGrpcOps` method against each non-self
    // voter.  Bool-returning ops (delete_file/rmdir/mkdir/rename/
    // setattr) collapse the dispatch_to_peers `Option<()>` to a
    // bool — `Some(())` ⇒ at least one peer's RPC succeeded.

    fn peer_read(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        peer_path: &str,
        offset: u64,
    ) -> Option<Vec<u8>> {
        self.dispatch_to_peers::<Vec<u8>, _>(
            kernel,
            "read",
            target_zone,
            peer_path,
            |client, addr| client.read(addr, peer_path, offset).map(Some),
        )
    }

    fn peer_stat(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        peer_path: &str,
    ) -> Result<Option<BackendStat>, kernel::kernel::KernelError> {
        // grpc_ops.stat already returns `Result<Option<BackendStat>, String>`
        // matching the dispatch_to_peers closure shape — pass through.
        self.try_dispatch_to_peers::<BackendStat, _>(
            kernel,
            "stat",
            target_zone,
            peer_path,
            |client, addr| client.stat(addr, peer_path),
        )
        .map_err(kernel::kernel::KernelError::Federation)
    }

    fn peer_list_dir(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        peer_path: &str,
    ) -> Result<Vec<(String, u8)>, kernel::kernel::KernelError> {
        self.try_dispatch_to_peers(
            kernel,
            "list_dir",
            target_zone,
            peer_path,
            |client, addr| client.list_dir(addr, peer_path).map(Some),
        )
        .map_err(kernel::kernel::KernelError::Federation)?
        .ok_or_else(|| {
            kernel::kernel::KernelError::Federation(format!(
                "no member supplied a directory listing for {peer_path} in {target_zone}"
            ))
        })
    }

    fn peer_delete_file(&self, kernel: &Kernel, target_zone: &str, peer_path: &str) -> bool {
        self.dispatch_to_peers::<(), _>(
            kernel,
            "delete_file",
            target_zone,
            peer_path,
            |client, addr| client.delete_file(addr, peer_path).map(|()| Some(())),
        )
        .is_some()
    }

    fn peer_rmdir(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        peer_path: &str,
        recursive: bool,
    ) -> bool {
        self.dispatch_to_peers::<(), _>(kernel, "rmdir", target_zone, peer_path, |client, addr| {
            client.rmdir(addr, peer_path, recursive).map(|()| Some(()))
        })
        .is_some()
    }

    fn peer_mkdir(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        peer_path: &str,
        parents: bool,
        exist_ok: bool,
    ) -> bool {
        self.dispatch_to_peers::<(), _>(kernel, "mkdir", target_zone, peer_path, |client, addr| {
            client
                .mkdir(addr, peer_path, parents, exist_ok)
                .map(|()| Some(()))
        })
        .is_some()
    }

    fn peer_rename(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        old_path: &str,
        new_path: &str,
    ) -> bool {
        self.dispatch_to_peers::<(), _>(kernel, "rename", target_zone, old_path, |client, addr| {
            client.rename(addr, old_path, new_path).map(|()| Some(()))
        })
        .is_some()
    }

    fn peer_setattr(
        &self,
        kernel: &Kernel,
        target_zone: &str,
        peer_path: &str,
        mime_type: Option<&str>,
        content_id: Option<&str>,
        modified_at_ms: Option<i64>,
        created_at_ms: Option<i64>,
        size: Option<u64>,
        version: Option<u32>,
    ) -> bool {
        self.dispatch_to_peers::<(), _>(
            kernel,
            "setattr",
            target_zone,
            peer_path,
            |client, addr| {
                client
                    .setattr(
                        addr,
                        peer_path,
                        mime_type,
                        content_id,
                        modified_at_ms,
                        created_at_ms,
                        size,
                        version,
                    )
                    .map(|()| Some(()))
            },
        )
        .is_some()
    }
}

/// Where a DT_MOUNT has to be wired, and under which key to remember it.
///
/// Both fields are paths, and before this was a struct they were a bare
/// `(Vec<String>, String)` — two path-typed values with opposite meanings,
/// which is the same confusion [`MountPath`] exists to end. Naming them
/// makes a caller that reaches for the wrong one fail to compile.
struct ReconstructedMount {
    /// Every global VFS path the mount is reachable at — one per place the
    /// parent zone exposes this key. Empty means no current parent mount
    /// exposes it; a future parent declaration may make it reachable.
    globals: Vec<String>,
    /// The zone-relative form, which is the key `cross_zone_mounts` is
    /// indexed by, so `unwire_mount_core` can find this tuple again.
    zone_relative: String,
}

/// Every global path a zone-relative mount is reachable at — one per place
/// the parent zone is mounted.
///
/// A zone may be mounted at MORE THAN ONE path: `VFSRouter` keys its table
/// by mount point, and nothing constrains two of them to different zones.
/// `cross_zone_mounts` derives those projections from persisted DT_MOUNT rows.
///
/// This used to collapse the list with `.min()` and return a single path,
/// which silently picked the alphabetically smallest mount point. With one
/// mount per zone the pick was always right and the assumption held; mount
/// the same zone a second time and the wiring goes to a path the content is
/// not at. That is not a near miss — `vfs_router.has(&global_path)` then
/// probes for a driver-mount backend that lives elsewhere, finds nothing,
/// and installs a backend-less placeholder over a live LocalConnector, so
/// `sys_unlink` dispatches to a federation peer instead of the local disk.
///
/// Returning every path keeps the caller in step with the SSOT: a mount
/// visible at N places needs N routing entries, not one chosen by sort
/// order.
fn reconstruct_mount(
    cross_zone_mounts: &DashMap<String, Vec<CrossZoneMount>>,
    parent_zone_id: &str,
    mount_path: MountPath<'_>,
) -> ReconstructedMount {
    // The root zone is not mounted anywhere, so its paths are already global
    // and there is no prefix to add or strip.
    if parent_zone_id == contracts::ROOT_ZONE_ID || parent_zone_id.is_empty() {
        let raw = match mount_path {
            MountPath::Global(p) | MountPath::ZoneRelative(p) => p,
        };
        return ReconstructedMount {
            globals: vec![raw.to_string()],
            zone_relative: raw.to_string(),
        };
    }
    let Some(parents) = cross_zone_mounts.get(parent_zone_id) else {
        return ReconstructedMount {
            globals: Vec::new(),
            zone_relative: String::new(),
        };
    };

    match mount_path {
        // A global path names one place. Use the router's longest-component
        // prefix rule, then restore the declared subtree in the zone key.
        MountPath::Global(global) => {
            let parent = parents
                .iter()
                .filter(|mount| {
                    mount.global_path == "/"
                        || global == mount.global_path
                        || global
                            .strip_prefix(mount.global_path.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
                .max_by_key(|mount| mount.global_path.len());
            let Some(parent) = parent else {
                return ReconstructedMount {
                    globals: Vec::new(),
                    zone_relative: String::new(),
                };
            };
            ReconstructedMount {
                globals: vec![global.to_string()],
                zone_relative: crate::zone_meta_store::compose_zone_key(
                    &parent.global_path,
                    &parent.target_subtree,
                    global,
                ),
            }
        }
        // A zone key is reachable only through parents exposing its subtree.
        MountPath::ZoneRelative(relative) => {
            let mut globals: Vec<String> = parents
                .iter()
                .filter_map(|parent| {
                    crate::zone_meta_store::project_zone_key(
                        &parent.global_path,
                        &parent.target_subtree,
                        relative,
                    )
                })
                .collect();
            // A zone listed twice at the same mount point would otherwise wire
            // the same path twice, which is not idempotent downstream.
            globals.sort();
            globals.dedup();
            ReconstructedMount {
                globals,
                zone_relative: relative.to_string(),
            }
        }
    }
}

// `install_dcache_coherence_impl` is gone — migrated to
// `Kernel::install_zone_apply_invalidator`.  The closure body
// (translate zone-relative key → every global mount point → evict
// dcache) lives kernel-side now so federation no longer holds
// `Arc<DCache>`.

/// Kernel-built dcache mutation helpers, threaded into the federation
/// `&Kernel`-free core of `wire_mount` — same body, but every kernel
/// dependency comes through pre-cloned `Arc`s. Returns whether this
/// declaration has a visible projection. Lets the apply-cb
/// closure (which has no `&Kernel` access) drive the same logic on
/// every follower when raft applies a DT_MOUNT commit.
#[allow(clippy::too_many_arguments)]
fn wire_mount_core(
    vfs_router: &Arc<kernel::core::vfs_router::VFSRouter>,
    _lock_manager: &Arc<kernel::core::lock::LockManager>,
    registry: &Arc<crate::raft::ZoneRaftRegistry>,
    runtime: &tokio::runtime::Handle,
    cross_zone_mounts: &DashMap<String, Vec<CrossZoneMount>>,
    parent_zone_id: &str,
    // RENAMED: the apply event delivers this in parent-zone's
    // ZoneMetaStore-stripped form (e.g. `/cc-tasks/founder` for a
    // row written at global `/shared/cc-tasks/founder`).  Routing
    // entries MUST use the global form, not this one — see
    // `global_path` derivation immediately below.  The only
    // legitimate consumer of this zone-relative form is the
    // `cross_zone_mounts` reverse-index bookkeeping at the end of
    // the cross-zone branch (used by `unwire_mount_core` to find
    // the tuple by zone-relative key when the row is deleted).
    mount_path: MountPath<'_>,
    target_zone_id: &str,
    // Which subtree of the TARGET zone this mount exposes; `"/"` for the
    // whole zone. Threaded because the `ZoneMetaStore` installed here
    // translates paths with it, and several mounts of one zone alias without
    // it (nexi-lab/nexus-vfs#361).
    target_subtree: &str,
) -> CoordinatorResult<bool> {
    tracing::debug!(
        parent_zone_id = %parent_zone_id,
        mount_path = ?mount_path,
        target_zone_id = %target_zone_id,
        "wire_mount_core entered"
    );

    // ── SSOT: translate to the global VFS path ONCE, up front ──────
    //
    // The SSOT-side `kernel.add_mount` installs its routing entry
    // using the GLOBAL form, and federation routing recursion looks
    // the entry up by canonicalizing the GLOBAL form against the
    // parent zone.  So every branch below MUST install routing
    // entries keyed by `global_path`, not by the zone-relative
    // parameter — otherwise we install at a canonical key the
    // consumer never queries.
    //
    // PR #70's original C3 same-zone branch took the zone-relative
    // parameter as-is and installed at `/sharedzone/cc-tasks/founder`;
    // routing looked for `/sharedzone/shared/cc-tasks/founder`;
    // placeholder was never found on the joiner; cross-node readdir
    // silently returned empty (cc-tasks-share E2E regression).
    // Lifting the reconstruct here + the parameter rename above
    // makes the form-mismatch impossible to reintroduce by reading
    // the code casually: the un-translated parameter spells its
    // zone-relative-ness in the name; the safe form is named
    // `global_path`.
    let ReconstructedMount {
        globals: global_paths,
        zone_relative: zone_relative_mount_path,
    } = reconstruct_mount(cross_zone_mounts, parent_zone_id, mount_path);
    if global_paths.is_empty() {
        tracing::debug!(
            parent_zone_id = %parent_zone_id,
            mount_path = ?mount_path,
            "wire_mount_core: no parent mount exposes this key"
        );
        return Ok(false);
    }

    // One routing entry per place the parent zone is mounted. The body below
    // was written for a single path and is unchanged apart from its
    // indentation; `continue` where it used to `return`, because finishing
    // one mount point says nothing about the others.
    for global_path in global_paths {
        // Same-zone short-circuit: when target == parent, the DT_MOUNT is
        // a driver-mount inside an already-routed zone (e.g.
        // `--mount-driver local-connector:sharedzone:/shared/cc-tasks/founder`
        // — parent path `/shared/cc-tasks` routes to sharedzone, mount
        // target zone is also sharedzone).  On the SSOT node `kernel.add_mount`
        // already registered its LocalConnector at the global path; on
        // follower nodes we install a backend-less placeholder MountEntry
        // so the io.rs `FederationGrpcOps` dispatch (sys_readdir /
        // sys_stat / sys_unlink / sys_write) can route through to the
        // SSOT peer.
        //
        // Cross-zone DT_MOUNTs (e.g. /shared → sharedzone, a true
        // federation mount) fall through to the wire below and install
        // the federation routing as before.
        if parent_zone_id == target_zone_id {
            // Driver-mount path: the SSOT node ran `--mount-driver` and
            // `kernel.add_mount` already registered its LocalConnector
            // at `global_path` BEFORE the DT_MOUNT row replicated.  On
            // that node the canonical entry exists — re-installing here
            // would clobber the live backend with a backend-less
            // placeholder.  Detect via `vfs_router.has` and bail.
            if vfs_router.has(&global_path, parent_zone_id) {
                tracing::debug!(
                    parent_zone_id = %parent_zone_id,
                    global_path = %global_path,
                    "wire_mount_core: same-zone DT_MOUNT — driver-mount backend \
                     already installed locally, nothing to wire"
                );
                continue;
            }

            // Follower / non-SSOT node: install a placeholder MountEntry
            // that routes through to the federation-peer client at io.rs
            // dispatch time.  `backend = None` is the boundary signal
            // (`route.backend.is_none() && route.target_zone_id.is_some()`
            // means "this mount lives on a peer node — route through
            // FederationPeerClient against a peer voter").  Symmetric to
            // the cross-zone branch below: same shape (None backend +
            // Some target_zone_id), same routing surface.
            vfs_router.add_federation_mount(
                &global_path,
                parent_zone_id,
                None,
                target_zone_id,
                target_subtree,
                false,
            );

            // CRITICAL: inherit the parent federation gateway's metastore.
            // The cross-zone gateway (e.g. /shared/cc-tasks → sharedzone)
            // installs a ZoneMetaStore at its canonical key — that store
            // is where federation-replicated DT_REG / DT_DIR metadata
            // rows land (raft replicates them under the gateway's
            // ZoneMetaStore namespace).  Our more-specific placeholder
            // entry at /<parent_zone>/<global_path> SHADOWS the gateway
            // for routing AND with_metastore_route; without inheriting
            // the gateway's metastore, the placeholder has `metastore =
            // None` and `with_metastore_route` falls back to the global
            // LocalMetaStore — which doesn't carry the replicated rows.
            // Joiner sys_stat / sys_read then report "not found" for
            // paths the founder wrote through FUSE, even though the row
            // is present in raft on the joiner's side.
            //
            // Mirrors what `--mount-driver` does on the SSOT side via
            // `MountOptions.with_metastore(parent_metastore)` (cluster
            // main.rs:947): the LocalConnector mount inherits its parent
            // federation gateway's metastore.  Same SSOT inheritance —
            // the placeholder is the joiner-side analogue of that mount.
            let parent_path_for_metastore = global_path
                .rsplit_once('/')
                .map(|(p, _)| if p.is_empty() { "/" } else { p })
                .unwrap_or("/");
            if let Some(parent_metastore) = vfs_router
                .route_resident(parent_path_for_metastore, contracts::ROOT_ZONE_ID)
                .and_then(|r| r.metastore)
            {
                let canonical_key = canonicalize(&global_path, parent_zone_id);
                vfs_router.install_metastore(&canonical_key, parent_metastore);
            }

            tracing::info!(
                parent_zone_id = %parent_zone_id,
                global_path = %global_path,
                "wire_mount_core: same-zone DT_MOUNT — installed federation-peer \
                 placeholder MountEntry (no local backend present)"
            );
            continue;
        }

        // 1. Build a ZoneMetaStore rooted at global_path against the target zone
        //    — bound by id, not by handle. Wiring a mount must not materialize its
        //    target: one zone per tenant means root carries one DT_MOUNT per
        //    tenant, and opening each at wire time would put every tenant's raft
        //    group back on the boot path. The binding resolves on the first
        //    operation that routes through this mount. Reuses the root mount's CAS
        //    backend.
        // The DECLARED subtree, which is what keeps several mounts of one zone
        // from aliasing: this store translates every path through it, so two
        // mounts of `sharedzone` exposing `/agents` and `/conversations` keep
        // disjoint keys instead of collapsing onto one (nexus-vfs#361).
        let metastore = ZoneMetaStore::deferred_store(
            Arc::clone(registry),
            target_zone_id,
            runtime.clone(),
            global_path.clone(),
            target_subtree.to_string(),
        );
        let root_canonical = canonicalize("/", contracts::ROOT_ZONE_ID);
        let root_backend = vfs_router
            .get_canonical(&root_canonical)
            .and_then(|e| e.backend.clone());
        let metastore: Arc<dyn MetaStore> = metastore;

        // 4. Install into VFSRouter under the root zone.
        // One declaration, two consumers: the router composes `backend_path`
        // from this subtree and the per-mount metastore keys metadata with the
        // same value, so the content address and the metadata key cannot drift.
        let mut entry = kernel::vfs_router::MountEntry::new(root_backend)
            .with_target_zone(target_zone_id)
            .with_target_subtree(target_subtree);
        entry.backend_role = kernel::vfs_router::BackendRole::ContentStorage;
        vfs_router.add(&global_path, contracts::ROOT_ZONE_ID, entry);
        let canonical = canonicalize(&global_path, contracts::ROOT_ZONE_ID);
        vfs_router.install_metastore(&canonical, metastore);

        // Advisory syscalls resolve this mount's actual zone at call time.
        // Installing root's consensus as a process-wide backend here would
        // let different nodes acquire independent locks on this shared path.

        // 6. DT_MOUNT mount-point synthesis: ``sys_stat`` /``sys_unlink``
        // synthesise a DT_MOUNT result directly from the routing structure
        // (kernel/io.rs); no kernel-side cache row needs seeding here.
        //
        // 7. Apply-side cache coherence: each ZoneMetaStore self-registers
        // an invalidator on its consensus during ``ZoneMetaStore::new``
        // (raft/zone_meta_store.rs), so installing one here would just
        // duplicate the registration.

        // Retain the declared subtree so descendants use the same projection
        // as the metastore. Deletes still match the original zone-relative key.
        let mut bucket = cross_zone_mounts
            .entry(target_zone_id.to_string())
            .or_default();
        let mount = CrossZoneMount {
            parent_zone_id: parent_zone_id.to_string(),
            zone_path: zone_relative_mount_path.to_string(),
            global_path,
            target_subtree: target_subtree.to_string(),
        };
        if let Some(existing) = bucket.iter_mut().find(|m| {
            m.parent_zone_id == mount.parent_zone_id
                && m.zone_path == mount.zone_path
                && m.global_path == mount.global_path
        }) {
            *existing = mount;
        } else {
            bucket.push(mount);
        }
    }

    Ok(true)
}

/// Reverse the bookkeeping done by `wire_mount_core` for a DT_MOUNT
/// delete event: drop the VFSRouter slot and remove the reverse-index
/// entry. Cache eviction for the unwired mount happens automatically:
/// ``vfs_router.remove`` drops the per-mount ``Arc<dyn MetaStore>``
/// (its internal ``DashMap`` cache goes with it), and the unwired
/// mount no longer routes so subsequent ``sys_stat`` synthesises the
/// absence of a DT_MOUNT directly from the empty routing entry.
fn unwire_mount_core(
    vfs_router: &Arc<kernel::core::vfs_router::VFSRouter>,
    cross_zone_mounts: &DashMap<String, Vec<CrossZoneMount>>,
    parent_zone_id: &str,
    mount_path: &str,
) {
    tracing::debug!(parent_zone_id = %parent_zone_id, mount_path = %mount_path, "unwire_mount_core entered");
    let mut remove_empty: Option<String> = None;
    // EVERY global path this mount was wired at, not the first one found.
    // `wire_mount_core` installs one routing entry per place the parent zone
    // is mounted, so a mount visible at N paths leaves N tuples here; removing
    // one would strand the rest as routing entries pointing at a mount that no
    // longer exists.
    let mut unwired_globals: Vec<String> = Vec::new();
    for mut entry in cross_zone_mounts.iter_mut() {
        let bucket = entry.value_mut();
        let before = bucket.len();
        bucket.retain(|mount| {
            let mine = mount.parent_zone_id == parent_zone_id && mount.zone_path == mount_path;
            if mine {
                unwired_globals.push(mount.global_path.clone());
            }
            !mine
        });
        if bucket.len() != before {
            if bucket.is_empty() {
                remove_empty = Some(entry.key().clone());
            }
            break;
        }
    }
    if let Some(target) = remove_empty {
        cross_zone_mounts.remove(&target);
    }
    for global in unwired_globals {
        vfs_router.remove(&global, contracts::ROOT_ZONE_ID);
    }
}

/// Install the apply-side DT_MOUNT callback on `consensus` so every
/// raft-replicated DT_MOUNT commit drives `wire_mount_core` /
/// `unwire_mount_core` — the mechanism that keeps cross-zone routing
/// in sync on **every** follower (not just the leader that handled
/// the original `sys_setattr`).
#[allow(clippy::too_many_arguments)]
fn install_mount_apply_cb_impl(
    projection: &Arc<kernel::vfs_router::MountProjection>,
    vfs_router: &Arc<kernel::core::vfs_router::VFSRouter>,
    lock_manager: &Arc<kernel::core::lock::LockManager>,
    registry: &Arc<crate::raft::ZoneRaftRegistry>,
    runtime: &tokio::runtime::Handle,
    cross_zone_mounts: &Arc<DashMap<String, Vec<CrossZoneMount>>>,
    parent_zone_id: &str,
    consensus: &crate::raft::ZoneConsensus<crate::raft::FullStateMachine>,
) {
    let vfs_router = Arc::downgrade(vfs_router);
    let lock_manager = Arc::downgrade(lock_manager);
    let install_runtime = runtime.clone();
    let runtime = runtime.clone();
    let cross_zone_mounts = Arc::clone(cross_zone_mounts);
    let parent_zone_owned = parent_zone_id.to_string();

    use crate::raft::MountUpdate;
    let Some(resident) = registry.resident_resource(parent_zone_id, |node| {
        ResidentMountDeclarations::new(node, projection, &install_runtime)
    }) else {
        return;
    };
    if !resident.belongs_to(consensus) {
        return;
    }
    let declarations = Arc::downgrade(&resident);
    let registry = Arc::downgrade(registry);
    let cb = Arc::new(move |update: MountUpdate| {
        let Some(resident) = declarations.upgrade() else {
            return;
        };
        let (key, target) = match update {
            MountUpdate::Image(rows) => {
                resident.image.replace(rows);
                return;
            }
            MountUpdate::Row { path, target } => (path, target),
        };
        if !resident.image.update(key, target.as_ref()) {
            return;
        }
        let Some(vfs_router) = vfs_router.upgrade() else {
            return;
        };
        match target {
            Some(decl) => {
                let (Some(registry), Some(lock_manager)) =
                    (registry.upgrade(), lock_manager.upgrade())
                else {
                    return;
                };
                let decl = decl.into_target();
                if let Err(e) = wire_mount_core(
                    &vfs_router,
                    &lock_manager,
                    &registry,
                    &runtime,
                    &cross_zone_mounts,
                    &parent_zone_owned,
                    // Raft apply: the metastore stripped the parent prefix.
                    MountPath::ZoneRelative(key),
                    &decl.zone,
                    &decl.subtree,
                ) {
                    // The DT_MOUNT is COMMITTED — replicated state says this
                    // path is mounted — and the router on this node does not
                    // know it. Every read and write under `key` then resolves
                    // to the parent zone instead of the target: not an error
                    // anywhere, just the wrong zone, which is how a mounted
                    // mailbox silently becomes node-local. An apply observer
                    // cannot propagate (and must not propose from the apply
                    // thread), so the loudest honest thing is an error log
                    // carrying everything needed to place it.
                    tracing::error!(
                        parent_zone_id = %parent_zone_owned,
                        mount_key = %key,
                        target_zone_id = %decl.zone,
                        error = ?e,
                        "DT_MOUNT applied but NOT wired into the router — paths under \
                         this mount will resolve to the parent zone on this node",
                    );
                }
            }
            None => {
                unwire_mount_core(&vfs_router, &cross_zone_mounts, &parent_zone_owned, key);
            }
        }
    });
    if let Err(error) = lib::rt::block_on_via(
        &install_runtime,
        consensus.with_state_machine(|sm| sm.install_mount_sink(cb)),
    ) {
        tracing::error!(zone=parent_zone_id, %error, "cannot load the initial mount declarations");
        return;
    }
    tracing::info!(parent_zone_id = %parent_zone_id, "install_mount_apply_cb: observer registered");
}

/// Wire a federation mount synchronously from the leader's
/// `sys_setattr` path.  Followers reach the same logic through the
/// `mount_apply_cb` installed by `install_mount_apply_cb_impl` —
/// kernel.rs's `wire_mount` call is best-effort fast-path; correctness
/// rests on the apply-cb.
fn wire_mount_impl(
    provider: &RaftDistributedCoordinator,
    kernel: &Kernel,
    parent_zone_id: &str,
    mount_path: &str,
    target_zone_id: &str,
    // Subtree of the target zone to expose; `"/"` for the whole zone.
    target_subtree: &str,
) -> CoordinatorResult<()> {
    let zm = provider.zm().ok_or("federation not active")?;
    let runtime = provider
        .runtime
        .get()
        .ok_or("federation runtime not initialised")?;
    let registry = zm.registry();
    let vfs_router = kernel.vfs_router_arc();
    let lock_manager = kernel.lock_manager_arc();

    // Quorum-replication contract: a DT_MOUNT entry committed on the
    // parent zone is observed by every voter via raft replication, so
    // every peer's apply-cb fires here.  If the target zone's raft
    // replica isn't loaded locally yet and this node federates (it has
    // seed addresses), create it now.
    //
    // Without this auto-create, only the originating peer's local
    // sys_setattr ever instantiates the target zone; followers stay
    // empty, the new zone's voter set has no quorum, and `cluster_info`
    // never reports a leader_id — the symptom that broke
    // `_wait_zone_ready` in the federation E2E suite.
    if !zm.seed_peers().is_empty() && !registry.hosts(target_zone_id) {
        tracing::info!(
            target_zone_id = %target_zone_id,
            "wire_mount: target zone not loaded locally — auto-creating raft replica"
        );
        if let Err(e) = zm.create_zone(target_zone_id) {
            tracing::warn!(
                target_zone_id = %target_zone_id,
                error = %e,
                "wire_mount: target zone auto-create failed; wire_mount_core will defer"
            );
        } else {
            provider.install_apply_cb_for_zone(kernel, target_zone_id);
        }
    }

    wire_mount_core(
        &vfs_router,
        &lock_manager,
        &registry,
        runtime,
        &provider.cross_zone_mounts,
        parent_zone_id,
        // The leader was called with the global path (kernel `sys_setattr`).
        MountPath::Global(mount_path),
        target_zone_id,
        target_subtree,
    )?;

    // Best-effort: also install the apply-cb on the parent zone so future
    // DT_MOUNT commits (this one or later) on every follower fire
    // `wire_mount_core`.  Idempotent — re-installing replaces the closure
    // with an equivalent one.
    provider.install_apply_cb_for_zone(kernel, parent_zone_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    mod managed_unlink;
    mod mount_image_recovery;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retirement_detaches_mount_publishers_while_a_request_holds_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = crate::raft::ZoneRaftRegistry::new(tmp.path().to_owned(), 1);
        let runtime = tokio::runtime::Handle::current();
        let projection = Arc::default();
        let create = |node: &ZoneConsensus<FullStateMachine>| {
            ResidentMountDeclarations::new(node, &projection, &runtime)
        };
        let name = "editions";
        registry.create_zone(name, &runtime).unwrap();
        let old = registry.resident_resource(name, create).unwrap();
        let delayed_publisher = Arc::downgrade(&old);
        let request_image = old.image.clone();
        drop(old);
        registry.remove_zone(name).await.unwrap();
        assert!(delayed_publisher.upgrade().is_none());
        assert!(registry.resident_resource(name, create).is_none());
        registry.create_zone(name, &runtime).unwrap();
        let current = registry.resident_resource(name, create).unwrap();
        assert!(!Arc::ptr_eq(&request_image, &current.image));
        assert!(delayed_publisher.upgrade().is_none());
        registry.shutdown().released().await;
    }

    use tempfile::TempDir;

    /// A zone mounted at more than one path is reachable at all of them, so a
    /// zone-relative mount inside it wires at every one.
    ///
    /// `VFSRouter` keys its table by mount POINT and nothing forbids two of
    /// them naming the same zone, so this is a shape the contract allows —
    /// `cross_zone_mounts` keeps a list per zone precisely because of it. The
    /// reconstruction used to collapse that list with `.min()`, returning the
    /// alphabetically smallest mount point; that was silently right only while
    /// every zone had exactly one.
    ///
    /// Concretely, it is how a cross-node `sys_unlink` stopped reaching disk: a
    /// driver-mount at `/shared/cc-tasks/founder` reconstructed as
    /// `/agents/cc-tasks/founder` once `/agents` was also mounted on that zone,
    /// so the backend probe looked where the LocalConnector was not, found
    /// nothing, and installed a backend-less placeholder over a live mount.
    #[test]
    fn a_zone_mounted_at_several_paths_wires_every_one() {
        let mounts = doubly_mounted_sharedzone();

        let ReconstructedMount {
            globals,
            zone_relative,
        } = reconstruct_mount(
            &mounts,
            "sharedzone",
            MountPath::ZoneRelative("/cc-tasks/founder"),
        );

        assert_eq!(
            globals,
            vec!["/agents/cc-tasks/founder", "/shared/cc-tasks/founder"],
            "a mount inside a doubly-mounted zone is reachable at BOTH paths; wiring one leaves the other unrouted"
        );
        assert_eq!(
            zone_relative, "/cc-tasks/founder",
            "the reverse-index key is the form it was given"
        );
    }

    /// A global path names ONE place, so it is not multiplied by the mount
    /// count — and the zone-relative form is recovered by stripping whichever
    /// mount point it actually sits under.
    ///
    /// This is the half a prefix guess cannot do. `/shared/cc-tasks` is the
    /// same string whether it is global or zone-relative, so the form has to be
    /// declared; guessing picks a different answer under each mount point.
    #[test]
    fn a_global_path_names_one_place_and_recovers_its_relative_form() {
        let mounts = doubly_mounted_sharedzone();

        let ReconstructedMount {
            globals,
            zone_relative,
        } = reconstruct_mount(
            &mounts,
            "sharedzone",
            MountPath::Global("/shared/cc-tasks/founder"),
        );

        assert_eq!(
            globals,
            vec!["/shared/cc-tasks/founder"],
            "a path that is already global must not be re-prefixed under every mount point"
        );
        assert_eq!(
            zone_relative, "/cc-tasks/founder",
            "the reverse index is keyed by the zone-relative form, so unwire can find this tuple later"
        );
    }

    /// The single-mount case still yields exactly one path — the shape every
    /// existing deployment has, and the one the collapse got right by luck.
    #[test]
    fn a_zone_mounted_once_wires_exactly_one_path() {
        let mounts: DashMap<String, Vec<CrossZoneMount>> = DashMap::new();
        mounts.insert("sharedzone".to_string(), vec![whole_zone_mount("/shared")]);

        let ReconstructedMount { globals, .. } = reconstruct_mount(
            &mounts,
            "sharedzone",
            MountPath::ZoneRelative("/cc-tasks/founder"),
        );

        assert_eq!(globals, vec!["/shared/cc-tasks/founder"]);
    }

    /// No mount point for the parent zone yet: nothing to wire, and the caller
    /// defers rather than guessing a path.
    #[test]
    fn an_unmounted_parent_zone_wires_nothing() {
        let mounts: DashMap<String, Vec<CrossZoneMount>> = DashMap::new();
        let ReconstructedMount { globals, .. } =
            reconstruct_mount(&mounts, "sharedzone", MountPath::ZoneRelative("/cc-tasks"));
        assert!(globals.is_empty());
    }

    #[test]
    fn nested_mounts_project_only_through_the_declared_parent_subtree() {
        let (_tmp, router, locks, registry, rt) = wiring_fixture();
        let mounts = DashMap::new();
        for (global, subtree) in [
            ("/agents", "/agents"),
            ("/sessions", "/sessions"),
            ("/work", "/agents"),
        ] {
            wire_mount_core(
                &router,
                &locks,
                &registry,
                rt.handle(),
                &mounts,
                "root",
                MountPath::ZoneRelative(global),
                "alice-directory",
                subtree,
            )
            .unwrap();
        }
        for path in ["/agents/alice", "/sessions/sid-a", "/private/hidden"] {
            let wired = wire_mount_core(
                &router,
                &locks,
                &registry,
                rt.handle(),
                &mounts,
                "alice-directory",
                MountPath::ZoneRelative(path),
                "alice-data",
                path,
            )
            .unwrap();
            assert_eq!(wired, path != "/private/hidden");
        }
        for (global, subtree) in [
            ("/agents/alice", "/agents/alice"),
            ("/work/alice", "/agents/alice"),
            ("/sessions/sid-a", "/sessions/sid-a"),
        ] {
            let entry = router
                .get(global, "root")
                .expect("nested mount is reachable");
            assert_eq!(entry.target_zone_id.as_deref(), Some("alice-data"));
            assert_eq!(entry.target_subtree.as_deref(), Some(subtree));
        }
        for path in [
            "/agents/agents/alice",
            "/sessions/agents/alice",
            "/agents/sessions/sid-a",
            "/agents/private/hidden",
            "/private/hidden",
        ] {
            assert!(
                !router.has(path, "root"),
                "unexposed mount leaked at {path}"
            );
        }
        assert_eq!(mounts.get("alice-data").unwrap().len(), 3);
    }

    #[test]
    fn global_mount_paths_use_the_longest_component_prefix_and_its_subtree() {
        let (_tmp, router, locks, registry, rt) = wiring_fixture();
        let mounts = DashMap::new();
        for (global, subtree) in [("/view", "/agents"), ("/view/deep", "/special")] {
            wire_mount_core(
                &router,
                &locks,
                &registry,
                rt.handle(),
                &mounts,
                "root",
                MountPath::Global(global),
                "directory",
                subtree,
            )
            .unwrap();
        }
        for (global, key) in [
            ("/view/deep/alice", "/special/alice"),
            ("/view/deep", "/special"),
            ("/view/deeper/alice", "/agents/deeper/alice"),
        ] {
            let result = reconstruct_mount(&mounts, "directory", MountPath::Global(global));
            assert_eq!(result.globals, vec![global]);
            assert_eq!(result.zone_relative, key);
        }
        let outside = reconstruct_mount(&mounts, "directory", MountPath::Global("/viewer/alice"));
        assert!(
            outside.globals.is_empty(),
            "an unrelated global path must not be guessed"
        );
        let exact = reconstruct_mount(&mounts, "directory", MountPath::ZoneRelative("/special"));
        assert_eq!(exact.globals, vec!["/view/deep"]);
        let outside =
            reconstruct_mount(&mounts, "directory", MountPath::ZoneRelative("/agentsmith"));
        assert!(
            outside.globals.is_empty(),
            "subtree prefixes must end at a path component"
        );
    }

    /// A mount inside a doubly-mounted zone is wired at EVERY path it is
    /// reachable at.
    ///
    /// The reconstruction tests above cover the arithmetic; this covers the
    /// behaviour that regressed. `wire_mount_core` used to wire the single path
    /// the collapse returned, so on a joiner only `/agents/cc-tasks/founder`
    /// got a routing entry and reads under `/shared/cc-tasks/founder` kept
    /// resolving to the parent zone — no error anywhere, just the wrong zone,
    /// which is how a cross-node `sys_unlink` reached a federation peer instead
    /// of the local disk.
    ///
    /// The router starts EMPTY deliberately. Pre-installing a mount at either
    /// path would let the `has` probe skip it, and the assertion below would
    /// then hold under the collapsing version too, proving nothing.
    #[test]
    fn wiring_a_doubly_mounted_zone_routes_every_path() {
        let (_tmp, vfs_router, lock_manager, registry, rt) = wiring_fixture();
        let mounts = doubly_mounted_sharedzone();

        wire_mount_core(
            &vfs_router,
            &lock_manager,
            &registry,
            rt.handle(),
            &mounts,
            "sharedzone",
            // A driver-mount inside an already-routed zone, delivered by a raft
            // apply — so it arrives zone-relative.
            MountPath::ZoneRelative("/cc-tasks/founder"),
            "sharedzone",
            // This mount exposes the whole zone, which is what a driver mount
            // nested inside an already-routed zone means. The subtree matters
            // for SIBLING mounts of one zone (`/agents` vs `/conversations`);
            // this fixture is about a nested one.
            contracts::VFS_ROOT,
        )
        .expect("wiring a same-zone driver mount should succeed");

        for path in ["/agents/cc-tasks/founder", "/shared/cc-tasks/founder"] {
            assert_eq!(
                vfs_router
                    .get(path, "sharedzone")
                    .map(|e| e.target_zone_id.clone()),
                Some(Some("sharedzone".to_string())),
                "{path} was left unrouted, so reads under it resolve to the parent zone instead of the mount"
            );
        }
    }

    /// Wiring never replaces a mount that is already live.
    ///
    /// On the SSOT node `kernel.add_mount` has already registered the
    /// driver-mount's LocalConnector at its global path. A federation
    /// placeholder carries no backend, so installing one over that entry sends
    /// `sys_read` and `sys_unlink` to a peer instead of to the local disk. The
    /// `vfs_router.has` probe is what prevents it; only a placeholder carries a
    /// `target_zone_id`, which is how the two are told apart here.
    #[test]
    fn wiring_leaves_a_live_mount_in_place() {
        let (_tmp, vfs_router, lock_manager, registry, rt) = wiring_fixture();
        let mounts = doubly_mounted_sharedzone();
        vfs_router.add_mount("/shared/cc-tasks/founder", "sharedzone", None, false);

        wire_mount_core(
            &vfs_router,
            &lock_manager,
            &registry,
            rt.handle(),
            &mounts,
            "sharedzone",
            MountPath::ZoneRelative("/cc-tasks/founder"),
            "sharedzone",
            // This mount exposes the whole zone, which is what a driver mount
            // nested inside an already-routed zone means. The subtree matters
            // for SIBLING mounts of one zone (`/agents` vs `/conversations`);
            // this fixture is about a nested one.
            contracts::VFS_ROOT,
        )
        .expect("wiring a same-zone driver mount should succeed");

        assert_eq!(
            vfs_router
                .get("/shared/cc-tasks/founder", "sharedzone")
                .map(|e| e.target_zone_id.clone()),
            Some(None),
            "the live mount was replaced by a backend-less placeholder"
        );
        assert!(
            vfs_router.has("/agents/cc-tasks/founder", "sharedzone"),
            "the zone's other mount point still needs its own entry"
        );
    }

    /// The dependencies `wire_mount_core` takes. The `TempDir` is handed back
    /// because dropping it would delete the registry's base path.
    fn wiring_fixture() -> (
        TempDir,
        Arc<kernel::core::vfs_router::VFSRouter>,
        Arc<kernel::core::lock::LockManager>,
        Arc<crate::raft::ZoneRaftRegistry>,
        tokio::runtime::Runtime,
    ) {
        let tmp = TempDir::new().unwrap();
        let registry = Arc::new(crate::raft::ZoneRaftRegistry::new(
            tmp.path().to_path_buf(),
            1,
        ));
        (
            tmp,
            Arc::new(kernel::core::vfs_router::VFSRouter::new()),
            Arc::new(kernel::core::lock::LockManager::new()),
            registry,
            tokio::runtime::Runtime::new().unwrap(),
        )
    }

    /// `sharedzone` mounted at both `/shared` and `/agents` — the shape the
    /// auto-mounted A2A prefixes produce on a founder whose operator declared
    /// one zone.
    fn doubly_mounted_sharedzone() -> DashMap<String, Vec<CrossZoneMount>> {
        let mounts: DashMap<String, Vec<CrossZoneMount>> = DashMap::new();
        mounts.insert(
            "sharedzone".to_string(),
            vec![whole_zone_mount("/shared"), whole_zone_mount("/agents")],
        );
        mounts
    }

    fn whole_zone_mount(path: &str) -> CrossZoneMount {
        CrossZoneMount {
            parent_zone_id: "root".into(),
            zone_path: path.into(),
            global_path: path.into(),
            target_subtree: "/".into(),
        }
    }

    #[test]
    fn read_or_mint_node_id_mints_then_loads() {
        // Round-trip: first call mints + persists, second call returns
        // the same value from disk.  Pin the file format (8 bytes BE).
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().to_str().expect("utf-8");
        let id1 = read_or_mint_node_id(path).expect("first mint");
        assert_ne!(id1, 0, "minted id must be non-zero");
        let id2 = read_or_mint_node_id(path).expect("second load");
        assert_eq!(id1, id2, "load must return persisted id");

        // Sanity: file is exactly 8 bytes BE u64.
        let bytes = std::fs::read(dir.path().join(NODE_ID_FILE)).expect("read");
        assert_eq!(bytes.len(), 8, ".node_id must be 8 bytes");
        let parsed = u64::from_be_bytes(bytes.try_into().expect("array"));
        assert_eq!(parsed, id1);
    }

    #[test]
    fn read_or_mint_node_id_rejects_zero_on_disk() {
        // Pre-write 0 — operator panic-recover scenario, surface
        // loudly rather than silently re-minting (which would change
        // the cluster's view of this node's identity).
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join(NODE_ID_FILE);
        std::fs::write(&path, [0u8; 8]).expect("write zero");
        let result = read_or_mint_node_id(dir.path().to_str().expect("utf-8"));
        assert!(result.is_err(), "must reject zero id on disk");
    }

    /// `check_zone_resumable` accepts any persisted zone whose log has
    /// advanced past the bootstrap / join entry — that's every healthy
    /// daemon restart by raft contract.
    #[test]
    fn check_zone_resumable_passes_when_log_advanced() {
        // Founder bootstrap writes AddNode(self) to index 1 — log_last
        // is at least 1 on a healthy founder restart.
        assert!(check_zone_resumable_from_indices(1).is_ok());
        // Joiner that completed snapshot install lands at >= snapshot
        // last_included_index, which is the AddLearnerNode commit index
        // (typically 3 on the canonical sharedzone join).
        assert!(check_zone_resumable_from_indices(3).is_ok());
        // Long-running cluster — many entries, still resumable.
        assert!(check_zone_resumable_from_indices(1_000_000).is_ok());
    }

    /// Regression for the Mac↔Win L1 smoke half-installed-state wedge:
    /// the joiner's `nexusd-cluster join` advanced the in-memory
    /// commit_index to 3 (the join's post-JoinZone wait gated on it) but
    /// crashed before fsyncing the log entries.  At daemon restart the
    /// loaded zone has ConfState present but log_last == 0 — the
    /// previous Branch 1 short-circuit returned Ok and the daemon
    /// then spent hours floods "Clamping inbound raft commit hint" /
    /// "raft step error: cannot step as peer not found" before the
    /// operator deduced the root cause.  This commit makes the same
    /// state a hard error.
    #[test]
    fn check_zone_resumable_rejects_empty_log_with_confstate_present() {
        let err = check_zone_resumable_from_indices(0).unwrap_err();
        assert!(
            err.contains("log_last_index = 0"),
            "expected explicit log_last_index = 0 framing, got: {err}"
        );
        // The error message must point operators at the recovery path
        // it documents (offline join CLI or wipe + rebootstrap) —
        // that's what the caller appends to the error before
        // propagating; here we only sanity-check the empty-log framing
        // landed.
        assert!(
            err.contains("ConfState may exist on disk"),
            "expected ConfState-exists framing, got: {err}"
        );
    }

    fn parse_peer(s: &str) -> NodeAddress {
        NodeAddress::parse(s, /* use_tls */ false).expect("parse peer")
    }

    #[test]
    fn peers_excluding_self_keeps_other_peers_only() {
        // Address book lists OTHER nodes — happy path under the
        // PR #3996 contract; nothing is filtered.
        let peers = vec![parse_peer("100.64.0.21:2126")];
        let kept = peers_excluding_self(&peers, "100.64.0.26:2126");
        assert_eq!(kept.len(), 1, "other-peers-only pass through unchanged");
        assert_eq!(kept[0].endpoint, peers[0].endpoint);
    }

    #[test]
    fn peers_excluding_self_drops_self_without_bricking() {
        // A self-entry — operator-listed in NEXUS_PEERS, or a stale learned
        // entry that survived in the persisted identity — must be FILTERED
        // (warn), never fatal. A hard-fail here would brick a restart: the
        // daemon could not boot again until someone hand-edited identity.json.
        // Self is never a transport peer; it joins via bootstrap / AddNode.
        let peers = vec![
            parse_peer("100.64.0.26:2126"), // self
            parse_peer("100.64.0.21:2126"),
        ];
        let kept = peers_excluding_self(&peers, "100.64.0.26:2126");
        assert_eq!(kept.len(), 1, "self dropped, the real peer kept");
        assert_eq!(
            kept[0].endpoint.trim_start_matches("http://"),
            "100.64.0.21:2126",
        );
    }

    #[test]
    fn parse_operator_addr_rejects_legacy_id_at_host_form() {
        // Operator-facing parse rejects `id@host:port` — operators
        // never sync peer node_ids (a member's id and address are
        // replicated member-address records).  Raft-internal `parse` accepts
        // the form for authoritative-id round-trips.  Pin at the raft
        // crate boundary so a regression on the operator-facing
        // rejection surfaces here.
        let err =
            NodeAddress::parse_operator_addr("9999@100.64.0.26:2126", /* use_tls */ false)
                .expect_err("legacy id@host:port form must be rejected on operator boundary");
        let msg = err.to_string();
        assert!(
            msg.contains("legacy 'id@host:port' form"),
            "error must name the retired form: {msg}"
        );
    }

    #[test]
    fn peers_excluding_self_empty_is_empty() {
        // Founder mode with no other peers yet.
        assert!(peers_excluding_self(&[], "100.64.0.26:2126").is_empty());
    }

    #[test]
    fn founder_with_peers_probes_existing_cluster_before_creating() {
        let peers = vec![parse_peer("nexus-2:2126"), parse_peer("witness:2126")];

        assert_eq!(
            empty_storage_bootstrap_plan(true, &peers),
            EmptyStorageBootstrapPlan::ProbePeersThenFound,
            "a wiped static founder with live peers must try to rejoin before founding a split-brain root",
        );
        assert_eq!(
            empty_storage_bootstrap_plan(true, &[]),
            EmptyStorageBootstrapPlan::FoundImmediately,
            "single-node founder still creates immediately",
        );
        assert_eq!(
            empty_storage_bootstrap_plan(false, &peers),
            EmptyStorageBootstrapPlan::JoinPeers,
            "joiners keep the indefinite JoinZone retry behavior",
        );
    }

    /// A round that is still replicating, at `applied` of `commit`.
    fn catching_up(applied: u64, commit: u64) -> Result<(), JoinRoundFailure> {
        Err(JoinRoundFailure {
            message: format!("added as learner; at {applied} of {commit}"),
            progress: Some(LearnerCatchUp {
                commit_index: commit,
                applied_index: applied,
            }),
        })
    }

    #[test]
    fn join_retry_loop_stops_after_successful_join() {
        let mut attempts = 3;
        let mut high_water = 0;

        let joined =
            record_join_attempt(Ok(()), &mut attempts, None, "root", &mut high_water).unwrap();

        assert!(joined, "successful JoinZone must break the retry loop");
        assert_eq!(
            attempts, 3,
            "successful JoinZone must not count as a failed retry",
        );
    }

    #[test]
    fn join_retry_loop_counts_failures_and_honors_max_attempts() {
        let mut attempts = 0;
        let mut high_water = 0;

        let joined = record_join_attempt(
            Err("leader unavailable".to_string().into()),
            &mut attempts,
            Some(2),
            "root",
            &mut high_water,
        )
        .unwrap();
        assert!(!joined);
        assert_eq!(attempts, 1);

        let err = record_join_attempt(
            Err("leader still unavailable".to_string().into()),
            &mut attempts,
            Some(2),
            "root",
            &mut high_water,
        )
        .expect_err("second failed attempt should hit max_attempts");

        assert!(err.contains("after 2 attempts"));
        assert!(err.contains("leader still unavailable"));
    }

    /// A learner that is being fed never runs out of attempts.
    ///
    /// This is the regression guard for the cliff: a founder driven for a day
    /// had 7317 log entries, a joiner applies at ~200/s, and the 15-attempt
    /// budget expired mid-replay — so a busy founder could not be joined at
    /// all. The budget is for "nobody will ever accept me"; replication in
    /// progress is the opposite fact and must not spend it.
    ///
    /// `Some(2)` with far more than two advancing rounds is the whole point: the
    /// old code failed on round two regardless of progress.
    #[test]
    fn an_advancing_learner_never_spends_a_retry() {
        let mut attempts = 0;
        let mut high_water = 0;

        for applied in [500, 1000, 2058, 3000, 4618] {
            let joined = record_join_attempt(
                catching_up(applied, 7317),
                &mut attempts,
                Some(2),
                "sharedzone",
                &mut high_water,
            )
            .expect("an advancing learner must not be failed");
            assert!(!joined, "still catching up, so not joined yet");
        }

        assert_eq!(
            attempts, 0,
            "every round advanced, so none should have been charged",
        );
        assert_eq!(high_water, 4618, "the high-water mark follows the leader");
    }

    /// A learner that has STOPPED advancing still fails loud, and says so.
    ///
    /// The other half: without this, "do not spend a retry while catching up"
    /// would turn a genuinely stuck joiner into an infinite wait. The message
    /// has to carry the indices, because the old one blamed "leader unreachable
    /// or quorum lost" for a leader that was reachable the whole time.
    #[test]
    fn a_stalled_learner_fails_loud_with_its_position() {
        let mut attempts = 0;
        let mut high_water = 0;

        // One advancing round to establish the mark, then the same position twice.
        record_join_attempt(
            catching_up(2058, 7317),
            &mut attempts,
            Some(2),
            "sharedzone",
            &mut high_water,
        )
        .expect("advancing round");
        assert_eq!(attempts, 0);

        record_join_attempt(
            catching_up(2058, 7317),
            &mut attempts,
            Some(2),
            "sharedzone",
            &mut high_water,
        )
        .expect("first stalled round is charged but not yet fatal");
        assert_eq!(attempts, 1, "no progress, so this one is charged");

        let err = record_join_attempt(
            catching_up(2058, 7317),
            &mut attempts,
            Some(2),
            "sharedzone",
            &mut high_water,
        )
        .expect_err("a stalled learner must eventually fail");

        assert!(
            err.contains("STALLED") && err.contains("2058") && err.contains("7317"),
            "the error must name the stall and the position, got: {err}"
        );
        assert!(
            !err.contains("unreachable"),
            "the leader IS reachable here; blaming reachability is what sent the              last investigation the wrong way: {err}"
        );
    }

    // Phase G (2026-07-05): `BootstrapMode` + `validate_bootstrap_mode`
    // deleted along with their unit tests.  Boot decision-making moved
    // wholesale to `nexus_raft::bootstrap::plan_boot_action`, which has
    // its own comprehensive matrix tests in `rust/raft/src/bootstrap.rs`
    // (17 unit tests) plus integration tests
    // (`test_unified_bringup.rs`, `test_identity_zone_mirror.rs`).

    // ── dispatch_to_peer_addrs behavioral pins ──────────────────────────
    //
    // The kernel-side syscall sites (route.via_federation_X /
    // supplement_X) reach federation peers through
    // `RaftDistributedCoordinator::peer_*` which delegates the
    // iteration to `dispatch_to_peer_addrs`.  Three silent-failure
    // paths and the first-hit-wins iteration semantics together form
    // the contract every cross-node read / write / stat / unlink /
    // mkdir / rename / setattr depends on — pinning them here without
    // standing up a full ZoneManager fixture keeps regressions cheap
    // to catch.

    use kernel::abc::object_store::BackendStat;
    use kernel::federation::grpc_ops::{FederationGrpcOps, FederationPeerResult};
    use parking_lot::Mutex;

    /// Programmable per-peer fake.  Each method either consults its
    /// canned reply map or panics — every test wires only the methods
    /// it exercises so an accidental call to an unrelated method
    /// trips an obvious failure.
    #[derive(Default)]
    struct FakeFederationGrpcOps {
        /// Recorded `(op, addr)` for every call — pins the iteration
        /// order without the test poking at internal state.
        calls: Mutex<Vec<(&'static str, String)>>,
        /// Per-addr canned reply for `read`.  Returned by value so
        /// the iteration can race-reload via the Mutex.
        reads: Mutex<std::collections::HashMap<String, FederationPeerResult<Vec<u8>>>>,
    }

    impl FakeFederationGrpcOps {
        fn record(&self, op: &'static str, addr: &str) {
            self.calls.lock().push((op, addr.to_string()));
        }
        fn set_read(&self, addr: &str, reply: FederationPeerResult<Vec<u8>>) {
            self.reads.lock().insert(addr.to_string(), reply);
        }
        fn calls(&self) -> Vec<(&'static str, String)> {
            self.calls.lock().clone()
        }
    }

    impl FederationGrpcOps for FakeFederationGrpcOps {
        fn read(&self, addr: &str, _path: &str, _offset: u64) -> FederationPeerResult<Vec<u8>> {
            self.record("read", addr);
            self.reads
                .lock()
                .remove(addr)
                .unwrap_or_else(|| Err(format!("no canned reply for {addr}")))
        }
        fn stat(&self, _addr: &str, _path: &str) -> FederationPeerResult<Option<BackendStat>> {
            unreachable!("stat not exercised by these pins");
        }
        fn list_dir(&self, _addr: &str, _path: &str) -> FederationPeerResult<Vec<(String, u8)>> {
            unreachable!("list_dir not exercised by these pins");
        }
        fn delete_file(&self, _addr: &str, _path: &str) -> FederationPeerResult<()> {
            unreachable!("delete_file not exercised by these pins");
        }
        fn rmdir(&self, _addr: &str, _path: &str, _recursive: bool) -> FederationPeerResult<()> {
            unreachable!("rmdir not exercised by these pins");
        }
        fn mkdir(
            &self,
            _addr: &str,
            _path: &str,
            _parents: bool,
            _exist_ok: bool,
        ) -> FederationPeerResult<()> {
            unreachable!("mkdir not exercised by these pins");
        }
        fn rename(
            &self,
            _addr: &str,
            _old_path: &str,
            _new_path: &str,
        ) -> FederationPeerResult<()> {
            unreachable!("rename not exercised by these pins");
        }
        fn setattr(
            &self,
            _addr: &str,
            _path: &str,
            _mime_type: Option<&str>,
            _content_id: Option<&str>,
            _modified_at_ms: Option<i64>,
            _created_at_ms: Option<i64>,
            _size: Option<u64>,
            _version: Option<u32>,
        ) -> FederationPeerResult<()> {
            unreachable!("setattr not exercised by these pins");
        }
    }

    fn fake_arc() -> (Arc<FakeFederationGrpcOps>, Arc<dyn FederationGrpcOps>) {
        let fake = Arc::new(FakeFederationGrpcOps::default());
        let dyn_arc: Arc<dyn FederationGrpcOps> = fake.clone();
        (fake, dyn_arc)
    }

    #[test]
    fn stream_delivery_kernel_to_raft_retries_are_scoped_to_the_writer() {
        use contracts::OperationContext;
        use kernel::kernel::conditional_content::ConditionalContentError::Failed;
        use kernel::kernel::convenience::KernelConvenience;
        use kernel::kernel::KernelError;
        let directory = tempfile::tempdir().unwrap();
        let manager = crate::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
        let zone = manager.create_zone("root").unwrap();
        assert!(zone.wait_for_leader(std::time::Duration::from_secs(10)));
        let kernel = Arc::new(kernel::kernel::Kernel::new());
        // Use real consensus, WAL materialization, routing and syscall dispatch.
        // There is one replica. The unused transport must not see a peer request.
        let (network, ops) = fake_arc();
        Arc::new(super::RaftDistributedCoordinator::new()).install_with_kernel(
            manager.clone(),
            manager.runtime_handle(),
            "127.0.0.1:0",
            &kernel,
            ops,
        );
        kernel
            .vfs_router_arc()
            .add_mount("/logs", "root", None, false);
        let path = "/logs/events";
        let mut a = OperationContext::new("user", "root", true, Some("a"), true);
        let b = OperationContext::new("user", "root", true, Some("b"), true);
        kernel
            .sys_setattr(
                path,
                &a,
                kernel::meta_store::DT_STREAM as i32,
                "",
                None,
                None,
                None,
                "wal",
                "root",
                false,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let service: &dyn KernelConvenience = kernel.as_ref();
        let append = |ctx: &OperationContext, data: &[u8]| {
            service.write_stream_once(path, ctx, data, b"same-request")
        };
        // A default store must refuse before any frame is published. Only
        // the isolated test store is explicitly admitted below.
        assert!(
            matches!(append(&a, b"one"), Err(Failed(KernelError::NotCommitted(reason)))
            if reason.contains("storage upgrade not allowed"))
        );
        assert_eq!(kernel.stream_tail(path).unwrap(), 0);
        manager.allow_storage_upgrade();
        assert_eq!(append(&a, b"one").unwrap(), 0);
        assert_eq!(append(&b, b"two").unwrap(), 1);
        a.request_id = "unrelated audit id".into();
        assert_eq!(append(&a, b"one").unwrap(), 0);
        assert!(matches!(
            append(&a, b"other"),
            Err(Failed(KernelError::NotCommitted(_)))
        ));
        assert_eq!(append(&b, b"two").unwrap(), 1);
        assert_eq!(kernel.stream_tail(path).unwrap(), 2);
        assert_eq!(kernel.stream_read_at(path, 0).unwrap().unwrap().0, b"one");
        assert_eq!(kernel.stream_read_at(path, 1).unwrap().unwrap().0, b"two");
        assert!(kernel.stream_read_at(path, 2).unwrap().is_none());
        // A retry can overlap the original proposal after a transport timeout.
        let ready = std::sync::Barrier::new(2);
        let submit = || {
            ready.wait();
            service
                .write_stream_once(path, &a, b"race", b"overlap")
                .unwrap()
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(submit);
            let second = scope.spawn(submit);
            assert_eq!(first.join().unwrap(), 2);
            assert_eq!(second.join().unwrap(), 2);
        });
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        assert_eq!(kernel.stream_read_at(path, 2).unwrap().unwrap().0, b"race");
        assert!(kernel.stream_read_at(path, 3).unwrap().is_none());
        // Two identities consume independently. The first lease is held
        // across all its streams, not one acquisition per frame.
        let resource = "/logs/consumer-a";
        let lease = kernel
            .claim_stream_consumer(resource, &a, 300)
            .unwrap()
            .unwrap();
        assert!(kernel
            .claim_stream_consumer(resource, &a, 300)
            .unwrap()
            .is_none());
        assert!(kernel.read_next(path, &b, &lease, 0).is_err());
        let other = kernel
            .claim_stream_consumer("/logs/consumer-b", &b, 300)
            .unwrap()
            .unwrap();
        let first = kernel.read_next(path, &a, &lease, 0).unwrap().unwrap();
        assert_eq!((first.offset(), first.data()), (0, b"one".as_slice()));
        let second = kernel.read_next(path, &b, &other, 0).unwrap().unwrap();
        assert_eq!(second.offset(), 0);
        second.commit().unwrap();
        assert_eq!(kernel.write(path, &b, b"later", 0).unwrap().size, 3);
        first.commit().unwrap();
        first.commit().unwrap();
        let stale = kernel.read_next(path, &a, &lease, 0).unwrap().unwrap();
        assert_eq!((stale.offset(), stale.data()), (1, b"two".as_slice()));
        assert!(kernel.sys_unlock(resource, "", true).unwrap());
        let replacement = kernel
            .claim_stream_consumer(resource, &a, 300)
            .unwrap()
            .unwrap();
        assert!(matches!(
            stale.commit(),
            Err(kernel::kernel::KernelError::NotCommitted(_))
        ));
        assert!(kernel.read_next(path, &a, &lease, 0).is_err());
        assert!(!lease.renew(&kernel, &a, 300).unwrap());
        let retry = kernel
            .read_next(path, &a, &replacement, 0)
            .unwrap()
            .unwrap();
        assert_eq!(retry.offset(), 1);
        retry.commit().unwrap();
        let b_again = kernel.read_next(path, &b, &other, 0).unwrap().unwrap();
        assert_eq!(b_again.offset(), 1);
        assert_eq!(
            kernel
                .read_next(path, &a, &replacement, 0)
                .unwrap()
                .unwrap()
                .offset(),
            2
        );
        // Revoking just the authority resource must fence both a pending
        // receipt and a heartbeat. The transcript stays readable throughout.
        struct DenySeat;
        impl kernel::PermissionProvider for DenySeat {
            fn check(
                &self,
                name: &str,
                _: Option<&kernel::vfs_router::RouteResult>,
                _: kernel::Permission,
                _: &OperationContext,
            ) -> Result<(), kernel::kernel::KernelError> {
                if name == "/logs/consumer-a" {
                    return Err(kernel::kernel::KernelError::PermissionDenied(
                        "seat revoked".into(),
                    ));
                }
                Ok(())
            }
        }
        let ordinary = OperationContext::new("user", "root", false, Some("a"), false);
        assert!(replacement.renew(&kernel, &ordinary, 300).unwrap());
        let pending = kernel
            .read_next(path, &ordinary, &replacement, 0)
            .unwrap()
            .unwrap();
        assert_eq!(pending.offset(), 2);
        kernel.set_permission_provider(Arc::new(Box::new(DenySeat)));
        assert!(matches!(
            kernel.claim_stream_consumer("/logs//consumer-a/", &ordinary, 300),
            Err(kernel::kernel::KernelError::PermissionDenied(_))
        ));
        assert!(matches!(
            replacement.renew(&kernel, &ordinary, 300),
            Err(kernel::kernel::KernelError::PermissionDenied(_))
        ));
        assert!(matches!(
            kernel.read_next(path, &ordinary, &replacement, 0),
            Err(kernel::kernel::KernelError::PermissionDenied(_))
        ));
        assert!(matches!(
            pending.commit(),
            Err(kernel::kernel::KernelError::PermissionDenied(_))
        ));
        // The privileged context can still reconcile the untouched position.
        assert_eq!(
            kernel
                .stream_consumer_position(path, &a, &replacement)
                .unwrap(),
            2
        );
        assert!(other.renew(&kernel, &b, 300).unwrap());
        assert!(other.release().unwrap());
        assert!(replacement.release().unwrap());
        assert!(network.calls.lock().is_empty());
    }

    /// Read op via the helper.  Threads the closure shape every
    /// per-syscall coordinator method uses (read returns Vec<u8> on
    /// hit, `op` wraps it in `Ok(Some(_))`).
    fn dispatch_read(
        client: &Arc<dyn FederationGrpcOps>,
        peers: &[String],
        self_addr: Option<&str>,
    ) -> Option<Vec<u8>> {
        dispatch_to_peer_addrs::<Vec<u8>, _>(
            client,
            "read",
            "sharedzone",
            "/p",
            peers,
            self_addr,
            |c, addr| c.read(addr, "/p", 0).map(Some),
        )
        .ok()
        .flatten()
    }

    #[test]
    fn dispatch_empty_zone_peers_returns_none_without_invoking_op() {
        let (fake, dyn_arc) = fake_arc();
        let out = dispatch_read(&dyn_arc, &[], None);
        assert!(out.is_none(), "empty peers must return None");
        assert!(
            fake.calls().is_empty(),
            "no op invocation expected when peers is empty"
        );
    }

    #[test]
    fn dispatch_all_peers_are_self_addr_skips_all_then_returns_none() {
        let (fake, dyn_arc) = fake_arc();
        let peers = vec!["100.64.0.21:2126".to_string()];
        let out = dispatch_read(&dyn_arc, &peers, Some("100.64.0.21:2126"));
        assert!(out.is_none(), "all-self peers must return None");
        assert!(
            fake.calls().is_empty(),
            "self-addr peer must be skipped without invoking op"
        );
    }

    #[test]
    fn dispatch_first_peer_hit_short_circuits_with_value() {
        let (fake, dyn_arc) = fake_arc();
        fake.set_read("a:2126", Ok(b"hit-a".to_vec()));
        fake.set_read("b:2126", Ok(b"hit-b".to_vec()));
        let peers = vec!["a:2126".to_string(), "b:2126".to_string()];
        let out = dispatch_read(&dyn_arc, &peers, None);
        assert_eq!(out.as_deref(), Some(&b"hit-a"[..]));
        // Only the first peer was invoked — the second was never
        // touched because the loop short-circuited.
        let calls = fake.calls();
        assert_eq!(calls, vec![("read", "a:2126".to_string())]);
    }

    #[test]
    fn dispatch_all_peers_err_iterates_all_then_returns_none() {
        let (fake, dyn_arc) = fake_arc();
        fake.set_read("a:2126", Err("unreachable".into()));
        fake.set_read("b:2126", Err("unreachable".into()));
        let peers = vec!["a:2126".to_string(), "b:2126".to_string()];
        let out = dispatch_read(&dyn_arc, &peers, None);
        assert!(out.is_none(), "all-error must yield None");
        // EVERY non-self peer must have been attempted before
        // giving up — partial iteration would mask a peer that
        // later recovers.
        let calls: Vec<String> = fake.calls().into_iter().map(|(_, a)| a).collect();
        assert_eq!(calls, vec!["a:2126", "b:2126"]);
    }

    #[test]
    fn dispatch_ok_none_continues_to_next_peer() {
        // `Ok(None)` semantically means "this peer answered the RPC
        // but reports no value" (e.g. stat in-band found=false).
        // The loop must KEEP TRYING the next peer rather than
        // treating Ok(None) as a hit — a stale voter that returns
        // None for a freshly-replicated key must not shadow the
        // SSOT-side voter that has the value.
        let (fake, dyn_arc) = fake_arc();
        let peers = vec!["a:2126".to_string(), "b:2126".to_string()];
        // Use a custom closure that returns Ok(None) for `a` and
        // Ok(Some(hit)) for `b`, so we can pin the "skip on None,
        // surface the next hit" semantics without relying on the
        // fake having to support per-peer Ok(None)/Ok(Some).
        let out = dispatch_to_peer_addrs::<Vec<u8>, _>(
            &dyn_arc,
            "read",
            "sharedzone",
            "/p",
            &peers,
            None,
            |_c, addr| {
                fake.record("probe", addr);
                if addr == "a:2126" {
                    Ok(None)
                } else {
                    Ok(Some(b"hit-b".to_vec()))
                }
            },
        );
        assert_eq!(out.unwrap().as_deref(), Some(&b"hit-b"[..]));
        let calls: Vec<String> = fake.calls().into_iter().map(|(_, a)| a).collect();
        assert_eq!(calls, vec!["a:2126", "b:2126"]);
    }

    #[test]
    fn stat_absence_requires_every_eligible_peer_to_answer() {
        let (_, client) = fake_arc();
        let peers = vec!["a".into(), "b".into()];
        for fail_first in [false, true] {
            let result = dispatch_to_peer_addrs::<(), _>(
                &client,
                "stat",
                "sharedzone",
                "/p",
                &peers,
                None,
                |_, addr| {
                    if fail_first && addr == "a" {
                        Err("offline".into())
                    } else {
                        Ok(None)
                    }
                },
            );
            if fail_first {
                assert!(result.is_err());
            } else {
                assert_eq!(result, Ok(None));
            }
        }
    }

    #[test]
    fn dispatch_mixed_err_then_ok_none_then_hit_surfaces_hit() {
        // Err -> next; Ok(None) -> next; Ok(Some) -> return.
        // Combined ordering pin: the loop must navigate all three
        // outcomes in sequence.
        let (fake, dyn_arc) = fake_arc();
        let peers = vec![
            "a:2126".to_string(),
            "b:2126".to_string(),
            "c:2126".to_string(),
        ];
        let out = dispatch_to_peer_addrs::<Vec<u8>, _>(
            &dyn_arc,
            "read",
            "sharedzone",
            "/p",
            &peers,
            None,
            |_c, addr| {
                fake.record("probe", addr);
                match addr {
                    "a:2126" => Err("rpc-down".into()),
                    "b:2126" => Ok(None),
                    "c:2126" => Ok(Some(b"hit-c".to_vec())),
                    _ => unreachable!(),
                }
            },
        );
        assert_eq!(out.unwrap().as_deref(), Some(&b"hit-c"[..]));
        let calls: Vec<String> = fake.calls().into_iter().map(|(_, a)| a).collect();
        assert_eq!(calls, vec!["a:2126", "b:2126", "c:2126"]);
    }

    #[test]
    fn dispatch_self_addr_filter_threads_through_to_non_self_voter() {
        // Two-voter zone with self_addr == peers[0]; the loop must
        // skip peers[0] silently and reach peers[1].  Pins the
        // self-filter integration with the iteration body.
        let (fake, dyn_arc) = fake_arc();
        fake.set_read("b:2126", Ok(b"hit-b".to_vec()));
        let peers = vec!["a:2126".to_string(), "b:2126".to_string()];
        let out = dispatch_read(&dyn_arc, &peers, Some("a:2126"));
        assert_eq!(out.as_deref(), Some(&b"hit-b"[..]));
        let calls: Vec<String> = fake.calls().into_iter().map(|(_, a)| a).collect();
        assert_eq!(
            calls,
            vec!["b:2126"],
            "self_addr peer 'a' must not be invoked"
        );
    }
}
