//! Multi-zone Raft registry — manages multiple independent Raft groups per process.
//!
//! Each zone is an independent Raft group with its own:
//! - sled database (at `{base_path}/{zone_id}/`)
//! - ZoneConsensus handle + ZoneConsensusDriver actor
//! - TransportLoop background task
//!
//! The registry is thread-safe (DashMap) and supports dynamic zone creation/removal.
//!
//! # Architecture
//!
//! ```text
//!   ZoneRaftRegistry
//!   ├── "zone-alpha" → ZoneEntry { ZoneConsensus, ZoneTasks }
//!   ├── "zone-beta"  → ZoneEntry { ZoneConsensus, ZoneTasks }
//!   └── ...
//! ```

use super::zone_persistence::ColdRead;
use crate::raft::zone_persistence::DeletionRecord;
use crate::raft::{
    FullStateMachine, RaftConfig, RaftStorage, ReplicationLog, ZoneConsensus, ZonePersistence,
};
use crate::transport::{
    NodeAddress, ReplicaOpen, SharedPeerMap, TlsConfig, TransportError, ZoneTasks, ZonesStopped,
};
use crate::zone_deletion_registry::{now_ms, DeletionEpochSource, ReplicaDeletion};
use dashmap::DashMap;
use lib::rt::block_on_via as bridge_block_on;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, RwLock,
};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Per-zone concurrent-op guard. Prevents concurrent `setup_zone` and
/// `remove_zone` calls for the same zone_id from interleaving their
/// disk-dir ops. Different zone_ids proceed in parallel.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ZoneOp {
    Creating,
    Removing,
    Retiring([u8; 16]),
}

pub(crate) enum ReplicaRemoval {
    /// This node drops its replica, and the zone's membership stays as it
    /// is. The other members go on counting this node, so the zone stays
    /// recorded as begun under its id, unless this node is the only member.
    Local,
    /// A replica a join began and no leader ever reached.
    Unadmitted,
    LegacyGlobal,
    Published(ReplicaDeletion),
}

/// What asks for a replica to come up.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupSource {
    /// This node founds, joins or reopens the zone.
    ThisNode,
    /// A peer's Raft message names a zone this node does not hold.
    RaftMessage,
    /// This node joins a zone whose store it lost, and the zone's leader has
    /// taken the node out of the zone's membership.
    Readmission(LeftAt),
}

/// What a zone's leader reported once it had taken this node out of the
/// zone's membership: the term the zone had reached, and the leader's id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeftAt {
    pub(crate) term: u64,
    pub(crate) leader: u64,
}

impl SetupSource {
    /// Whether the setup re-founds the zone: a process started with `--force`
    /// founds or joins it. A recorded deletion gives way to a re-found and to
    /// nothing else, so a peer's message and a reopened replica are judged by
    /// the record whatever the process was started with.
    fn refounds(self, origin: Setup) -> bool {
        self == Self::ThisNode
            && matches!(origin, Setup::Create(_))
            && deleted_zone_recreate_forced()
    }

    /// What a replica that begins by this setup holds before the zone's
    /// leader reaches it.
    ///
    /// A node the leader took out of a zone may have voted there, under its
    /// id, in any term the zone had reached by then, and it holds no record
    /// of those votes. A candidate of such a term may still count the id
    /// among its voters. So the replica starts in the term the leader
    /// reported, with its vote of that term given to that leader, and
    /// grants none in a term it may have voted in. In a later term the
    /// members that committed the removal vote only for a candidate whose
    /// log holds it, and no candidate the lost replica voted for does.
    fn found(self, history: &RaftStorage) -> Result<(), TransportError> {
        let Self::Readmission(left) = self else {
            return Ok(());
        };
        let promise = raft::eraftpb::HardState {
            term: left.term,
            vote: left.leader,
            ..Default::default()
        };
        history
            .write(super::LogWrite::hard_state(&promise))
            .map_err(|error| {
                TransportError::Connection(format!(
                    "cannot record the term at which this node left the zone: {error}"
                ))
            })
    }
}

/// Why a setup produced no replica.
#[derive(Debug)]
pub(crate) enum SetupError {
    /// This node declines to hold the zone. Nothing was opened or written.
    Refused(String),
    /// The replica could not be opened.
    Failed(TransportError),
}

impl From<TransportError> for SetupError {
    fn from(error: TransportError) -> Self {
        Self::Failed(error)
    }
}

impl From<SetupError> for TransportError {
    fn from(error: SetupError) -> Self {
        match error {
            SetupError::Refused(refusal) => TransportError::Connection(refusal),
            SetupError::Failed(error) => error,
        }
    }
}

const AUTO_JOIN_REMOVAL_SUPPRESSION: Duration = Duration::from_secs(60);

/// Whether this process re-founds zones the registry records as deleted
/// (`nexusd-cluster --force`).
pub(crate) fn deleted_zone_recreate_forced() -> bool {
    std::env::var_os(contracts::env::FORCE_DELETED_ZONE_RECREATE).is_some()
}

fn begun_record_error(error: std::io::Error) -> TransportError {
    TransportError::Connection(format!(
        "record of the zones begun under this node id: {error}"
    ))
}

/// How long resuming a persisted zone waits for its state machine to apply
/// what its log already says is committed.
///
/// Opening a zone from disk is not the same as the zone being READY: raft-rs
/// re-emits the committed-but-unapplied tail on the first ready, and until the
/// state machine has chewed through it, reads see a partial zone. Boot used to
/// hide this — every zone opened long before any request arrived — but a zone
/// that materializes ON a request has no such grace, and would answer that
/// very request out of an empty state machine.
///
/// How long apply may make NO progress before the wait gives up.
///
/// A STALL budget, deliberately not a total one. This used to be a flat
/// 10-second cap on the whole wait, justified by "the wait is local work, so it
/// is short in practice" — but the work is proportional to the log, which has
/// no bound. A founder driven for one day reached 7317 entries, a joiner
/// applies at roughly 200/s, and 36 seconds of healthy replay was reported as a
/// failure. Worse, the old cap then RETURNED, so the caller went on to read a
/// state machine it had just been told was half-applied.
///
/// Measuring stall instead of total separates the two things a caller actually
/// wants to tell apart: a wedged apply loop (no progress at all — still caught
/// in ten seconds) and a long replay (progress every tick — allowed to finish,
/// however long the log is).
pub(crate) const RESUME_STALL_BUDGET: Duration = Duration::from_secs(10);

/// Block until `consensus` has applied everything its log says is committed.
///
/// Returns `true` when it caught up, `false` when apply STALLED for
/// `stall_budget` with work still outstanding. A `false` return means the state
/// machine is knowingly behind its own log, so a caller that is about to read
/// the zone must treat it as a failure rather than a hint — that is the whole
/// reason this reports rather than just warning.
///
/// Shared by zone resume and by federation mount replay: both need the same
/// "this zone's state machine is caught up with its own log" guarantee before
/// they read it, and neither can get it from `applied_index` alone at a single
/// instant.
pub(crate) fn wait_until_caught_up(
    consensus: &ZoneConsensus<FullStateMachine>,
    zone_id: &str,
    stall_budget: Duration,
) -> bool {
    let began = Instant::now();
    let mut high_water = consensus.applied_index();
    let mut last_progress = Instant::now();
    loop {
        let commit = consensus.commit_index();
        let applied = consensus.applied_index();
        if applied >= commit {
            return true;
        }
        if applied > high_water {
            // Progress resets the budget: a replay that is moving is healthy
            // however many entries remain.
            high_water = applied;
            last_progress = Instant::now();
        } else if last_progress.elapsed() >= stall_budget {
            tracing::warn!(
                zone = %zone_id,
                commit_index = commit,
                applied_index = applied,
                waited_ms = began.elapsed().as_millis() as u64,
                "zone apply STALLED for {stall_budget:?} with {} entries outstanding; reads \
                 would observe partial state. Investigate the driver loop / state-machine \
                 apply backpressure for this zone.",
                commit.saturating_sub(applied),
            );
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Which hosted zones this process is allowed to materialize.
///
/// The daemon uses [`ZoneLoadPolicy::OnDemandAfterDeletions`]: any zone on
/// disk becomes resident the first time something asks for it, from the
/// moment the daemon has read which zones were deleted while it was stopped.
/// Its Raft port takes peers' messages before boot reads that record, and a
/// replica opened in between would be judged without it. Offline tooling (e.g.
/// `nexusd-cluster auth mint`, which only needs the SOLO `root` zone's
/// credential store) uses [`ZoneLoadPolicy::Only`]: opening a FEDERATED zone
/// offline would spin up its raft group as a lone node with no reachable
/// peers, which then campaigns and mutates that zone's persisted `HardState`
/// (term/vote) — corrupting a zone the offline process has no business
/// driving, so the real daemon resumes diverged.
///
/// `Only` is enforced at every lookup rather than only at boot, so an offline
/// tool cannot reach a federated zone through some later call path either.
#[derive(Debug, Clone)]
pub enum ZoneLoadPolicy {
    /// Materialize any hosted zone on first access.
    OnDemand,
    /// [`Self::OnDemand`] from [`ZoneRaftRegistry::deletions_read`] on. Until
    /// that call a lookup materializes the zones that can never be deleted
    /// ([`contracts::RESERVED_ZONE_IDS`], which hold the record of the
    /// others' deletions) and fails for every other zone that is not
    /// resident: its caller retries, as it does with a node still starting.
    OnDemandAfterDeletions,
    /// Materialize only these zone ids, ever; every other lookup reports the
    /// zone as absent.
    Only(Vec<String>),
}

impl ZoneLoadPolicy {
    /// A zone that can be deleted stays closed until the deletions are read.
    fn awaits_deletions(&self, zone_id: &str) -> bool {
        matches!(self, ZoneLoadPolicy::OnDemandAfterDeletions)
            && !contracts::RESERVED_ZONE_IDS.contains(&zone_id)
    }

    fn may_materialize(&self, zone_id: &str) -> bool {
        match self {
            ZoneLoadPolicy::OnDemand => true,
            ZoneLoadPolicy::OnDemandAfterDeletions => !self.awaits_deletions(zone_id),
            ZoneLoadPolicy::Only(ids) => ids.iter().any(|id| id == zone_id),
        }
    }
}

/// What a hosted zone needs to become resident.
struct Materialization {
    runtime: tokio::runtime::Handle,
    policy: ZoneLoadPolicy,
}

/// A single zone entry in the registry.
struct ZoneEntry {
    /// Application resources scoped to this resident instance. The registry releases
    /// them before destroying the group's files, including when the name is reused.
    resources: parking_lot::Mutex<
        std::collections::HashMap<std::any::TypeId, Arc<dyn std::any::Any + Send + Sync>>,
    >,
    /// ZoneConsensus handle (Clone + Send + Sync).
    node: ZoneConsensus<FullStateMachine>,
    /// Route book for this zone, derived by its driver from the applied
    /// member-address records plus inbound observations. Shared with its
    /// TransportLoop and forwarding context.
    peers: SharedPeerMap,
    /// This node's ID within the zone.
    node_id: u64,
    /// The transport loop and member-address registration running the zone;
    /// stopped and joined on removal and on shutdown.
    tasks: ZoneTasks,
    /// On-disk lifecycle owner. Committed (not armed) post-insert —
    /// Drop on process shutdown is a no-op; explicit `destroy()` during
    /// `remove_zone` deletes the dir.
    persistence: ZonePersistence,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NewZone {
    Plain,
    Identified,
    MountTarget,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Setup {
    Create(NewZone),
    Resume,
    Verify(
        super::mount_backup::BackupImage,
        super::mount_backup::BackupRole,
    ),
}

impl Setup {
    /// Found a new replica's history: a founder's first voter and entry, a
    /// managed zone's volume identity and the root zone's namespace root. A
    /// joining replica receives its history from the zone's leader.
    fn found(
        self,
        history: &RaftStorage,
        config: &RaftConfig,
        zone_id: &str,
    ) -> Result<(), TransportError> {
        use super::{MembershipPolicy, VolumeIdentity};
        if config.skip_bootstrap {
            return Ok(());
        }
        let identity = || *uuid::Uuid::now_v7().as_bytes();
        let volume = match (config.membership_policy, self) {
            (MembershipPolicy::Managed, Self::Create(NewZone::Identified)) => {
                Some(VolumeIdentity::Identified(identity()))
            }
            (MembershipPolicy::Managed, Self::Create(NewZone::MountTarget)) => {
                Some(VolumeIdentity::MountTarget(identity()))
            }
            _ => None,
        };
        let namespace_root = (zone_id == contracts::ROOT_ZONE_ID).then(|| {
            let path = contracts::VFS_ROOT;
            (
                path.to_owned(),
                crate::zone_manager::encode_file_metadata(
                    path,
                    crate::zone_manager::DT_DIR,
                    zone_id,
                    "",
                ),
            )
        });
        history
            .bootstrap_empty_store(config.id, volume, namespace_root)
            .map_err(|e| TransportError::Connection(format!("cannot found volume: {e}")))
    }

    fn resident(
        self,
        entry: &ZoneEntry,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        if matches!(self, Self::Verify(..)) {
            return Err(TransportError::Connection(
                "original mount verification requires a stopped replica".into(),
            ));
        }
        Ok(entry.node.clone())
    }
}

/// A resident zone that has no leader.
pub struct LeaderlessZone {
    pub zone: String,
    /// The voters the zone's configuration names, this node included when it
    /// is one.
    pub voters: usize,
    /// This node is one of them.
    pub votes_here: bool,
}

/// Registry of multiple Raft zones running in a single process.
///
/// Thread-safe: all operations are safe to call from multiple threads concurrently.
pub struct ZoneRaftRegistry {
    /// zone_id → ZoneEntry — the zones whose runtime is MATERIALIZED: redb
    /// handles open, state machine in memory, transport loop running.
    ///
    /// A subset of [`Self::hosted`]. Membership here is a runtime fact, not a
    /// durable one: a zone is materialized on first access and stays until
    /// shutdown.
    zones: DashMap<String, ZoneEntry>,
    /// Set by shutdown before any subsequent zone publication can proceed.
    closed: AtomicBool,
    /// Setup holds a reader through publication; shutdown retains completion
    /// receivers so concurrent or cancelled waiters share the same drain.
    shutdown_tasks: RwLock<Vec<watch::Receiver<bool>>>,
    /// Every zone id this node HOSTS on disk, materialized or not.
    ///
    /// Disk stays the source of truth for "which zones does this node host?"
    /// (the etcd / CockroachDB / TiKV rule); this is its in-memory index,
    /// built once by [`Self::index_persisted_zones`] and maintained by the two
    /// places that create and destroy zone directories ([`Self::setup_zone`]
    /// and [`Self::remove_zone`]), which already serialize on `creating`.
    ///
    /// Splitting the catalog from the runtimes above is what decouples boot
    /// cost from zone count: enumerating 10k zone directories is one readdir,
    /// while opening 10k raft groups is 10k × (two redb opens + several
    /// fsyncs). A zone nobody has touched since the last restart is not doing
    /// anything that needs to be resident.
    hosted: dashmap::DashSet<String>,
    /// Base path for sled databases. Each zone gets `{base_path}/{zone_id}/`.
    base_path: PathBuf,
    storage_policy: ZoneStoragePolicy,
    /// Refused until the node's operator allows it; shared with every store.
    storage_upgrade: super::StorageUpgrade,
    /// Network replica ID. A fixed local root retains its own durable ID.
    node_id: u64,
    /// Shared TLS config — can be updated at runtime for plaintext→mTLS upgrade.
    /// All zones' client pools read from this on new connections.
    tls: lib::transport_primitives::SharedTlsConfig,
    /// This node's advertise address — carried in outbound StepMessage
    /// `sender_address` so peers learn `(self.node_id -> address)` on
    /// inbound contact.  Set once at boot via [`Self::set_self_address`];
    /// transport tasks read it when they spawn.  Empty disables
    /// advertisement.
    self_address: Arc<RwLock<String>>,
    /// Operator seed addresses — plain configuration handed to each managed
    /// zone's member-address self-registration as `Propose` targets.
    seeds: RwLock<Vec<NodeAddress>>,
    /// Optional identity directory.  When set, every zone the registry
    /// sets up records this node's role intent for it in `identity.json`
    /// via [`crate::identity::persist_zone_intent`], so a subsequent
    /// `data_dir` wipe can auto-rejoin without an operator sidecar.
    /// Empty (default) records nothing — matches test-harness and
    /// embedded-mode expectations.  Set once at boot via
    /// [`Self::set_identity_dir`].
    identity_dir: Arc<RwLock<Option<PathBuf>>>,
    /// The replicated deletion-epoch authority (R12), injected at boot via
    /// [`Self::set_deletion_epoch_source`] — the `set_identity_dir` pattern.
    /// `None` (tests, embedded, auth-off single node without a control
    /// store) degrades the boot resurrection check to the pre-existing
    /// tombstone + 60s-window behavior.
    deletion_epoch_source: RwLock<Option<Arc<dyn DeletionEpochSource>>>,
    /// Per-zone concurrent-op guard: tracks zone_ids currently undergoing
    /// setup or removal. Prevents two threads from concurrently opening
    /// the same RedbStore ("Database already open") and from racing a
    /// removal against a re-create. Not a global mutex, so different
    /// zone_ids proceed in parallel.
    creating: DashMap<String, ZoneOp>,
    /// Recently removed zone IDs. Transport-side auto-join consults this
    /// guard so stale Raft messages cannot resurrect a deleted dynamic zone.
    recently_removed: DashMap<String, Instant>,
    /// The zones begun under this node id, as the record beside the node id
    /// names them: read once, then replaced together with the record.
    begun: parking_lot::Mutex<Option<std::collections::BTreeSet<String>>>,
    /// Set at boot by [`Self::arm_materialization`] — what a hosted zone needs
    /// to become resident on first access. `None` (the default) means this
    /// registry never materializes anything on its own: an embedded or test
    /// registry only ever holds the zones it was explicitly given.
    materialization: RwLock<Option<Materialization>>,
    /// Fired once per zone, right after its runtime is published.
    ///
    /// The hook exists because "a zone became resident" is now an event that
    /// happens at any time, not a boot-time list to walk: everything that has
    /// to be wired per zone — the coordinator's DT_MOUNT apply observer and
    /// mount replay, the A2A stream-wakeup and retention-GC observers — rides
    /// the zone's own lifecycle instead of a sweep over all of them. That also
    /// closes a gap the sweep had: a zone that arrived AFTER boot (joined at
    /// runtime, or reached for the first time) was never wired at all.
    ///
    /// A list, because those subscribers live in different layers and each
    /// owns its own wiring.
    on_materialized: RwLock<Vec<ZoneMaterializedCb>>,
}

/// Callback fired when a zone's runtime becomes resident — see
/// [`ZoneRaftRegistry::add_on_materialized`].
///
/// Receives the zone id and the freshly-published handle, so a subscriber
/// never has to look the zone back up (which, mid-materialization, would be
/// the one lookup that could recurse).
pub type ZoneMaterializedCb =
    Arc<dyn Fn(&str, &ZoneConsensus<FullStateMachine>) + Send + Sync + 'static>;

#[derive(Clone, Copy)]
enum ZoneStoragePolicy {
    Managed,
    LocalRoot { node_id: u64 },
    RootOnly,
}

impl ZoneStoragePolicy {
    fn membership(self, zone_id: &str) -> Result<super::MembershipPolicy, TransportError> {
        if zone_id == contracts::ROOT_ZONE_ID {
            return Ok(match self {
                Self::Managed => super::MembershipPolicy::Managed,
                Self::LocalRoot { .. } | Self::RootOnly => super::MembershipPolicy::FixedLocal,
            });
        }
        if matches!(self, Self::RootOnly) {
            return Err(TransportError::Connection(
                "isolated root accepts its local root only".into(),
            ));
        }
        Ok(super::MembershipPolicy::Managed)
    }
}

impl ZoneRaftRegistry {
    /// Whole-cluster registries may discover groups through Raft ingress.
    /// A local-root runtime admits data zones explicitly through its owner.
    pub(crate) fn permits_automatic_zone_join(&self) -> bool {
        matches!(self.storage_policy, ZoneStoragePolicy::Managed)
    }

    /// Whether this registry keeps the record of the zones begun under its
    /// node id. A cluster node does: it asks a zone's leader for its own
    /// membership, and so can have the leader take it out of a zone whose
    /// store it lost. A local-root runtime is admitted to a data zone by its
    /// owner, which alone changes the zone's membership for it, so how the
    /// runtime returns after a loss is its owner's to arrange.
    fn records_begun_zones(&self) -> bool {
        matches!(self.storage_policy, ZoneStoragePolicy::Managed)
    }

    /// This process owns its root independently of replicated data zones.
    pub(crate) fn owns_local_root(&self) -> bool {
        matches!(
            self.storage_policy,
            ZoneStoragePolicy::LocalRoot { .. } | ZoneStoragePolicy::RootOnly
        )
    }

    /// Create a new empty registry.
    ///
    /// # Arguments
    /// * `base_path` — Base directory for zone sled databases.
    /// * `node_id` — This node's ID (used across all zones).
    pub fn new(base_path: PathBuf, node_id: u64) -> Self {
        Self::with_tls(base_path, node_id, None)
    }

    /// Let this node's stores leave the format the previous release reads.
    /// Until then every zone here keeps to that format, so the previous
    /// release can still open the node's data.
    pub fn allow_storage_upgrade(&self) {
        self.storage_upgrade.allow();
    }

    /// Whether this node's replica of `zone_id` may hold what the previous
    /// release cannot read. A replica not yet open here follows the node.
    pub(crate) fn storage_upgradable(&self, zone_id: &str) -> bool {
        self.storage_upgrade.is_allowed()
            || self
                .zones
                .get(zone_id)
                .is_some_and(|entry| entry.node.storage_upgradable())
    }

    pub(crate) fn isolated_root(base_path: PathBuf, node_id: u64) -> Self {
        let mut registry = Self::new(base_path, node_id);
        registry.storage_policy = ZoneStoragePolicy::RootOnly;
        registry
    }

    pub(crate) fn with_local_root(
        base_path: PathBuf,
        node_id: u64,
        root_node_id: u64,
        tls: lib::transport_primitives::SharedTlsConfig,
    ) -> Self {
        let mut registry = Self::with_shared_tls(base_path, node_id, tls);
        registry.storage_policy = ZoneStoragePolicy::LocalRoot {
            node_id: root_node_id,
        };
        registry
    }

    /// Create a new empty registry with TLS configuration.
    pub fn with_tls(base_path: PathBuf, node_id: u64, tls: Option<TlsConfig>) -> Self {
        Self::with_shared_tls(
            base_path,
            node_id,
            lib::transport_primitives::SharedTlsConfig::new(tls),
        )
    }

    pub(crate) fn with_shared_tls(
        base_path: PathBuf,
        node_id: u64,
        tls: lib::transport_primitives::SharedTlsConfig,
    ) -> Self {
        Self {
            zones: DashMap::new(),
            closed: AtomicBool::new(false),
            shutdown_tasks: RwLock::new(Vec::new()),
            hosted: dashmap::DashSet::new(),
            base_path,
            storage_policy: ZoneStoragePolicy::Managed,
            storage_upgrade: super::StorageUpgrade::refused(),
            node_id,
            tls,
            self_address: Arc::new(RwLock::new(String::new())),
            seeds: RwLock::new(Vec::new()),
            identity_dir: Arc::new(RwLock::new(None)),
            deletion_epoch_source: RwLock::new(None),
            creating: DashMap::new(),
            recently_removed: DashMap::new(),
            begun: parking_lot::Mutex::new(None),
            materialization: RwLock::new(None),
            on_materialized: RwLock::new(Vec::new()),
        }
    }

    fn is_auto_join_suppressed(&self, zone_id: &str) -> bool {
        let Some(removed_at) = self.recently_removed.get(zone_id) else {
            return false;
        };
        let expired = removed_at.elapsed() >= AUTO_JOIN_REMOVAL_SUPPRESSION;
        drop(removed_at);
        if expired {
            self.recently_removed.remove(zone_id);
            false
        } else {
            true
        }
    }

    /// Set this node's advertise address — see [`Self::self_address`].
    /// Idempotent; may be called multiple times if the operator
    /// updates the advertise address at runtime.
    pub fn set_self_address(&self, address: String) {
        *self.self_address.write().unwrap() = address;
    }

    /// Set the operator seed addresses — see [`Self::seeds`]. Zones set up
    /// afterwards register against them.
    pub fn set_seeds(&self, seeds: Vec<NodeAddress>) {
        *self.seeds.write().unwrap() = seeds;
    }

    /// The operator seed addresses (`--peers` / `identity.peers`), parsed
    /// with this node's TLS posture.
    pub fn seeds(&self) -> Vec<NodeAddress> {
        self.seeds.read().unwrap().clone()
    }

    /// Set the identity directory that zone setup records role intent in.
    /// Call before any zone is created; zones already set up keep what was
    /// recorded for them.
    pub fn set_identity_dir(&self, dir: PathBuf) {
        *self.identity_dir.write().unwrap() = Some(dir);
    }

    /// Inject the replicated deletion-epoch authority (R12). Call at boot,
    /// once the control zone is up; the registry consults it wherever it
    /// sets up, indexes or sweeps a zone, so a replica that missed a
    /// deprovision's peer fan-out destroys itself instead of resurrecting
    /// the deleted zone.
    pub fn set_deletion_epoch_source(&self, source: Arc<dyn DeletionEpochSource>) {
        *self.deletion_epoch_source.write().unwrap() = Some(source);
    }

    /// The replicated deletion epoch for `zone_id`, via the injected
    /// source. `None` = not deleted / no source / store unreachable —
    /// callers degrade to pre-R12 behavior.
    pub fn deletion_epoch(&self, zone_id: &str) -> Option<u64> {
        self.deletion_epoch_source
            .read()
            .unwrap()
            .clone()?
            .deletion_epoch(zone_id)
    }

    fn replica_deletion(&self, zone: &str) -> Option<ReplicaDeletion> {
        self.deletion_epoch_source
            .read()
            .unwrap()
            .clone()?
            .replica_deletion(zone)
    }

    /// Report an exact published retirement while its local replica is being removed.
    pub(crate) fn reports_retirement(
        &self,
        zone: &str,
        target: [u8; 16],
    ) -> Result<bool, TransportError> {
        if !self.hosts(zone) {
            return Ok(true);
        }
        match self.deletion_matches(zone, ReplicaDeletion::MountTarget(target)) {
            Err(error) => {
                // The removal owner may have closed the database or unlinked the
                // directory since the catalog lookup. Its match remains valid
                // until the catalog entry is gone and the owner releases the zone.
                let retiring = self
                    .creating
                    .get(zone)
                    .is_some_and(|op| *op == ZoneOp::Retiring(target));
                if retiring || !self.hosts(zone) {
                    Ok(true)
                } else {
                    Err(error)
                }
            }
            result => result,
        }
    }

    /// Compare a published deletion with the identity of this resident or stopped replica.
    pub fn deletion_matches(
        &self,
        zone: &str,
        decision: ReplicaDeletion,
    ) -> Result<bool, TransportError> {
        self.inspect_deletion(zone, decision, ColdRead::Inspect)
    }

    fn inspect_deletion(
        &self,
        zone: &str,
        decision: ReplicaDeletion,
        access: ColdRead,
    ) -> Result<bool, TransportError> {
        match decision {
            ReplicaDeletion::CreatedBefore(epoch) => {
                if epoch <= ZonePersistence::read_creation_epoch(&self.base_path, zone).unwrap_or(0)
                {
                    return Ok(false);
                }
                self.requires_mount_retirement(zone, access)
                    .map(|prepared| !prepared)
            }
            ReplicaDeletion::MountTarget(target) => {
                let local = if let Some(entry) = self.zones.get(zone) {
                    entry.node.local_mount_target()
                } else {
                    let group = ZonePersistence::open(&self.base_path, zone)
                        .map_err(|error| TransportError::Connection(error.to_string()))?;
                    super::mount_references::cold_target(&group.sm_path(), access)
                }
                .map_err(|error| TransportError::Connection(error.to_string()))?;
                local.map(|id| id == target).ok_or_else(|| {
                    TransportError::Connection(format!(
                        "replica '{zone}' has no confirmed mount target incarnation"
                    ))
                })
            }
        }
    }

    fn requires_mount_retirement(
        &self,
        zone: &str,
        access: ColdRead,
    ) -> Result<bool, TransportError> {
        if let Some(entry) = self.zones.get(zone) {
            return Ok(entry.node.mount_reference_reader_prepared());
        }
        let replica = ZonePersistence::open(&self.base_path, zone)
            .map_err(|error| TransportError::Connection(error.to_string()))?;
        RaftStorage::cold_mount_reader_required(&replica.raft_path(), access)
            .map_err(|error| TransportError::Connection(error.to_string()))
    }

    pub(crate) fn check_legacy_global_removal(&self, zone: &str) -> Result<(), TransportError> {
        if self.requires_mount_retirement(zone, ColdRead::Inspect)? {
            return Err(TransportError::Connection(format!(
                "zone '{zone}' requires a physical mount retirement decision"
            )));
        }
        Ok(())
    }

    /// A replica with unresolved identity must do no work under a published deletion.
    pub fn deletion_outranks_disk(&self, zone_id: &str) -> bool {
        self.replica_deletion(zone_id)
            .is_some_and(|decision| self.deletion_matches(zone_id, decision).unwrap_or(true))
    }

    /// Why this node brings up no replica of `zone_id` for this setup.
    ///
    /// A published deletion that outranks the disk refuses every setup except
    /// a re-found, and is the reason given wherever it applies. A Raft
    /// message is also refused while the zone was recently removed here: a
    /// sender keeps addressing a member for a while after the member dropped
    /// the zone.
    fn setup_refusal(&self, zone_id: &str, source: SetupSource, origin: Setup) -> Option<String> {
        if !source.refounds(origin) && self.deletion_outranks_disk(zone_id) {
            return Some(format!("zone '{zone_id}' has a recorded deletion"));
        }
        (source == SetupSource::RaftMessage && self.is_auto_join_suppressed(zone_id))
            .then(|| format!("zone '{zone_id}' was recently removed on this node"))
    }

    /// Why this node begins no replica of `zone_id` this way: by a founding
    /// (`founds`), or by a join that `source` asks for.
    ///
    /// Raft has one founding per zone id and counts on a member to keep what
    /// it acknowledged and whom it voted for. A node whose record names a
    /// zone it holds no store of has lost both for that zone, while the other
    /// members hold replicas of the history the id was founded with, and the
    /// zone's leader still counts the lost replica: its vote, and the log it
    /// acknowledged. So the node founds nothing under the id, and it begins a
    /// replica again only once the leader has taken it out of the zone's
    /// membership ([`SetupSource::Readmission`]).
    ///
    /// The node a home zone is named after founds it and never joins it: no
    /// leader could fill the replica, which would stand where the lost store
    /// stood. Every other node joins that zone, and founds nothing under an
    /// id that names another node.
    #[allow(clippy::result_large_err)]
    fn begin_refusal(
        &self,
        zone_id: &str,
        founds: bool,
        source: SetupSource,
    ) -> Result<Option<String>, TransportError> {
        if let Some(owner) = contracts::home_zone_owner(zone_id) {
            match (owner == self.node_id, founds) {
                (true, false) => {
                    return Ok(Some(format!(
                        "zone '{zone_id}' is this node's home zone, which it founds and does not \
                         join"
                    )))
                }
                (false, true) => {
                    return Ok(Some(format!(
                        "zone '{zone_id}' is the home zone of node {owner}, which founds it; \
                         every other node joins it"
                    )))
                }
                _ => {}
            }
        }
        if !self.lost_store(zone_id)? {
            return Ok(None);
        }
        Ok(match (founds, source) {
            (true, _) => Some(format!(
                "this node began '{zone_id}' under its node id and holds no store of it; a zone \
                 is founded once, so it is not founded again under this id. A node that starts \
                 over does so with an empty data directory, which gives it another id"
            )),
            (false, SetupSource::Readmission(_)) => None,
            (false, _) => Some(format!(
                "this node began '{zone_id}' under its node id and holds no store of it; it \
                 begins a replica again once the zone's leader has taken it out of the zone's \
                 membership, which a join of the zone asks for"
            )),
        })
    }

    /// Whether this node began a replica of `zone_id` under its node id and
    /// holds none: the store is lost, or the node removed its replica while
    /// the zone lives on.
    ///
    /// The root is each node's own and no other node holds a replica of it.
    /// A zone with a recorded deletion ended for every member, and the
    /// deletion decides what may begin under its id.
    #[allow(clippy::result_large_err)]
    pub(crate) fn lost_store(&self, zone_id: &str) -> Result<bool, TransportError> {
        if zone_id == contracts::ROOT_ZONE_ID
            || self.hosted.contains(zone_id)
            || self.replica_deletion(zone_id).is_some()
        {
            return Ok(false);
        }
        Ok(self.begun()?.contains(zone_id))
    }

    /// The zones whose store this node lost ([`Self::lost_store`]).
    #[allow(clippy::result_large_err)]
    pub(crate) fn lost_stores(&self) -> Result<Vec<String>, TransportError> {
        let begun: Vec<String> = self.begun()?.iter().cloned().collect();
        let mut lost = Vec::new();
        for zone in begun {
            if self.lost_store(&zone)? {
                lost.push(zone);
            }
        }
        Ok(lost)
    }

    /// The zones begun under this node id; none for a registry that keeps
    /// no record. A peer's message for a zone this node holds no replica of
    /// asks for it, so the record is read from disk once and answered from
    /// memory after that.
    #[allow(clippy::result_large_err)]
    fn begun(
        &self,
    ) -> Result<parking_lot::MappedMutexGuard<'_, std::collections::BTreeSet<String>>, TransportError>
    {
        let mut slot = self.begun.lock();
        let begun = match slot.take() {
            Some(begun) => begun,
            None if !self.records_begun_zones() => Default::default(),
            None => {
                crate::node_storage::begun_zones(&self.base_path).map_err(begun_record_error)?
            }
        };
        Ok(parking_lot::MutexGuard::map(slot, |slot| {
            slot.insert(begun)
        }))
    }

    /// Drop `zone_id` from the record of the zones begun under this node id.
    /// A record that cannot be replaced keeps the entry, and the node then
    /// begins nothing under the id: the removal goes on, and says so.
    fn forget_begun(&self, zone_id: &str) {
        if let Err(error) = self.update_begun(|begun| begun.remove(zone_id)) {
            tracing::error!(
                zone = %zone_id,
                %error,
                "the zone stays recorded as begun under this node id, so this node founds or \
                 joins nothing under the id until the record is replaced"
            );
        }
    }

    /// Apply `change` to the record of the zones begun under this node id, and
    /// replace the record when it says it changed something.
    #[allow(clippy::result_large_err)]
    fn update_begun(
        &self,
        change: impl FnOnce(&mut std::collections::BTreeSet<String>) -> bool,
    ) -> Result<(), TransportError> {
        if !self.records_begun_zones() {
            return Ok(());
        }
        let mut begun = self.begun()?;
        let mut replacement = begun.clone();
        if change(&mut replacement) {
            crate::node_storage::record_begun_zones(&self.base_path, &replacement)
                .map_err(begun_record_error)?;
            *begun = replacement;
        }
        Ok(())
    }

    /// Sweep catalogued replicas under the same per-zone ownership as setup and removal.
    pub fn purge_deleted_zones(&self, rt: &tokio::runtime::Handle) {
        let hosted: Vec<_> = self
            .hosted
            .iter()
            .map(|entry| entry.key().clone())
            .collect();
        for zone in hosted {
            let Some(decision) = self.replica_deletion(&zone) else {
                continue;
            };
            let removal = self.remove_zone_for(&zone, ReplicaRemoval::Published(decision));
            match bridge_block_on(rt, removal) {
                Ok(true) => tracing::error!(
                    %zone,
                    "catalogued zone predates a recorded deletion; retired the stale replica",
                ),
                Ok(false) => {}
                Err(error) => tracing::warn!(%zone, %error, "replica deletion pending"),
            }
        }
    }

    /// Current identity directory, if set.
    pub fn identity_dir(&self) -> Option<PathBuf> {
        self.identity_dir.read().unwrap().clone()
    }

    /// Allow this registry to materialize a hosted zone on first access.
    ///
    /// Call once at boot, with the runtime zones run on and the policy that
    /// says which zones this process may open at all. Until it is called
    /// (embedded and test registries), a lookup only ever finds an
    /// already-resident zone.
    pub fn arm_materialization(&self, runtime: tokio::runtime::Handle, policy: ZoneLoadPolicy) {
        *self.materialization.write().unwrap() = Some(Materialization { runtime, policy });
    }

    /// This process has read the recorded zone deletions: a registry armed
    /// with [`ZoneLoadPolicy::OnDemandAfterDeletions`] materializes every
    /// hosted zone on first access from here on.
    pub fn deletions_read(&self) {
        if let Some(m) = self.materialization.write().unwrap().as_mut() {
            if matches!(m.policy, ZoneLoadPolicy::OnDemandAfterDeletions) {
                m.policy = ZoneLoadPolicy::OnDemand;
            }
        }
    }

    /// Subscribe to per-zone materialization — see [`ZoneMaterializedCb`].
    ///
    /// Subscribers must be idempotent per zone: boot arms what is already
    /// resident and then subscribes, so a zone can legitimately be wired
    /// twice. (Both in-tree subscribers register KEYED apply observers, which
    /// replace rather than accumulate.)
    pub fn add_on_materialized(&self, cb: ZoneMaterializedCb) {
        self.on_materialized.write().unwrap().push(cb);
    }

    /// Get this node's advertise address (empty when unset).
    pub fn self_address(&self) -> String {
        self.self_address.read().unwrap().clone()
    }

    /// Get a snapshot of the current TLS config.
    pub fn tls_config(&self) -> Result<Option<TlsConfig>, String> {
        self.tls
            .snapshot()
            .config()
            .map(|tls| tls.cloned())
            .map_err(str::to_owned)
    }

    /// The credential source shared by outbound transports and the listener.
    pub fn shared_tls(&self) -> lib::transport_primitives::SharedTlsConfig {
        self.tls.clone()
    }

    /// Select the endpoint scheme; actual I/O validates the current installation.
    pub(crate) fn tls_enabled(&self) -> bool {
        self.tls.snapshot().uses_tls()
    }

    /// Replace the Node TLS identity outbound clients present. Pooled Raft
    /// clients see the change on their next use and reconnect with it.
    pub fn install_tls(&self, tls: TlsConfig) {
        self.tls
            .replace(lib::transport_primitives::TlsPolicy::Configured(tls));
    }

    /// Create a new zone with its own Raft group.
    ///
    /// Sync — `setup_zone` does only sync work (open redb, construct
    /// `ZoneConsensus`, `Handle::spawn` the transport loop, register in
    /// the DashMap). `Handle::spawn` is callable from any thread that
    /// has a runtime handle, regardless of whether the calling thread
    /// is itself running inside a tokio runtime, so this fn is safe
    /// from both `#[tokio::main]` async callers (e.g. `nexusd-cluster`)
    /// and bare-sync callers (e.g. cluster binary boot).
    ///
    /// The zone's only voter is this node, which leads it from construction
    /// ([`ZoneConsensus::new`]).
    ///
    /// # Arguments
    /// * `zone_id` — Unique zone identifier.
    /// * `runtime_handle` — Tokio runtime handle for spawning the transport loop.
    #[allow(clippy::result_large_err)]
    pub fn create_zone(
        &self,
        zone_id: &str,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        self.create_zone_with(zone_id, runtime_handle, NewZone::Plain)
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn create_zone_with(
        &self,
        zone_id: &str,
        runtime_handle: &tokio::runtime::Handle,
        origin: NewZone,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        let config = RaftConfig {
            id: self.node_id_for_zone(zone_id),
            ..Default::default()
        };

        // Founder authors the zone as a voter.
        Ok(self.setup_zone(
            zone_id,
            config,
            runtime_handle,
            crate::identity::IdentityZoneRole::Voter,
            Setup::Create(origin),
            SetupSource::ThisNode,
        )?)
    }

    /// Join an existing zone as a Voter or Learner.
    ///
    /// Unlike `create_zone`, this does NOT bootstrap ConfState. The
    /// leader's snapshot will bring the correct voter set after
    /// ConfChange commit.
    ///
    /// `learner` is informational here — the actual Voter/Learner classification is
    /// determined by the ConfChange the leader proposes (AddNode vs AddLearnerNode)
    /// for the JoinZone request carrying the same flag
    /// (`distributed_coordinator::join_zone_via_peers`).
    #[allow(clippy::result_large_err)]
    pub fn join_zone(
        &self,
        zone_id: &str,
        learner: bool,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        Ok(self.join_zone_as(zone_id, learner, runtime_handle, SetupSource::ThisNode)?)
    }

    /// Join a zone that a peer's Raft message names and this node does not
    /// hold.
    #[allow(clippy::result_large_err)]
    pub(crate) fn join_zone_from_ingress(
        &self,
        zone_id: &str,
        learner: bool,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, SetupError> {
        // A sender repeats its messages: one for a zone this node refuses is
        // answered here, ahead of the wait for the zone's slot.
        let source = SetupSource::RaftMessage;
        let origin = Setup::Create(NewZone::Plain);
        let mut refusal = self.setup_refusal(zone_id, source, origin);
        if refusal.is_none() && !self.hosted.contains(zone_id) {
            refusal = self.begin_refusal(zone_id, false, source)?;
        }
        if let Some(refusal) = refusal {
            return Err(SetupError::Refused(refusal));
        }
        self.join_zone_as(zone_id, learner, runtime_handle, source)
    }

    /// Join a zone whose store this node lost. `left` is the answer of the
    /// zone's leader once it had taken this node out of the zone's
    /// membership.
    #[allow(clippy::result_large_err)]
    pub(crate) fn rejoin_zone(
        &self,
        zone_id: &str,
        learner: bool,
        left: LeftAt,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        let source = SetupSource::Readmission(left);
        Ok(self.join_zone_as(zone_id, learner, runtime_handle, source)?)
    }

    #[allow(clippy::result_large_err)]
    fn join_zone_as(
        &self,
        zone_id: &str,
        learner: bool,
        runtime_handle: &tokio::runtime::Handle,
        source: SetupSource,
    ) -> Result<ZoneConsensus<FullStateMachine>, SetupError> {
        self.storage_policy
            .membership(zone_id)?
            .require_managed()
            .map_err(|error| TransportError::Connection(error.to_string()))?;
        // Per raft contract: joining nodes start uninitialized (empty ConfState).
        // The leader will send a snapshot with the correct voter set after
        // the ConfChange(AddNode/AddLearnerNode) is committed.
        let config = RaftConfig {
            id: self.node_id,
            skip_bootstrap: true,
            ..Default::default()
        };

        // `learner` is the caller's role INTENT: it's persisted as the
        // durable desired role (SSOT for rejoin), and the matching JoinZone
        // RPC carries the same flag so the leader's learner-then-promote
        // reaches the intended role. The achieved role is ConfState-derived
        // at runtime and never persisted.
        let intended_role = if learner {
            crate::identity::IdentityZoneRole::Learner
        } else {
            crate::identity::IdentityZoneRole::Voter
        };
        self.setup_zone(
            zone_id,
            config,
            runtime_handle,
            intended_role,
            Setup::Create(NewZone::Plain),
            source,
        )
    }

    /// Open a previously-persisted zone from disk WITHOUT bootstrapping.
    ///
    /// Used by boot (eager set) and by on-demand materialization. Unlike
    /// `create_zone`, this uses `skip_bootstrap=true` so the ConfState
    /// restored from `RaftStorage::initial_state()` is the authority —
    /// no new voters are written.
    ///
    /// R15.e: replaces the old `step_message` auto-reopen-from-disk
    /// side-effect. Enumeration at startup runs before the gRPC server
    /// accepts traffic, so by the time a vote/append arrives the zone
    /// is already registered.
    #[allow(clippy::result_large_err)]
    pub fn open_persisted_zone(
        &self,
        zone_id: &str,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        Ok(self.resume_zone(zone_id, runtime_handle)?)
    }

    #[allow(clippy::result_large_err)]
    fn resume_zone(
        &self,
        zone_id: &str,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, SetupError> {
        let config = RaftConfig {
            id: self.node_id_for_zone(zone_id),
            skip_bootstrap: true,
            ..Default::default()
        };
        // Restart preserves the persisted role intent (SSOT) — don't re-guess.
        let intended_role = self.persisted_intent(zone_id);
        let node = self.setup_zone(
            zone_id,
            config,
            runtime_handle,
            intended_role,
            Setup::Resume,
            SetupSource::ThisNode,
        )?;
        // Deliberately not fatal here, and deliberately not re-logged: the wait
        // itself warns with the zone and both indices, and this path has no
        // error variant that could carry them (`TransportError` is tier-neutral,
        // so an apply-stall variant there would be a boundary leak). The caller
        // that actually READS the zone acts on the signal instead — see
        // `replay_mounts_for_zone`, where scanning a half-applied zone reports
        // "no mounts" for a zone that has them.
        let _caught_up = wait_until_caught_up(&node, zone_id, RESUME_STALL_BUDGET);
        Ok(node)
    }

    /// Resume the exact stopped target from a trusted backup cut using its existing voters.
    #[allow(clippy::result_large_err)]
    pub fn open_verified_mount_target(
        &self,
        zone_id: &str,
        backup: super::mount_backup::MountBackup,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<super::mount_backup::VerifiedMountTarget, TransportError> {
        let node = self.open_mount_backup(
            zone_id,
            super::mount_backup::BackupImage::Original(backup),
            super::mount_backup::BackupRole::Target,
            runtime_handle,
        )?;
        Ok(super::mount_backup::VerifiedMountTarget::new(
            node,
            backup.commitment(zone_id),
        ))
    }

    /// Resume the source voter from the same cut inspected by the custodian.
    #[allow(clippy::result_large_err)]
    pub fn open_verified_mount_parent(
        &self,
        source: super::mount_parent::VerifiedMountReplica,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<super::mount_backup::VerifiedMountParent, TransportError> {
        let zone = source.zone();
        let node = self.open_mount_backup(
            zone,
            super::mount_backup::BackupImage::Original(source.backup()),
            super::mount_backup::BackupRole::Parent,
            runtime_handle,
        )?;
        let handle =
            crate::zone_handle::ZoneHandle::new(node, runtime_handle.clone(), zone.to_owned());
        Ok(super::mount_backup::VerifiedMountParent::new(
            source, handle,
        ))
    }

    #[allow(clippy::result_large_err)]
    pub(in crate::raft) fn open_mount_backup(
        &self,
        zone_id: &str,
        backup: super::mount_backup::BackupImage,
        role: super::mount_backup::BackupRole,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<ZoneConsensus<FullStateMachine>, TransportError> {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone_id)
            .map_err(|e| TransportError::Connection(e.to_string()))?;
        let config = RaftConfig {
            id: self.node_id_for_zone(zone_id),
            skip_bootstrap: true,
            ..Default::default()
        };
        Ok(self.setup_zone(
            zone_id,
            config,
            runtime_handle,
            self.persisted_intent(zone_id),
            Setup::Verify(backup, role),
            SetupSource::ThisNode,
        )?)
    }

    /// The DURABLE role intent persisted for `zone_id` in `identity.json`,
    /// or Voter if none is recorded.  Used by the restart path so a resumed
    /// zone keeps its declared role rather than re-deriving one.
    fn persisted_intent(&self, zone_id: &str) -> crate::identity::IdentityZoneRole {
        self.identity_dir()
            .and_then(|dir| crate::identity::load(&dir).ok())
            .and_then(|id| {
                id.zones
                    .into_iter()
                    .find(|z| z.zone_id == zone_id)
                    .map(|z| z.as_role)
            })
            .unwrap_or_default()
    }

    /// Enumerate `base_path/*/raft/` into the catalog, materializing nothing.
    ///
    /// Called once at boot, before the gRPC server accepts RPCs, so that by
    /// the time a vote / append / VFS call arrives this node already KNOWS
    /// which zones it hosts — it just has not opened them yet. Local storage
    /// stays the source of truth for "which groups does this node host?" (the
    /// etcd / CockroachDB / TiKV pattern); this reads that truth into
    /// [`Self::hosted`] so every later lookup is an in-memory hit.
    ///
    /// The R15.e invariant — a persisted zone must never be invisible to a
    /// request — is upheld more strongly than by the old open-everything boot:
    /// an unknown zone id used to mean "not on this node" only because boot had
    /// already opened every directory, whereas now [`Self::get_node`]
    /// materializes anything in the catalog on demand. What boot no longer does
    /// is pay for zones nobody asks about: 10k persisted zones cost one readdir
    /// instead of 10k raft-group openings.
    ///
    /// Finishes any interrupted removal it finds (a tombstoned dir from a crash
    /// mid-`remove_zone`), which is where that cleanup has always happened, and
    /// removes the staged history of any stopped creation. It runs before this
    /// registry creates a zone.
    ///
    /// Idempotent. Returns the number of hosted zones now indexed.
    #[allow(clippy::result_large_err)]
    pub fn index_persisted_zones(&self) -> Result<usize, TransportError> {
        if !self.base_path.exists() {
            return Ok(0);
        }
        let entries = std::fs::read_dir(&self.base_path).map_err(|e| {
            TransportError::Connection(format!(
                "Failed to read base_path {}: {}",
                self.base_path.display(),
                e
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                TransportError::Connection(format!("Failed to read dir entry: {}", e))
            })?;
            // Only consider directories: each zone lives under its own
            // `{base_path}/{zone_id}/` subdir.
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            if crate::node_storage::is_host_entry(&self.base_path, &entry.file_name())
                .map_err(|e| TransportError::Connection(e.to_string()))?
            {
                continue;
            }
            let zone_id = entry.file_name().to_string_lossy().into_owned();
            if let Err(error) = ZonePersistence::discard_staged_history(&entry.path()) {
                tracing::warn!(
                    zone = %zone_id,
                    %error,
                    "Failed to remove a stopped creation's staged history at startup",
                );
            }
            if ZonePersistence::looks_like_zone_dir(&entry.path()) {
                self.storage_policy.membership(&zone_id)?;
            }
            if self.index_persisted_zone_if_present(&zone_id)? {
                self.hosted.insert(zone_id);
            }
        }
        // Every replica found here was begun under this node id: by a release
        // that kept no record, or by a process that stopped before it wrote one.
        self.update_begun(|begun| {
            let recorded = begun.len();
            begun.extend(
                self.hosted
                    .iter()
                    .map(|zone| zone.key().clone())
                    .filter(|zone| zone != contracts::ROOT_ZONE_ID),
            );
            begun.len() > recorded
        })?;
        tracing::info!(
            hosted_zones = self.hosted.len(),
            base_path = %self.base_path.display(),
            "Indexed persisted zones (materialized on first access)",
        );
        Ok(self.hosted.len())
    }

    /// Is `zone_id` present + resumable on disk? Finishes an interrupted
    /// removal (tombstone) rather than resurrecting a zombie zone that would
    /// send raft messages to peers who — correctly — return NotFound.
    /// Keep cataloguing and physical retirement separate. The deletion sweep
    /// serializes removal with creation and checks the selected replica.
    fn index_persisted_zone_if_present(&self, zone_id: &str) -> Result<bool, TransportError> {
        if ZonePersistence::has_tombstone(&self.base_path, zone_id) {
            match ZonePersistence::cleanup_tombstoned(&self.base_path, zone_id) {
                Ok(()) => {
                    tracing::info!(zone = %zone_id, "Cleaned up tombstoned zone dir at startup")
                }
                Err(e) => tracing::warn!(
                    zone = %zone_id,
                    error = %e,
                    "Failed to clean up tombstoned zone dir at startup",
                ),
            }
            return Ok(false);
        }
        let path = self.base_path.join(zone_id);
        ZonePersistence::has_replica_record(&path).map_err(|error| {
            TransportError::Connection(format!(
                "cannot inspect replica {}: {error}",
                path.display()
            ))
        })
    }

    /// Materialize the named zones NOW, if they are present on disk.
    ///
    /// Everything else waits for its first access. Boot uses this for the zones
    /// that must be resident before the daemon can serve anything at all — the
    /// root zone, whose DT_MOUNT entries define the federation namespace, and
    /// the credential zone that authenticates the very requests that would
    /// otherwise trigger materialization. Returns the number actually opened.
    #[allow(clippy::result_large_err)]
    pub fn materialize_now(
        &self,
        zone_ids: &[String],
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<usize, TransportError> {
        let mut count: usize = 0;
        for zone_id in zone_ids {
            if !self.index_persisted_zone_if_present(zone_id)? {
                continue;
            }
            self.hosted.insert(zone_id.clone());
            if self.deletion_outranks_disk(zone_id) {
                continue;
            }
            self.open_persisted_zone(zone_id, runtime_handle)?;
            count += 1;
        }
        Ok(count)
    }

    /// Open both stores, recover the committed state and publish the zone.
    /// The spawned transport loop drives elections and subsequent replication.
    #[allow(clippy::result_large_err)]
    fn setup_zone(
        &self,
        zone_id: &str,
        mut config: RaftConfig,
        runtime_handle: &tokio::runtime::Handle,
        // This node's DURABLE role intent for the zone (voter/learner as
        // declared at join). Persisted here as the SSOT for "what role do I
        // want"; the achieved role is ConfState-derived and never
        // persisted. See `identity::persist_zone_intent`.
        intended_role: crate::identity::IdentityZoneRole,
        origin: Setup,
        source: SetupSource,
    ) -> Result<ZoneConsensus<FullStateMachine>, SetupError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TransportError::Connection("zone registry is shut down".into()).into());
        }
        let node_id = config.id;
        let membership_policy = self.storage_policy.membership(zone_id)?;
        if membership_policy == super::MembershipPolicy::FixedLocal {
            config.membership_policy = membership_policy;
        }
        // Fast path: zone already exists — no work needed.
        if let Some(entry) = self.zones.get(zone_id) {
            return Ok(origin.resident(&entry)?);
        }

        // Per-zone concurrent-op guard using DashMap::entry for atomic
        // check-and-insert. Prevents (a) two threads concurrently opening the
        // same RedbStore ("Database already open") and (b) a fresh setup
        // racing an in-progress remove on the same zone_id. Different
        // zone_ids proceed in parallel — no global mutex.
        let setup_wait_started = std::time::Instant::now();
        loop {
            use dashmap::mapref::entry::Entry;
            match self.creating.entry(zone_id.to_string()) {
                Entry::Occupied(_occupied) => {
                    drop(_occupied);
                    // Another setup is in progress, or a remove is tearing the
                    // zone down. Dynamic zone creation can race with the
                    // transport auto-join path on followers, so wait for the
                    // first setup to publish the handle before treating it as
                    // an actual conflict.
                    if let Some(entry) = self.zones.get(zone_id) {
                        return Ok(origin.resident(&entry)?);
                    }
                    if setup_wait_started.elapsed() >= std::time::Duration::from_secs(3) {
                        return self
                            .zones
                            .get(zone_id)
                            .as_deref()
                            .map(|entry| origin.resident(entry))
                            .unwrap_or_else(|| {
                                Err(TransportError::Connection(format!(
                                    "Zone '{}' concurrent op in progress",
                                    zone_id,
                                )))
                            })
                            .map_err(SetupError::from);
                    }
                    // sync sleep — `setup_zone` is now sync (no campaign
                    // dependency means no `.await`). Contention is rare
                    // (only when concurrent `setup_zone` calls collide on
                    // the same zone_id) and capped at 3s, so a worker
                    // thread blocking here is acceptable.
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Entry::Vacant(v) => {
                    v.insert(ZoneOp::Creating);
                    break;
                }
            }
        }

        // Release the guard on any exit path (success or failure).
        struct CreatingGuard<'a> {
            creating: &'a DashMap<String, ZoneOp>,
            zone_id: String,
        }
        impl<'a> Drop for CreatingGuard<'a> {
            fn drop(&mut self) {
                self.creating.remove(&self.zone_id);
            }
        }
        let _guard = CreatingGuard {
            creating: &self.creating,
            zone_id: zone_id.to_string(),
        };

        // Re-check: zone may have been created between the fast-path check
        // and acquiring the per-zone guard.
        if let Some(entry) = self.zones.get(zone_id) {
            return Ok(origin.resident(&entry)?);
        }

        // Admission is decided here, where setup and removal of one zone are
        // serialized: every replica this registry holds comes up through this
        // point, and a call that waited for a removal sees what the removal
        // left.
        if let Some(refusal) = self.setup_refusal(zone_id, source, origin) {
            return Err(SetupError::Refused(refusal));
        }
        let refounds = source.refounds(origin);
        // A replica begins here when the node holds none of the zone: by a
        // founding, or by a join, which leaves the history to the zone's leader.
        let begins = matches!(origin, Setup::Create(_)) && !self.hosted.contains(zone_id);
        if begins {
            let founds = !config.skip_bootstrap;
            if let Some(refusal) = self.begin_refusal(zone_id, founds, source)? {
                return Err(SetupError::Refused(refusal));
            }
        }

        let publication = self.shutdown_tasks.read().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(TransportError::Connection("zone registry is shut down".into()).into());
        }

        // Open the zone dir via ZonePersistence. Existing dir →
        // `open()` (not armed). Fresh zone → `create()` (armed; rolled back
        // on any `?` return between here and the DashMap insert). Tombstone
        // check is redundant in practice — `index_persisted_zones`
        // cleans these up at startup before setup_zone is called for them
        // — but the guard below means a crash mid-remove produces a clean
        // error on the next create attempt.
        if ZonePersistence::has_tombstone(&self.base_path, zone_id) {
            return Err(TransportError::Connection(format!(
                "Zone '{}' has a pending tombstone; cleanup before recreate",
                zone_id
            ))
            .into());
        }
        let zone_dir = self.base_path.join(zone_id);
        if let Setup::Verify(_, role) = origin {
            if role == super::mount_backup::BackupRole::Target {
                membership_policy
                    .require_managed()
                    .map_err(|e| TransportError::Connection(e.to_string()))?;
            }
        }
        let found = |history: &RaftStorage| {
            origin.found(history, &config, zone_id)?;
            source.found(history)
        };
        let mode = if begins {
            ReplicaOpen::CreateIfVacant(&found)
        } else {
            ReplicaOpen::Existing
        };
        let is_fresh_zone = matches!(mode, ReplicaOpen::CreateIfVacant(_))
            && !zone_dir.try_exists().map_err(|error| {
                TransportError::Connection(format!(
                    "cannot inspect {}: {error}",
                    zone_dir.display()
                ))
            })?;
        let mut persistence = if !is_fresh_zone {
            ZonePersistence::open(&self.base_path, zone_id).map_err(|e| {
                TransportError::Connection(format!(
                    "Failed to open existing zone dir for '{}': {}",
                    zone_id, e
                ))
            })?
        } else {
            ZonePersistence::create(&self.base_path, zone_id).map_err(|e| {
                TransportError::Connection(format!(
                    "Failed to create zone dir for '{}': {}",
                    zone_id, e
                ))
            })?
        };
        let upgrade = self.storage_upgrade.clone();
        let (raft_storage, store, created) = match origin {
            Setup::Verify(backup, role) => {
                let (history, store) = backup
                    .open_stores(&persistence, zone_id, node_id, role)
                    .map_err(|e| TransportError::Connection(e.to_string()))?;
                (history.governed_by(upgrade), store, false)
            }
            _ => {
                let stores =
                    crate::transport::open_zone_stores(persistence.zone_path(), mode, upgrade)?;
                (stores.history, stores.machine, stores.created)
            }
        };
        // A history this call installed is dated: the epoch a recorded
        // deletion must exceed to outrank the replica. A re-found dates the
        // replica now, after every deletion recorded so far. Any other replica
        // is dated 0: this node can vouch for the records it has read and for
        // no others, so a deletion it reads later outranks the replica and the
        // sweep removes it. Best-effort: a missing marker reads as epoch 0.
        if created {
            let epoch = if refounds { now_ms() } else { 0 };
            if let Err(e) = persistence.write_creation_epoch(epoch) {
                tracing::warn!(
                    zone = %zone_id,
                    error = %e,
                    "Failed to write creation-epoch marker (the replica reads as epoch 0)",
                );
            }
        }

        let state_machine = FullStateMachine::new(&store).map_err(|e| {
            TransportError::Connection(format!("Failed to create state machine: {}", e))
        })?;
        // Create EC replication log (non-witness nodes only)
        let replication_log = if !config.is_witness {
            let log = ReplicationLog::new(&store, config.id).map_err(|e| {
                TransportError::Connection(format!("Failed to create ReplicationLog: {}", e))
            })?;
            Some(Arc::new(log))
        } else {
            None
        };

        // Create ZoneConsensus handle + driver
        let (mut handle, driver) =
            ZoneConsensus::new(config, raft_storage, state_machine, replication_log).map_err(
                |e| TransportError::Connection(format!("Failed to create ZoneConsensus: {}", e)),
            )?;

        // The record that this node began the zone under its id follows the
        // replica, and no step that rolls a new store back follows the record:
        // every one of them is above. A store whose record could not be
        // written is kept and catalogued, as it is when the process stops
        // between the two, and the next start completes the record from the
        // catalogue. Rolled back, it could leave a record of a zone this node
        // never held, which the node would then refuse to found. The zone is
        // catalogued ahead of its record: a recorded zone the catalogue lacks
        // reads as a lost store, at every moment.
        if begins && zone_id != contracts::ROOT_ZONE_ID {
            self.hosted.insert(zone_id.to_string());
            let recorded = self.update_begun(|begun| begun.insert(zone_id.to_owned()));
            if let Err(error) = recorded {
                persistence.commit();
                return Err(error.into());
            }
        }

        // Record the DURABLE role intent — the SSOT for "what role do I
        // want" that boot reads to reissue JoinZone after a data-dir wipe.
        // A home zone has none to record: which ones a node holds, and in
        // which role, follows from its node id and the control zone's members.
        let remembered = contracts::home_zone_owner(zone_id).is_none();
        if let Some(id_dir) = self.identity_dir().filter(|_| remembered) {
            match crate::identity::load(&id_dir) {
                Ok(existing) => {
                    if let Err(e) = crate::identity::persist_zone_intent(
                        &id_dir,
                        &existing,
                        zone_id,
                        intended_role,
                    ) {
                        tracing::warn!(
                            zone = %zone_id,
                            error = %e,
                            "identity persist_zone_intent failed — setup continues",
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    zone = %zone_id,
                    error = %e,
                    "identity load failed before intent persist — setup continues",
                ),
            }
        }

        // Route book, leader forwarding, transport loop and member-address
        // registration — the parts every zone member runs.
        let crate::transport::StartedZone {
            peers: shared_peers,
            tasks,
        } = crate::transport::start_zone(
            &mut handle,
            driver,
            zone_id,
            &self.tls,
            self.self_address(),
            self.seeds(),
            runtime_handle,
        );

        // A zone whose only voter is this node leads from its construction.
        // The voters of any other zone elect through raft-rs's tick loop in
        // the spawned transport task; a caller that needs their leader polls
        // `ZoneConsensus::is_leader` / `leader_id` after this returns.

        tracing::info!(
            "Zone '{}' registered (local_node_id={}, peers={})",
            zone_id,
            node_id,
            shared_peers.read().unwrap().len()
        );

        // Commit the on-disk handle before publishing the entry.
        // Post-commit, Drop is a no-op on disk (process shutdown preserves
        // persisted zones). Only explicit `destroy()` in `remove_zone`
        // deletes the dir.
        persistence.commit();

        self.zones.insert(
            zone_id.to_string(),
            ZoneEntry {
                resources: Default::default(),
                node: handle.clone(),
                peers: shared_peers,
                node_id,
                tasks,
                persistence,
            },
        );
        // The dir is committed and the runtime is published, so this node
        // hosts the zone whichever way we got here — created, joined, or
        // materialized from disk.
        self.hosted.insert(zone_id.to_string());
        // The replica is back, which ends the suppression its removal left.
        self.recently_removed.remove(zone_id);
        drop(publication);

        // Per-zone wiring rides the zone's own lifecycle. Fired after the
        // insert above, and with the lock released, because a subscriber can
        // legitimately reach back into the registry (wiring a mount can
        // materialize its target zone).
        let hooks: Vec<ZoneMaterializedCb> = self.on_materialized.read().unwrap().clone();
        for cb in hooks {
            cb(zone_id, &handle);
        }

        Ok(handle)
    }

    /// Best-effort lookup for observations that can omit an unavailable runtime.
    pub fn get_node(&self, zone_id: &str) -> Option<ZoneConsensus<FullStateMachine>> {
        self.try_get_node(zone_id).ok().flatten()
    }

    /// Resolve a local zone. A failed storage open must reach callers that
    /// decide whether to admit a request, found a zone or join a Raft group.
    #[allow(clippy::result_large_err)]
    pub(crate) fn try_get_node(
        &self,
        zone_id: &str,
    ) -> Result<Option<ZoneConsensus<FullStateMachine>>, TransportError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TransportError::Connection(
                "zone registry is shut down".into(),
            ));
        }
        if let Some(entry) = self.zones.get(zone_id) {
            return Ok(Some(entry.node.clone()));
        }
        self.materialize(zone_id)
    }

    /// The federation zones this node PUBLISHES, as `(mount_path, zone_id)` sorted by
    /// path — exactly what a peer's `DiscoverZones` receives.
    ///
    /// One implementation for the RPC and for the boot summary that tells an operator
    /// what this node offers, so the log they read and the answer a joiner gets cannot
    /// disagree. That divergence is not hypothetical: a founder logged an invitation
    /// to "JoinZone here" while answering `DiscoverZones` with an empty list, and the
    /// operator on the other end had no way to tell which was true.
    ///
    /// The source is the ROOT zone's DT_MOUNT entries, which is the contract worth
    /// knowing: a zone is discoverable by being **mounted**, not by existing.
    /// Founding one (`--cluster-init <zone>`) without mounting it
    /// (`--cluster-init-mount <path>=<zone>`) publishes nothing.
    ///
    /// A home zone is mounted and not published: every member follows it from
    /// the control zone's membership, so its mount offers a joiner nothing.
    ///
    /// A node serving no root publishes an empty list. Opening or reading a
    /// served root can fail, in which case its published mounts are unknown.
    pub async fn published_federation_mounts(
        &self,
    ) -> super::Result<Vec<(String, crate::raft::state_machine::MountDecl)>> {
        let Some(root) = self.served_root()? else {
            return Ok(Vec::new());
        };
        let mut mounts = root
            .with_state_machine(|sm: &FullStateMachine| sm.iter_dt_mount_entries())
            .await?;
        mounts.retain(|(_, mount)| contracts::home_zone_owner(&mount.zone).is_none());
        // A joiner applies each parent mount before its descendants.
        mounts.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(mounts)
    }

    /// The mount this node's root records at `path`, published or not; `None`
    /// when the path holds no mount or the node serves no root. It reads the
    /// root's applied state: nothing is proposed and no target is opened.
    pub async fn root_mount_at(
        &self,
        path: &str,
    ) -> super::Result<Option<crate::raft::state_machine::MountDecl>> {
        let Some(root) = self.served_root()? else {
            return Ok(None);
        };
        root.with_state_machine(|sm: &FullStateMachine| sm.mount_at(path))
            .await
    }

    fn served_root(&self) -> super::Result<Option<ZoneConsensus<FullStateMachine>>> {
        self.try_get_node(contracts::ROOT_ZONE_ID)
            .map_err(|error| super::RaftError::zone_open(error, "open federation root"))
    }

    /// Slow path of [`Self::get_node`]: open a hosted-but-not-resident zone.
    #[allow(clippy::result_large_err)]
    fn materialize(
        &self,
        zone_id: &str,
    ) -> Result<Option<ZoneConsensus<FullStateMachine>>, TransportError> {
        let runtime = {
            let guard = self.materialization.read().unwrap();
            let Some(m) = guard.as_ref() else {
                return Ok(None);
            };
            // Asked ahead of the catalogue: a zone this node does not hold
            // waits too, so that its caller sets up no replica of it either.
            if m.policy.awaits_deletions(zone_id) {
                return Err(TransportError::Connection(format!(
                    "zone '{zone_id}' opens once this node has read the recorded zone deletions"
                )));
            }
            if !self.hosted.contains(zone_id) {
                return Ok(None);
            }
            if !m.policy.may_materialize(zone_id) {
                tracing::debug!(
                    zone = %zone_id,
                    "zone is hosted but this process may not materialize it (load policy)",
                );
                return Ok(None);
            }
            m.runtime.clone()
        };
        match self.resume_zone(zone_id, &runtime) {
            Ok(node) => {
                tracing::info!(zone = %zone_id, "Zone materialized on first access");
                Ok(Some(node))
            }
            // A hosted replica this node declines to bring up is absent to
            // its callers; the sweep removes the directory.
            Err(SetupError::Refused(refusal)) => {
                tracing::error!(zone = %zone_id, %refusal, "Hosted zone stays down");
                Ok(None)
            }
            Err(SetupError::Failed(error)) => {
                tracing::error!(zone = %zone_id, %error, "Cannot open hosted Raft zone");
                Err(error)
            }
        }
    }

    /// Get the base path for zone storage directories.
    pub fn base_path(&self) -> &PathBuf {
        &self.base_path
    }

    /// The current routes of a resident zone, as `id -> dial address`.
    pub fn get_peers(&self, zone_id: &str) -> Option<HashMap<u64, NodeAddress>> {
        self.zones
            .get(zone_id)
            .map(|e| e.peers.read().unwrap().snapshot())
    }

    /// The current dial address of one selected member, if the resident zone can route it.
    pub fn peer_address(&self, zone_id: &str, member: u64) -> Option<NodeAddress> {
        self.zones
            .get(zone_id)?
            .peers
            .read()
            .unwrap()
            .route(member)
            .cloned()
    }

    /// Record a peer's advertise address observed on an authenticated
    /// inbound `StepMessage` — the route book's observed layer, held in
    /// memory only. Returns `true` if the route changed.
    ///
    /// Empty `endpoint` is "no advertise — keep the existing route". Zone
    /// authorization upstream verifies the sender.
    pub fn learn_peer_address(&self, zone_id: &str, peer_id: u64, endpoint: &str) -> bool {
        let Some(entry) = self.zones.get(zone_id) else {
            return false;
        };
        crate::transport::observe_sender(&entry.peers, peer_id, endpoint, self.tls_enabled())
    }

    /// The network replica identity used by managed data zones.
    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    /// Select the durable local identity before opening or reporting a zone.
    pub(crate) fn node_id_for_zone(&self, zone_id: &str) -> u64 {
        if let ZoneStoragePolicy::LocalRoot { node_id } = self.storage_policy {
            if zone_id == contracts::ROOT_ZONE_ID {
                return node_id;
            }
        }
        self.node_id
    }

    /// Remove a zone — shut down its transport loop and delete its on-disk
    /// dir atomically via tombstone.
    ///
    /// Sequence:
    /// 1. Take the entry out of the DashMap (further `get_node` returns None).
    /// 2. Write the tombstone file — the durable commit point of "this zone
    ///    is being torn down". A crash after this leaves a tombstoned dir;
    ///    next startup's `index_persisted_zones` completes cleanup.
    /// 3. Stop the zone's tasks and join them: the transport loop owns the
    ///    driver, so its exit closes the raft storage.
    /// 4. Drop the last `ZoneConsensus` handle, closing the state-machine
    ///    store so `remove_dir_all` can succeed on Windows (which refuses
    ///    to delete open-handle files).
    /// 5. `persistence.destroy()` — the `rmdir -r`.
    #[allow(clippy::result_large_err)]
    pub async fn remove_zone(&self, zone_id: &str) -> Result<(), TransportError> {
        self.remove_zone_for(zone_id, ReplicaRemoval::LegacyGlobal)
            .await
            .map(drop)
    }

    /// Retire this node's replica of `zone_id`.
    ///
    /// Answers whether the replica was retired: a published deletion that
    /// does not cover this replica leaves it in place.
    pub(crate) async fn remove_zone_for(
        &self,
        zone_id: &str,
        removal: ReplicaRemoval,
    ) -> Result<bool, TransportError> {
        // R12 bottom-layer guard: the reserved zones are the substrate the
        // deletion itself rides on (the control store lives IN the control
        // zone) — destroying them is never a valid zone operation.
        if contracts::RESERVED_ZONE_IDS.contains(&zone_id) {
            return Err(TransportError::Connection(format!(
                "Zone '{zone_id}' is reserved and cannot be removed"
            )));
        }
        // Serialize against setup_zone on the same zone_id.
        {
            use dashmap::mapref::entry::Entry;
            match self.creating.entry(zone_id.to_string()) {
                Entry::Occupied(_occupied) => {
                    drop(_occupied);
                    return Err(TransportError::Connection(format!(
                        "Zone '{}' concurrent op in progress; retry remove shortly",
                        zone_id,
                    )));
                }
                Entry::Vacant(v) => {
                    v.insert(ZoneOp::Removing);
                }
            }
        }
        struct RemovingGuard<'a> {
            creating: &'a DashMap<String, ZoneOp>,
            zone_id: String,
        }
        impl<'a> Drop for RemovingGuard<'a> {
            fn drop(&mut self) {
                self.creating.remove(&self.zone_id);
            }
        }
        let _guard = RemovingGuard {
            creating: &self.creating,
            zone_id: zone_id.to_string(),
        };

        let local = matches!(removal, ReplicaRemoval::Local);
        if matches!(removal, ReplicaRemoval::LegacyGlobal) {
            self.check_legacy_global_removal(zone_id)?;
        }
        if let ReplicaRemoval::Published(decision) = removal {
            if !self.inspect_deletion(zone_id, decision, ColdRead::Recover)? {
                return Ok(false);
            }
            if let ReplicaDeletion::MountTarget(target) = decision {
                self.creating
                    .insert(zone_id.to_owned(), ZoneOp::Retiring(target));
            }
            if !self.zones.contains_key(zone_id) {
                self.forget_begun(zone_id);
                ZonePersistence::cleanup_tombstoned(&self.base_path, zone_id)
                    .map_err(|error| TransportError::Connection(error.to_string()))?;
                self.hosted.remove(zone_id);
                return Ok(true);
            }
        }

        let (entry, removal_lifetime) = {
            let mut completions = self.shutdown_tasks.write().unwrap();
            if self.closed.load(Ordering::Acquire) {
                return Err(TransportError::Connection(
                    "zone registry is shut down".into(),
                ));
            }
            let (_, entry) = self.zones.remove(zone_id).ok_or_else(|| {
                TransportError::Connection(format!("Zone '{}' not found", zone_id))
            })?;
            completions.retain(|completion| completion.has_changed().is_ok());
            completions.push(entry.tasks.completion());
            let (lifetime, completion) = watch::channel(false);
            completions.push(completion);
            (entry, lifetime)
        };
        let _removal_lifetime = removal_lifetime;
        // Whether the removal leaves no member counting this node in the
        // zone, so that the node may begin the zone anew under its id. Ahead
        // of the tombstone: a process that stops between the two keeps the
        // store, and its next start records the zone again.
        let forgets = !local || entry.node.is_only_member();
        if forgets {
            self.forget_begun(zone_id);
        }

        let ZoneEntry {
            resources,
            node,
            peers,
            node_id,
            tasks,
            persistence,
        } = entry;
        self.recently_removed
            .insert(zone_id.to_string(), Instant::now());
        // Out of the catalog too — the dir is about to go. A crash between
        // here and `destroy()` leaves a tombstone that the next boot's
        // `index_persisted_zones` finishes cleaning up.
        self.hosted.remove(zone_id);

        // Commit point: the tombstone is what makes teardown crash-safe.
        // If this write fails, the caller sees the error and the zone is
        // re-registered (we already did `zones.remove`). Accept this edge
        // case: the zone is gone from memory, dir is still on disk; on
        // next restart re-indexes it. No
        // zombie — no remote peers were told this zone is dying.
        //
        // R12: when the replicated registry knows a deletion epoch for
        // this zone (the deprovision path recorded one), the tombstone
        // carries it — a crash mid-teardown then leaves an epoch-bearing
        // marker instead of a bare one, and a rebuilt replica can never
        // mistake the leftover for a pre-deletion state.
        let tombstone_err = match self
            .deletion_epoch_source
            .read()
            .unwrap()
            .clone()
            .and_then(|s| s.deletion_epoch(zone_id))
        {
            Some(epoch) => persistence.write_tombstone_with_epoch(&DeletionRecord {
                version: 1,
                zone_id: zone_id.to_string(),
                deletion_epoch: epoch,
                deleted_at_ms: now_ms(),
                initiated_by_node: node_id,
            }),
            None => persistence.write_tombstone(),
        };
        if let Err(e) = tombstone_err {
            let _publication = self.shutdown_tasks.write().unwrap();
            if self.closed.load(Ordering::Acquire) {
                let _ = tasks.stop();
            } else {
                self.zones.insert(
                    zone_id.to_string(),
                    ZoneEntry {
                        resources,
                        node,
                        peers,
                        node_id,
                        tasks,
                        persistence,
                    },
                );
            }
            self.recently_removed.remove(zone_id);
            self.hosted.insert(zone_id.to_string());
            // The replica stays, so it stays recorded. A record that cannot
            // be replaced now is completed from the catalogue at the next
            // start.
            if forgets {
                if let Err(error) = self.update_begun(|begun| begun.insert(zone_id.to_owned())) {
                    tracing::warn!(zone = %zone_id, %error, "the kept replica is not recorded as begun");
                }
            }
            return Err(TransportError::Connection(format!(
                "Failed to write tombstone for zone '{}': {}",
                zone_id, e
            )));
        }

        // Stop and join the zone's tasks, then drop the last handle: no redb
        // handle may survive into the rmdir (Windows refuses to remove an open
        // file).
        drop(resources);
        tasks.stop().released().await;
        drop(node);

        if let Err(e) = persistence.destroy() {
            // Dir deletion failed — log but don't resurrect the zone.
            // Tombstone is still on disk; next startup will retry cleanup.
            tracing::warn!(
                zone = %zone_id,
                error = %e,
                "Failed to delete zone dir; tombstone preserved for startup cleanup",
            );
        }

        tracing::info!("Zone '{}' removed", zone_id);
        Ok(true)
    }

    /// Every zone this node hosts, materialized or not.
    ///
    /// The catalog, not the resident set: "which zones does this node host?"
    /// is a durable question, and answering it with whatever happens to be
    /// open would make the answer depend on who has been asked for what since
    /// boot. Callers that need to act ON each zone should go through
    /// [`Self::get_node`], which materializes — and should think about whether
    /// they want to, since that is exactly the sweep this design removes.
    pub fn list_zones(&self) -> Vec<String> {
        self.hosted.iter().map(|e| e.key().clone()).collect()
    }

    /// The zones whose runtime is currently resident — a runtime fact, for
    /// shutdown and diagnostics only.
    pub fn resident_zones(&self) -> Vec<String> {
        self.zones.iter().map(|e| e.key().clone()).collect()
    }

    /// Capture a resource and the consensus handle for the same live residency.
    /// Resource initialization runs under the registry guard and must be local.
    pub(crate) fn resident_resource<T: Send + Sync + 'static>(
        &self,
        zone_id: &str,
        init: impl FnOnce(&ZoneConsensus<FullStateMachine>) -> T,
    ) -> Option<Arc<T>> {
        self.resident_resource_with_tasks(zone_id, |node, _| init(node))
    }

    pub(crate) fn resident_resource_with_tasks<T: Send + Sync + 'static>(
        &self,
        zone_id: &str,
        init: impl FnOnce(&ZoneConsensus<FullStateMachine>, &ZoneTasks) -> T,
    ) -> Option<Arc<T>> {
        let zone = self.zones.get(zone_id)?;
        let resource = zone
            .resources
            .lock()
            .entry(std::any::TypeId::of::<T>())
            .or_insert_with(|| Arc::new(init(&zone.node, &zone.tasks)))
            .clone()
            .downcast::<T>()
            .expect("resource keyed by its concrete type");
        Some(resource)
    }

    /// Whether `zone_id`'s runtime is resident now. Never materializes.
    pub fn is_resident(&self, zone_id: &str) -> bool {
        self.zones.contains_key(zone_id)
    }

    /// Block until `zone_id` knows who its leader is.
    ///
    /// Returns `false` if no leader appeared within `budget`. A FLAT budget is
    /// right here, unlike the apply wait above: an election is bounded work
    /// (campaign, votes, a term) and does not grow with the log, so "it has not
    /// happened by now" really does mean something is wrong.
    ///
    /// Exists because a raft PROPOSAL issued before the election completes fails
    /// with `not leader, leader hint: None`, and callers on the boot path have
    /// nowhere to put that failure — a joiner's declared-topology mount treated
    /// it as fatal and hard-exited, so a restart (which is when root re-elects,
    /// where a fresh bootstrap is leader immediately) could not get its mounts
    /// in. Gating on leadership asks the question the proposal was implicitly
    /// asking, before an answer of "not yet" becomes an error.
    pub fn wait_for_zone_leader(&self, zone_id: &str, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(node) = self.get_node(zone_id) {
                if node.leader_id().is_some() {
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Resident zones that have no leader.
    ///
    /// Answered here, in one pass over the resident map, because the two obvious ways
    /// to assemble it outside are both wrong. `list_zones()` is the CATALOG, and
    /// feeding it to `get_node` materializes every zone on the node — which is the
    /// boot-cost sweep this design exists to remove, and `zone_boot_cost` catches it.
    /// Pairing `resident_zones()` with a per-zone lookup is closer but still racy: a
    /// zone can leave residency between the two calls, and the lookup would then open
    /// it again.
    ///
    /// Residency is deliberately the scope. A catalogued-but-idle zone has no raft node
    /// and therefore no leader, and reporting it as leaderless would describe a node
    /// that is working perfectly as broken. A write to such a zone materializes it
    /// first, so leadership is that path's concern.
    ///
    /// Each zone comes with the voters its configuration names, read in the same
    /// pass: an election that needs this node alone has one voter, this node; any
    /// other waits for other members.
    pub fn resident_zones_without_leader(&self) -> Vec<LeaderlessZone> {
        self.zones
            .iter()
            .filter(|e| e.node.leader_id().is_none())
            .map(|e| {
                let voters = e.node.voters();
                LeaderlessZone {
                    zone: e.key().clone(),
                    voters: voters.len(),
                    votes_here: voters.contains(&e.node.id()),
                }
            })
            .collect()
    }

    /// Does this node host `zone_id`? Answers from the catalog WITHOUT
    /// materializing it.
    ///
    /// For callers whose question is existence rather than access — "is there
    /// anything to found here?" — which must not drag a zone into residency
    /// just to learn that it is already there.
    pub fn hosts(&self, zone_id: &str) -> bool {
        self.hosted.contains(zone_id)
    }

    /// Stop admission and return a view of every original task and removal.
    /// Repeated or cancelled waiters observe the same storage drain.
    pub fn shutdown(&self) -> ZonesStopped {
        let mut completions = self.shutdown_tasks.write().unwrap();
        if !self.closed.swap(true, Ordering::AcqRel) {
            *self.materialization.write().unwrap() = None;
            let resident: Vec<String> = self.zones.iter().map(|e| e.key().clone()).collect();
            for zone_id in resident {
                if let Some((_, entry)) = self.zones.remove(&zone_id) {
                    completions.push(entry.tasks.completion());
                    let _ = entry.tasks.stop();
                }
            }
            tracing::info!("All zones shut down");
        }
        ZonesStopped::from_completions(completions.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn index_persisted_zones_on_empty_base_path() {
        // Empty (nonexistent) base_path returns Ok(0) — nothing hosted.
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let reg = ZoneRaftRegistry::new(missing, 1);
        assert_eq!(reg.index_persisted_zones().unwrap(), 0);
        assert!(reg.list_zones().is_empty());
    }

    #[tokio::test]
    async fn a_persisted_zone_is_hosted_at_boot_and_materializes_on_first_access() {
        // The restart contract, in the two halves the split makes distinct:
        // indexing makes the zone HOSTED (cheap, no raft group opened), and
        // the first access makes it RESIDENT with its persisted ConfState
        // (skip_bootstrap=true — `RaftStorage::initial_state()` is
        // authoritative, no new voters written).
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();

        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("corp-eng", &tokio::runtime::Handle::current())
            .unwrap();
        assert_eq!(reg.list_zones(), vec!["corp-eng".to_string()]);
        // Simulate process restart: shutdown tasks, release file locks.
        reg.shutdown().released().await;
        drop(reg);

        // New registry, same base_path — index from disk.
        let reg2 = ZoneRaftRegistry::new(base, 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 1);
        assert_eq!(reg2.list_zones(), vec!["corp-eng".to_string()]);
        assert!(
            reg2.resident_zones().is_empty(),
            "indexing must not open anything — that is the whole point",
        );

        reg2.arm_materialization(tokio::runtime::Handle::current(), ZoneLoadPolicy::OnDemand);
        assert!(
            reg2.get_node("corp-eng").is_some(),
            "a hosted zone materializes on first access",
        );
        assert_eq!(reg2.resident_zones(), vec!["corp-eng".to_string()]);

        reg2.shutdown().released().await;
    }

    #[test]
    fn a_history_takes_its_name_only_once_it_is_founded() {
        use crate::transport::{open_zone_stores, ReplicaOpen};
        let tmp = TempDir::new().unwrap();
        let zone = tmp.path().join("books");
        let raft = zone.join("raft");
        let open = |found: &dyn Fn(&RaftStorage) -> Result<(), TransportError>| {
            let upgrade = crate::raft::StorageUpgrade::refused();
            open_zone_stores(&zone, ReplicaOpen::CreateIfVacant(found), upgrade)
        };

        // A founding that fails leaves neither a history nor its staging.
        assert!(open(&|_| Err(TransportError::Connection("refused".into()))).is_err());
        assert!(std::fs::read_dir(&zone).unwrap().next().is_none());

        let stores = open(&|staged| {
            assert!(!raft.exists(), "the history is named before it is founded");
            staged
                .bootstrap_empty_store(7, None, None)
                .map_err(|e| TransportError::Connection(e.to_string()))
        })
        .unwrap();
        assert!(stores.created);
        let membership = stores.history.initial_state_impl().unwrap().conf_state;
        assert_eq!(membership.voters, [7]);
        drop(stores);

        // An allocated replica resumes its history; it is founded once.
        let stores = open(&|_| panic!("an existing history is founded")).unwrap();
        assert!(!stores.created);
        assert_eq!(stores.history.last_index_impl().unwrap(), 1);
        drop(stores);
        std::fs::remove_file(RaftStorage::database_path(&raft)).unwrap();
        assert!(open(&|_| panic!("a lost history is founded")).is_err());
    }

    #[tokio::test]
    async fn a_creation_stopped_before_its_history_is_installed_is_founded_by_the_next() {
        use crate::raft::zone_persistence::StoppedCreation;
        use crate::raft::Command;
        let root = contracts::ROOT_ZONE_ID;
        // A registry indexes at its start; a creation finds the same without it.
        for (stop, indexed) in StoppedCreation::ALL
            .into_iter()
            .flat_map(|stop| [(stop, false), (stop, true)])
        {
            let tmp = TempDir::new().unwrap();
            let zone = stop.leave(tmp.path(), root);
            let staging = zone.join(".raft-staged");

            let reg = ZoneRaftRegistry::new(tmp.path().into(), 1);
            if indexed {
                assert_eq!(reg.index_persisted_zones().unwrap(), 0, "{stop:?}");
                assert!(!staging.exists(), "{stop:?}: the index keeps a staging");
            }
            let founder = reg.node_id_for_zone(root);
            assert_ne!(founder, StoppedCreation::STAGED_FOUNDER);
            reg.create_zone(root, &tokio::runtime::Handle::current())
                .unwrap();
            reg.shutdown().released().await;
            drop(reg);

            assert!(!staging.exists(), "{stop:?}");
            assert_eq!(
                ZonePersistence::read_creation_epoch(tmp.path(), root),
                Some(0),
                "{stop:?}"
            );
            let history = RaftStorage::open(zone.join("raft")).unwrap();
            let membership = history.initial_state_impl().unwrap().conf_state;
            assert_eq!(membership.voters, [founder], "{stop:?}");
            let namespace_root = history.get_entry(2).unwrap().unwrap();
            assert!(matches!(
                Command::from_log_data(&namespace_root.data).unwrap().1,
                Command::SetMetadata { key, .. } if key == contracts::VFS_ROOT
            ));
        }
    }

    #[tokio::test]
    async fn a_join_stopped_before_its_history_is_installed_starts_empty_at_the_next() {
        use crate::raft::zone_persistence::StoppedCreation;
        for stop in StoppedCreation::ALL {
            let tmp = TempDir::new().unwrap();
            let zone = stop.leave(tmp.path(), "books");

            let reg = ZoneRaftRegistry::new(tmp.path().into(), 1);
            reg.allow_storage_upgrade();
            assert_eq!(reg.index_persisted_zones().unwrap(), 0, "{stop:?}");
            let joiner = reg
                .join_zone("books", true, &tokio::runtime::Handle::current())
                .unwrap();
            // The zone's leader supplies a joiner's membership and entries.
            assert!(joiner.voters().is_empty(), "{stop:?}: a staged founding");
            assert_eq!(joiner.last_index(), 0, "{stop:?}");
            drop(joiner);
            reg.shutdown().released().await;
            drop(reg);

            assert!(ZonePersistence::has_history(&zone).unwrap(), "{stop:?}");
            assert!(!zone.join(".raft-staged").exists(), "{stop:?}");
            assert_eq!(
                ZonePersistence::read_creation_epoch(tmp.path(), "books"),
                Some(0),
                "{stop:?}"
            );
        }
    }

    #[tokio::test]
    async fn index_persisted_zones_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("zone-a", &tokio::runtime::Handle::current())
            .unwrap();
        reg.shutdown().released().await;
        drop(reg);

        let reg2 = ZoneRaftRegistry::new(base, 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 1);
        assert_eq!(reg2.list_zones().len(), 1);
    }

    /// Fixed-epoch deletion source for the R12 guard tests — no raft
    /// control zone needed, the registry only ever asks "what epoch?".
    struct StubEpochSource(Option<u64>);

    impl DeletionEpochSource for StubEpochSource {
        fn deletion_epoch(&self, _zone_id: &str) -> Option<u64> {
            self.0
        }
    }

    #[test]
    fn deletion_outranks_disk_without_source_is_false() {
        let tmp = TempDir::new().unwrap();
        let reg = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        assert!(
            !reg.deletion_outranks_disk("anywhere"),
            "no wired source = pre-R12 behavior, nothing outranks the disk"
        );
    }

    #[test]
    fn deletion_outranks_disk_compares_epochs_and_a_fresh_epoch_outranks() {
        // The epoch comparison every R12 guard shares, plus the --force
        // recovery semantics: a FRESH creation epoch (what
        // `ZoneManager::bump_creation_epoch` stamps on a re-found) makes
        // the recorded deletion no longer outrank the replica.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);

        let mut p = ZonePersistence::create(&base, "victim").unwrap();
        p.commit();
        let old_creation = 1_000u64;
        p.write_creation_epoch(old_creation).unwrap();

        reg.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(2_000))));
        assert!(
            reg.deletion_outranks_disk("victim"),
            "deletion (2000) after creation (1000): stale replica"
        );

        // What a --force re-found does: stamp a fresh epoch.
        ZonePersistence::open(&base, "victim")
            .unwrap()
            .write_creation_epoch(3_000)
            .unwrap();
        assert!(
            !reg.deletion_outranks_disk("victim"),
            "fresh creation epoch (3000) outranks the recorded deletion (2000): the \
             operator's re-found survives later sweeps"
        );

        reg.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(500))));
        assert!(
            !reg.deletion_outranks_disk("victim"),
            "deletion older than the replica's creation: a pre-deletion copy is not stale"
        );
    }

    #[test]
    fn retirement_status_survives_unlink_before_catalog_removal() {
        let dir = TempDir::new().unwrap();
        let reg = ZoneRaftRegistry::new(dir.path().to_owned(), 1);
        let target = [1; 16];
        reg.hosted.insert("victim".to_owned());
        reg.creating.insert("victim".to_owned(), ZoneOp::Removing);
        assert!(reg.reports_retirement("victim", target).is_err());

        // The sweeper has matched the original target and unlinked its disk.
        reg.creating
            .insert("victim".to_owned(), ZoneOp::Retiring(target));
        assert!(reg.reports_retirement("victim", target).unwrap());
        assert!(reg.reports_retirement("victim", [2; 16]).is_err());

        reg.hosted.remove("victim");
        reg.creating.remove("victim");
        assert!(reg.reports_retirement("victim", target).unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepared_replica_without_applied_target_survives_legacy_deletion() {
        let tmp = TempDir::new().unwrap();
        let reg = ZoneRaftRegistry::new(tmp.path().into(), 1);
        let rt = tokio::runtime::Handle::current();
        reg.create_zone("prepared", &rt).unwrap();
        reg.shutdown().released().await;
        drop(reg);
        let group = ZonePersistence::open(tmp.path(), "prepared").unwrap();
        RaftStorage::open(group.raft_path())
            .unwrap()
            .prepare_mount_reference_reader()
            .unwrap();

        let reopened = ZoneRaftRegistry::new(tmp.path().into(), 1);
        reopened.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(u64::MAX))));
        assert_eq!(reopened.index_persisted_zones().unwrap(), 1);
        reopened.purge_deleted_zones(&rt);
        assert!(group.zone_path().is_dir());
        assert!(reopened.resident_zones().is_empty());
        reopened.open_persisted_zone("prepared", &rt).unwrap();
        let refused = reopened.remove_zone("prepared").await.unwrap_err();
        assert!(
            refused.to_string().contains("physical mount retirement"),
            "{refused}"
        );
        reopened.purge_deleted_zones(&rt);
        assert!(reopened.hosts("prepared"));
        reopened
            .remove_zone_for("prepared", ReplicaRemoval::Local)
            .await
            .unwrap();
        assert!(!group.zone_path().exists());
    }

    #[tokio::test]
    async fn purge_sweeps_cold_deleted_dirs_without_touching_the_disk_of_others() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("victim", &tokio::runtime::Handle::current())
            .unwrap();
        reg.create_zone("healthy", &tokio::runtime::Handle::current())
            .unwrap();
        reg.shutdown().released().await;
        drop(reg);

        let reg2 = ZoneRaftRegistry::new(base.clone(), 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 2);
        // Only "victim" has a recorded deletion that outranks its creation.
        struct SelectiveStub;
        impl DeletionEpochSource for SelectiveStub {
            fn deletion_epoch(&self, zone_id: &str) -> Option<u64> {
                (zone_id == "victim").then_some(u64::MAX)
            }
        }
        reg2.set_deletion_epoch_source(Arc::new(SelectiveStub));
        reg2.purge_deleted_zones(&tokio::runtime::Handle::current());

        assert!(
            !base.join("victim").exists(),
            "the cold deleted dir is destroyed"
        );
        assert!(!reg2.hosts("victim"), "and de-catalogued");
        assert!(
            base.join("healthy").exists(),
            "a healthy zone dir is untouched"
        );
        assert!(reg2.hosts("healthy"));
    }

    // multi_thread: the resident tear-down path runs `remove_zone` through
    // `bridge_block_on`, whose current-thread branch (scratch-thread
    // block_on) cannot drive a runtime that the test owner is already
    // driving — the production daemon is multi-threaded and takes the
    // block_in_place branch, so this is also the realistic shape.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn purge_tears_down_a_resident_deleted_zone_through_the_remove_path() {
        // The boot-race window case: the zone is RESIDENT (materialized)
        // when the deletion record becomes visible. The sweep must route
        // it through the regular remove path — concurrency guard,
        // transport shutdown, handle release, THEN destroy — never a bare
        // remove_dir_all over a live runtime.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("victim", &tokio::runtime::Handle::current())
            .unwrap();
        assert_eq!(reg.resident_zones(), vec!["victim".to_string()]);
        assert!(base.join("victim").exists());

        reg.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(u64::MAX))));
        reg.purge_deleted_zones(&tokio::runtime::Handle::current());

        assert!(
            !base.join("victim").exists(),
            "the resident deleted zone's dir is destroyed by the teardown"
        );
        assert!(
            reg.resident_zones().is_empty(),
            "its runtime was torn down (not just the dir)"
        );
        assert!(!reg.hosts("victim"), "and it is de-catalogued");
        reg.shutdown().released().await;
    }

    /// Every setup of this registry passes one judgment, so a recorded
    /// deletion stops a request made on this node and a Raft message alike.
    #[tokio::test]
    async fn no_setup_brings_up_a_zone_with_a_recorded_deletion() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        let handle = tokio::runtime::Handle::current();
        reg.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(1))));

        for refused in [
            reg.create_zone("victim", &handle),
            reg.join_zone("victim", true, &handle),
        ] {
            let error = refused.err().expect("the zone was deleted").to_string();
            assert!(error.contains("has a recorded deletion"), "{error}");
        }
        let refused = reg.join_zone_from_ingress("victim", false, &handle);
        assert!(
            matches!(&refused, Err(SetupError::Refused(why)) if why.contains("has a recorded deletion")),
            "{:?}",
            refused.err()
        );
        use crate::raft::mount_backup::{BackupImage, BackupRole, MountBackup};
        let image = BackupImage::Working(MountBackup {
            raft_sha256: [0; 32],
            state_sha256: [0; 32],
        });
        for role in [BackupRole::Parent, BackupRole::Target] {
            let error = reg
                .open_mount_backup("victim", image, role, &handle)
                .err()
                .expect("a backup of a deleted zone is not opened")
                .to_string();
            assert!(error.contains("has a recorded deletion"), "{error}");
        }
        assert!(!base.join("victim").exists(), "no replica was laid down");
        assert!(reg.resident_zones().is_empty());
        reg.shutdown().released().await;
    }

    /// A home zone's owner holds it from the founding. Neither a request on
    /// the owner nor a member's Raft message begins a replica of it there by
    /// a join, which is how every other node comes to hold it.
    #[tokio::test]
    async fn the_owner_of_a_home_zone_founds_it_and_does_not_join_it() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 7);
        let handle = tokio::runtime::Handle::current();
        let own = contracts::home_zone_id(7);
        let refusal = "which it founds and does not join";

        let asked = reg.join_zone(&own, true, &handle);
        let error = asked.err().expect("the owner asked to join").to_string();
        assert!(error.contains(refusal), "{error}");
        let messaged = reg.join_zone_from_ingress(&own, false, &handle);
        assert!(
            matches!(&messaged, Err(SetupError::Refused(why)) if why.contains(refusal)),
            "{:?}",
            messaged.err()
        );
        assert!(!base.join(&own).exists(), "no replica was laid down");
        assert!(!reg.hosts(&own));

        let followed = contracts::home_zone_id(8);
        reg.join_zone_from_ingress(&followed, true, &handle)
            .expect("another node's home zone is joined");
        reg.create_zone(&own, &handle)
            .expect("the owner founds its home zone");
        assert!(reg.hosts(&own) && reg.hosts(&followed));
        reg.shutdown().released().await;
    }

    /// The record names the zones this node began. A founding that fails
    /// after its stores were laid down rolls them back and records nothing,
    /// so the node founds the zone when it is asked again.
    #[tokio::test]
    async fn a_zone_whose_founding_failed_is_not_recorded() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 7);
        let handle = tokio::runtime::Handle::current();
        let own = contracts::home_zone_id(7);
        let recorded = || {
            crate::node_storage::begun_zones(&base)
                .unwrap()
                .contains(&own)
        };

        // The stores are opened first, and a configuration raft-rs refuses
        // ends the setup after them.
        let refused_by_raft = RaftConfig {
            id: 7,
            max_inflight_msgs: 0,
            ..Default::default()
        };
        let failed = reg.setup_zone(
            &own,
            refused_by_raft,
            &handle,
            crate::identity::IdentityZoneRole::Voter,
            Setup::Create(NewZone::Plain),
            SetupSource::ThisNode,
        );
        assert!(
            matches!(&failed, Err(SetupError::Failed(_))),
            "{:?}",
            failed.err()
        );
        assert!(!base.join(&own).exists(), "the stores were rolled back");
        assert!(!recorded());

        reg.create_zone(&own, &handle)
            .expect("the owner founds its home zone");
        assert!(recorded());
        reg.shutdown().released().await;
    }

    /// A node that began a zone under its id and holds no store of it begins
    /// no replica by a founding, by a join of its own or by a peer's message:
    /// the zone's members may count what the lost replica held. It begins one
    /// once the zone's leader has taken it out of the membership. A local
    /// removal leaves the members counting the node, so the zone stays
    /// recorded. A replica no leader reached held nothing, and a zone whose
    /// only member removed it has no member left: the node then founds or
    /// joins either as a zone it never held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_store_is_replaced_only_by_a_rejoin() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 7);
        let handle = tokio::runtime::Handle::current();
        reg.join_zone("books", true, &handle).unwrap();
        assert!(!reg.lost_store("books").unwrap());
        reg.remove_zone_for("books", ReplicaRemoval::Local)
            .await
            .unwrap();
        reg.recently_removed.clear();
        assert!(reg.lost_store("books").unwrap());

        let refusal = |refused: Option<TransportError>| refused.map(|error| error.to_string());
        let founded = refusal(reg.create_zone("books", &handle).err());
        assert!(
            founded
                .as_deref()
                .is_some_and(|why| why.contains("is founded once")),
            "{founded:?}"
        );
        let joined = refusal(reg.join_zone("books", true, &handle).err());
        assert!(
            joined
                .as_deref()
                .is_some_and(|why| why.contains("out of the zone's membership")),
            "{joined:?}"
        );
        let messaged = reg.join_zone_from_ingress("books", true, &handle);
        assert!(
            matches!(&messaged, Err(SetupError::Refused(why)) if why.contains("out of the zone's membership")),
            "{:?}",
            messaged.err()
        );
        assert!(!base.join("books").exists(), "no replica was laid down");

        assert_eq!(reg.lost_stores().unwrap(), ["books"]);

        // The replica starts in the term the leader reported, its vote of
        // that term given: it may have voted in every term up to it.
        let left = LeftAt { term: 7, leader: 9 };
        let rejoined = reg
            .rejoin_zone("books", true, left, &handle)
            .expect("a node the leader took out of the zone begins its replica");
        assert_eq!(rejoined.term(), 7);
        drop(rejoined);
        assert!(reg.hosts("books") && !reg.lost_store("books").unwrap());
        assert!(reg.lost_stores().unwrap().is_empty());

        reg.remove_zone_for("books", ReplicaRemoval::Unadmitted)
            .await
            .unwrap();
        reg.recently_removed.clear();
        assert!(!reg.lost_store("books").unwrap());
        reg.create_zone("books", &handle)
            .expect("a zone this node holds nothing of is founded");
        reg.remove_zone_for("books", ReplicaRemoval::Local)
            .await
            .unwrap();
        reg.recently_removed.clear();
        assert!(!reg.lost_store("books").unwrap());
        reg.create_zone("books", &handle)
            .expect("a zone its only member removed is founded again");
        reg.shutdown().released().await;
    }

    /// A node the leader took out of a zone kept no record of the votes it
    /// gave there. Its new replica starts in the term the leader reported
    /// with its vote of that term given to that leader, so it grants none in
    /// a term it may have voted in, and it holds nothing else: the zone's
    /// leader supplies its membership and entries.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_readmitted_replica_starts_in_the_term_it_left_at_with_its_vote_given() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 7);
        let handle = tokio::runtime::Handle::current();
        reg.join_zone("books", true, &handle).unwrap();
        reg.remove_zone_for("books", ReplicaRemoval::Local)
            .await
            .unwrap();
        let left = LeftAt { term: 7, leader: 9 };
        let rejoined = reg.rejoin_zone("books", true, left, &handle).unwrap();
        assert!(rejoined.voters().is_empty());
        assert_eq!(rejoined.last_index(), 0);
        drop(rejoined);
        reg.shutdown().released().await;
        drop(reg);

        let stored = RaftStorage::inspect(&ZonePersistence::history_dir(&base.join("books")))
            .unwrap()
            .state;
        assert_eq!(
            (stored.hard_state.term, stored.hard_state.vote),
            (7, 9),
            "the term and the vote the replica starts with"
        );
        assert_eq!(stored.hard_state.commit, 0);
        assert!(stored.conf_state.voters.is_empty() && stored.conf_state.learners.is_empty());
    }

    /// A node can set a replica up before it has read the zone's deletion.
    /// The replica is dated before every record, so the sweep removes it
    /// once the record is read, and the zone stays down afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replica_set_up_before_its_deletion_was_read_is_swept() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        let handle = tokio::runtime::Handle::current();
        reg.create_zone("founded", &handle).unwrap();
        reg.join_zone("joined", true, &handle).unwrap();
        reg.join_zone_from_ingress("messaged", false, &handle)
            .unwrap();

        // The oldest deletion a registry can hold outranks all three.
        reg.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(1))));
        reg.purge_deleted_zones(&handle);

        assert!(reg.resident_zones().is_empty(), "every replica went down");
        for zone in ["founded", "joined", "messaged"] {
            assert!(!base.join(zone).exists(), "{zone} left its directory");
            assert!(!reg.hosts(zone));
            // The sweep's removal is recent as well; the record is the reason.
            let refused = reg.join_zone_from_ingress(zone, false, &handle);
            assert!(
                matches!(&refused, Err(SetupError::Refused(why)) if why.contains("has a recorded deletion")),
                "{zone} stays down: {:?}",
                refused.err()
            );
        }
        reg.shutdown().released().await;
    }

    /// A Raft message can ask for a zone while its replica is being removed.
    /// The request waits for the removal and is judged on what the removal
    /// left, and it leaves the removal's suppression for the next message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ingress_that_waited_for_a_removal_does_not_recreate_the_zone() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = Arc::new(ZoneRaftRegistry::new(base.clone(), 1));
        let handle = tokio::runtime::Handle::current();

        // A removal owns the zone.
        reg.creating.insert("victim".into(), ZoneOp::Removing);
        let waiting = tokio::task::spawn_blocking({
            let (reg, handle) = (reg.clone(), handle.clone());
            move || reg.join_zone_from_ingress("victim", false, &handle)
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "the request waits for the removal");
        // The removal ends as `remove_zone` ends.
        reg.recently_removed.insert("victim".into(), Instant::now());
        reg.creating.remove("victim");

        let refused = waiting.await.unwrap();
        assert!(
            matches!(&refused, Err(SetupError::Refused(why)) if why.contains("was recently removed")),
            "{:?}",
            refused.err()
        );
        let again = reg.join_zone_from_ingress("victim", false, &handle);
        assert!(
            matches!(again, Err(SetupError::Refused(_))),
            "the next message is refused as well"
        );
        assert!(!base.join("victim").exists(), "no replica was laid down");

        reg.join_zone("victim", false, &handle)
            .expect("a join requested on this node proceeds");
        assert!(base.join("victim").exists());
        reg.shutdown().released().await;
    }

    #[tokio::test]
    async fn materialize_refuses_a_deleted_zone() {
        // A cold hosted dir whose deletion outranks its creation must
        // NEVER come alive on first access.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("victim", &tokio::runtime::Handle::current())
            .unwrap();
        reg.shutdown().released().await;
        drop(reg);

        let reg2 = ZoneRaftRegistry::new(base, 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 1);
        reg2.arm_materialization(tokio::runtime::Handle::current(), ZoneLoadPolicy::OnDemand);
        reg2.set_deletion_epoch_source(Arc::new(StubEpochSource(Some(u64::MAX))));

        assert!(
            reg2.get_node("victim").is_none(),
            "materialize must refuse a deprovisioned zone"
        );
        assert!(reg2.resident_zones().is_empty(), "nothing became resident");
        // The dir itself stays for the sweep (documented split: the gate
        // stops resurrection, the sweep reclaims the dir).
        reg2.shutdown().released().await;
    }

    #[tokio::test]
    async fn a_lookup_opens_only_undeletable_zones_until_the_deletions_are_read() {
        // A restarted daemon takes peers' messages before boot has read
        // which zones were deleted while it was stopped. Until then a lookup
        // opens the zone that holds the record and waits for every other
        // one, on disk or named by a peer.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let runtime = tokio::runtime::Handle::current();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        for zone in ["root", "victim", "kept"] {
            reg.create_zone(zone, &runtime).unwrap();
        }
        reg.shutdown().released().await;
        drop(reg);

        let reg2 = ZoneRaftRegistry::new(base, 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 3);
        reg2.arm_materialization(runtime, ZoneLoadPolicy::OnDemandAfterDeletions);

        assert!(reg2.try_get_node("root").unwrap().is_some());
        for zone in ["victim", "kept", "named-by-a-peer"] {
            let waits = reg2
                .try_get_node(zone)
                .err()
                .expect("a zone that can be deleted waits for the record");
            assert!(
                waits.to_string().contains("recorded zone deletions"),
                "{waits}"
            );
        }
        assert_eq!(reg2.resident_zones(), vec!["root".to_string()]);

        struct VictimDeleted;
        impl DeletionEpochSource for VictimDeleted {
            fn deletion_epoch(&self, zone_id: &str) -> Option<u64> {
                (zone_id == "victim").then_some(u64::MAX)
            }
        }
        reg2.set_deletion_epoch_source(Arc::new(VictimDeleted));
        reg2.deletions_read();

        assert!(
            reg2.try_get_node("victim").unwrap().is_none(),
            "judged with the record, the deleted zone stays down"
        );
        assert!(reg2.try_get_node("kept").unwrap().is_some());
        assert!(reg2.try_get_node("named-by-a-peer").unwrap().is_none());
        let mut resident = reg2.resident_zones();
        resident.sort();
        assert_eq!(resident, vec!["kept".to_string(), "root".to_string()]);

        reg2.shutdown().released().await;
    }

    #[tokio::test]
    async fn only_policy_keeps_offline_tooling_out_of_federated_raft() {
        // With two zones persisted, an offline tool scoped to "root" must open
        // root and be UNABLE to open the federated zone — not just at boot but
        // through any later lookup, because opening it would campaign and
        // mutate a term/vote the real daemon then resumes against.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("root", &tokio::runtime::Handle::current())
            .unwrap();
        reg.create_zone("sharedzone", &tokio::runtime::Handle::current())
            .unwrap();
        reg.shutdown().released().await;
        drop(reg);

        let reg2 = ZoneRaftRegistry::new(base, 1);
        assert_eq!(reg2.index_persisted_zones().unwrap(), 2, "both are hosted");
        reg2.arm_materialization(
            tokio::runtime::Handle::current(),
            ZoneLoadPolicy::Only(vec!["root".to_string()]),
        );
        let n = reg2
            .materialize_now(&["root".to_string()], &tokio::runtime::Handle::current())
            .unwrap();
        assert_eq!(n, 1, "only root should open");
        assert_eq!(reg2.resident_zones(), vec!["root".to_string()]);
        assert!(
            reg2.get_node("sharedzone").is_none(),
            "a root-scoped process must not reach the federated zone, even on demand",
        );
        assert_eq!(
            reg2.resident_zones(),
            vec!["root".to_string()],
            "and the refused lookup must not have opened it either",
        );

        reg2.shutdown().released().await;
    }

    // Zone lifecycle regression tests — zone lifecycle is crash-safe
    // and disk-dir existence is the authoritative answer to "does
    // this node host zone X?".

    #[tokio::test]
    async fn test_remove_zone_deletes_disk_dir() {
        // remove_zone() must delete {base}/{zone_id}/ so the next
        // index_persisted_zones doesn't resurrect it as a zombie.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("temp-zone", &tokio::runtime::Handle::current())
            .unwrap();
        assert!(
            base.join("temp-zone").exists(),
            "zone dir should exist after create"
        );

        reg.remove_zone("temp-zone").await.unwrap();
        assert!(
            !base.join("temp-zone").exists(),
            "zone dir must be gone after remove_zone",
        );
        assert!(reg.get_node("temp-zone").is_none());
        assert!(reg.list_zones().is_empty());

        reg.shutdown().released().await;
    }

    #[tokio::test]
    async fn test_remove_zone_suppresses_transport_auto_join_until_explicit_recreate() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base, 1);
        reg.create_zone("temp-zone", &tokio::runtime::Handle::current())
            .unwrap();

        reg.remove_zone("temp-zone").await.unwrap();
        assert!(
            reg.is_auto_join_suppressed("temp-zone"),
            "stale raft messages must not resurrect a just-removed zone",
        );
        let handle = tokio::runtime::Handle::current();
        let refused = reg.join_zone_from_ingress("temp-zone", false, &handle);
        assert!(
            matches!(&refused, Err(SetupError::Refused(why)) if why.contains("was recently removed")),
            "{:?}",
            refused.err()
        );
        // A lookup of the removed zone leaves the suppression in force.
        assert!(reg.get_node("temp-zone").is_none());
        assert!(reg.is_auto_join_suppressed("temp-zone"));
        assert!(!reg.base_path().join("temp-zone").exists());

        reg.join_zone("temp-zone", false, &tokio::runtime::Handle::current())
            .unwrap();
        assert!(
            !reg.is_auto_join_suppressed("temp-zone"),
            "explicit recreate/join must clear the transport suppression marker",
        );

        reg.shutdown().released().await;
    }

    #[tokio::test]
    async fn test_remove_then_reopen_existing_excludes_removed_zone() {
        // After a remove, a fresh registry on the same base_path must not
        // resurrect the removed zone — matching the zombie-zone fix.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("keep", &tokio::runtime::Handle::current())
            .unwrap();
        reg.create_zone("gone", &tokio::runtime::Handle::current())
            .unwrap();
        reg.remove_zone("gone").await.unwrap();
        reg.shutdown().released().await;
        drop(reg);

        let reg2 = ZoneRaftRegistry::new(base.clone(), 1);
        let n = reg2.index_persisted_zones().unwrap();
        assert_eq!(n, 1);
        assert_eq!(reg2.list_zones(), vec!["keep".to_string()]);
        assert!(!base.join("gone").exists());

        reg2.shutdown().released().await;
    }

    #[tokio::test]
    async fn test_tombstone_cleanup_on_startup() {
        // Simulate a crash between write_tombstone() and destroy(): the
        // zone dir is still on disk along with a .removed marker. Startup
        // must finish the cleanup instead of resurrecting the zombie.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("crash-zone", &tokio::runtime::Handle::current())
            .unwrap();
        reg.shutdown().released().await;
        drop(reg);

        // Plant a tombstone by hand to mimic a crashed-mid-teardown run.
        std::fs::write(base.join("crash-zone").join(".removed"), b"").unwrap();
        assert!(base.join("crash-zone").exists());

        let reg2 = ZoneRaftRegistry::new(base.clone(), 1);
        let n = reg2.index_persisted_zones().unwrap();
        assert_eq!(n, 0, "tombstoned zone must not be reopened");
        assert!(
            !base.join("crash-zone").exists(),
            "tombstoned dir must be cleaned up on startup",
        );
        assert!(reg2.list_zones().is_empty());

        reg2.shutdown().released().await;
    }

    #[tokio::test]
    async fn test_shutdown_preserves_disk() {
        // Regression guard: process shutdown must NOT delete zone dirs
        // (post-commit `armed == false`; Drop is a no-op on disk).
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().to_path_buf();
        let reg = ZoneRaftRegistry::new(base.clone(), 1);
        reg.create_zone("persist", &tokio::runtime::Handle::current())
            .unwrap();
        reg.shutdown().released().await;
        drop(reg);

        assert!(
            base.join("persist").exists(),
            "shutdown must preserve zone dir"
        );
    }

    #[tokio::test]
    async fn shutdown_drain_survives_cancelled_and_concurrent_waiters() {
        use std::{future::Future, task::Poll};

        let tmp = TempDir::new().unwrap();
        let reg = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        reg.create_zone("persist", &tokio::runtime::Handle::current())
            .unwrap();
        // The current-thread runtime has not polled either owned task yet.
        {
            let mut wait = std::pin::pin!(reg.shutdown().released());
            std::future::poll_fn(|context| {
                assert!(wait.as_mut().poll(context).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        tokio::join!(reg.shutdown().released(), reg.shutdown().released());
        assert!(reg.get_node("persist").is_none());
        assert!(reg
            .create_zone("new", &tokio::runtime::Handle::current())
            .is_err());
        assert!(!tmp.path().join("new").exists());

        // The original registry stays alive while its storage is reopened.
        let next = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        next.open_persisted_zone("persist", &tokio::runtime::Handle::current())
            .unwrap();
        next.shutdown().released().await;
    }

    #[tokio::test]
    async fn shutdown_drain_includes_an_extracted_removal() {
        use std::{future::Future, task::Poll};

        let tmp = TempDir::new().unwrap();
        let reg = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        reg.create_zone("removing", &tokio::runtime::Handle::current())
            .unwrap();
        let mut remove = std::pin::pin!(reg.remove_zone("removing"));
        std::future::poll_fn(|context| {
            assert!(remove.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(!reg.is_resident("removing"));
        let (removed, ()) = tokio::join!(remove, reg.shutdown().released());
        removed.unwrap();
        assert!(!tmp.path().join("removing").exists());
    }
}
