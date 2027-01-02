//! Raft node implementation — channel/actor pattern (etcd/tikv style).
//!
//! # Architecture: Single-Owner Actor Pattern
//!
//! raft-rs's `RawNode` is **NOT** thread-safe. All mutating operations (step,
//! propose, tick, ready, advance) must happen sequentially from a single owner.
//! This is the same contract as etcd (single goroutine) and tikv (PeerFsmDelegate).
//!
//! We enforce this at **compile time** by splitting into two types:
//!
//! - [`ZoneConsensus`] — the public **handle** (Clone + Send + Sync). External code
//!   (gRPC handlers, kernel internals, tests) uses this. All mutating operations go through
//!   an `mpsc` channel to the driver.
//!
//! - [`ZoneConsensusDriver`] — the private **actor** that exclusively owns `RawNode`.
//!   Only the transport loop's single task may call its methods. `RawNode` is a
//!   private field that cannot be accessed from outside this module.
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────┐
//! │  ZoneConsensusDriver (single owner, runs in TransportLoop)   │
//! │  ┌──────────────┐  ┌────────────────┐                   │
//! │  │ RawNode       │  │ StateMachine   │ ← shared Arc     │
//! │  │ (NO lock)     │  │ (RwLock, read) │                   │
//! │  │ pending map   │  └────────────────┘                   │
//! │  └──────────────┘                                       │
//! └────────┬────────────────────────────────────────────────┘
//!          │ mpsc::UnboundedReceiver<RaftMsg>
//!     ┌────┴──────┐
//!     │ ZoneConsensus   │  ← Clone + Send + Sync (the handle)
//!     │ (tx only)  │
//!     └────┬──────┘
//!          │ mpsc::UnboundedSender<RaftMsg>
//!     ┌────┴──────────────────────────┐
//!     │ gRPC handlers: send Step      │
//!     │ kernel propose: send Propose   │
//!     └───────────────────────────────┘
//! ```
//!
//! # INVARIANT
//!
//! **`RawNode` must NEVER be exposed outside `ZoneConsensusDriver`.** Do not add
//! `pub` to `raw_node`, do not return references to it, do not create methods
//! that bypass the channel. Violating this invariant causes the
//! `"not leader but has new msg after advance"` panic under concurrent load.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use raft::eraftpb::{
    ConfChange, ConfChangeType, ConfChangeV2, ConfState, Entry, EntryType, Message, Snapshot,
};
use raft::{Config, RawNode, Storage};
use slog::{o, Logger};
use tokio::sync::{mpsc, oneshot, RwLock, RwLockReadGuard};

use super::replication_log::ReplicationLog;
use super::state_machine::StateMachine;
use super::storage::{LogWrite, RaftStorage};
use super::storage_protocol::StorageProtocol;
use super::PROPOSAL_TIMEOUT_SECS;
use super::{Command, CommandResult, RaftError, Result};

#[cfg(test)]
mod election_availability_tests;
#[cfg(all(feature = "grpc", has_protos))]
mod member_registration;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use member_registration::MemberRegistration;
#[cfg(all(feature = "grpc", has_protos))]
mod member_readback;
#[cfg(all(feature = "grpc", has_protos))]
use member_readback::MemberAddressView;
mod committed;
mod proposal_receipt;
#[cfg(test)]
mod proposal_receipt_tests;
mod recovery;
mod replication_replies;
mod round;
use committed::{Committed, Pending, ReadBack, Run};
mod snapshot_install;
#[cfg(all(feature = "grpc", has_protos))]
mod zone_journal;
use proposal_receipt::{ProposalReceipts, Reply as ProposalReply};
pub use round::{Leadership, Round};
mod read_index;
#[cfg(test)]
mod test_cluster;
use read_index::{PendingRead, ReadContext, ReadReply, ReadRequestIds};
mod replication;
use super::MemberReader;
use replication::{CommitProbe, ReplicationView};
pub use replication::{
    LeaderCommit, PeerReplication, ReplicationState, ReplicationStatus, PROGRESS_WINDOW,
    REPLICATION_STALL,
};
mod member_admission;
mod metadata_presence;
mod term_leader;
mod term_opening;
pub use member_admission::MembershipSubmission;
pub use term_leader::TermLeader;
use term_opening::ConfigurationRequest;
mod storage_activation;
pub use storage_activation::{RaftMessageProtocol, StorageActivationView, StorageSubmission};
#[cfg(all(feature = "grpc", has_protos))]
mod mount_references;
#[cfg(all(feature = "grpc", has_protos))]
mod mount_routing;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use mount_routing::MountSourceRead;
#[cfg(all(feature = "grpc", has_protos))]
mod parent_mount;
#[cfg(all(feature = "grpc", has_protos))]
mod replica_preparation;
#[cfg(all(feature = "grpc", has_protos))]
pub use replica_preparation::{PreparedReplicaControl, ReplicaPreparationError};
#[cfg(all(test, feature = "grpc", has_protos))]
mod storage_submission_tests;

/// Capacity of the bounded channel between [`ZoneConsensus`] handles and the
/// [`ZoneConsensusDriver`] actor. Provides backpressure under sustained
/// overload or network partitions, preventing unbounded memory growth.
/// 256 aligns with tokio's internal 32-message block allocation.
const DRIVER_CHANNEL_CAPACITY: usize = 256;

/// Default SC raft-log compaction trigger (entries of `applied - first_index`).
/// High on purpose: only high-append zones (streams) accumulate this many
/// uncompacted entries between snapshots, so low-churn metadata/lock/control
/// zones effectively never compact and keep their exact pre-P2 behaviour.
/// Overridable via `NEXUS_SC_SNAPSHOT_THRESHOLD` (`0` disables compaction).
const DEFAULT_SC_SNAPSHOT_THRESHOLD: u64 = 8192;

/// The most a leader's compaction keeps behind the applied index for the
/// peers it is feeding, in snapshot thresholds. It bounds the leader's disk:
/// between two compactions the log grows by one threshold, so the log never
/// holds more than nine thresholds of entries, whatever a peer's link does.
/// A peer that falls further behind than this while still advancing is
/// being written to faster than its link carries; no log can close that gap,
/// and it is sent the stored snapshot. Eight thresholds (65,536 entries at
/// the default) let a peer on a slow link take an hour over a snapshot or a
/// backlog while the zone commits 18 entries a second.
pub const RETAINED_LOG_THRESHOLDS: u64 = 8;

/// The default pace of a zone's Raft clock: the least time between two ticks,
/// and the ticks a member waits for a leader before it starts an election.
/// raft-rs draws each member's wait from `ELECTION_TICK..2 * ELECTION_TICK`.
const TICK_INTERVAL: Duration = Duration::from_millis(10);
const ELECTION_TICK: usize = 100;

/// The longest a voter waits for a leader before it campaigns, at the least
/// tick interval.
pub(crate) const LONGEST_ELECTION_WAIT: Duration =
    TICK_INTERVAL.saturating_mul(2 * ELECTION_TICK as u32);

/// What a metadata read is given for its own rounds once a leader can answer
/// it.
const READ_ROUNDS_BUDGET: Duration = Duration::from_secs(2);

/// Budget for a replica to establish the observation required by a metadata
/// read: the election of a leader to ask, and the read's own rounds.
pub(crate) const REPLICA_READ_BUDGET: Duration =
    LONGEST_ELECTION_WAIT.saturating_add(READ_ROUNDS_BUDGET);

pub(crate) async fn bounded_replica_read<T>(
    read: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(REPLICA_READ_BUDGET, read)
        .await
        .map_err(|_| RaftError::ReadBarrierTimeout)?
}

/// Convert a bounded channel `TrySendError` to a `RaftError`.
fn channel_try_send_err<T>(e: mpsc::error::TrySendError<T>) -> RaftError {
    match e {
        mpsc::error::TrySendError::Full(_) => {
            tracing::warn!(
                capacity = DRIVER_CHANNEL_CAPACITY,
                "raft driver channel full, applying backpressure"
            );
            RaftError::ChannelFull(DRIVER_CHANNEL_CAPACITY)
        }
        mpsc::error::TrySendError::Closed(_) => RaftError::ChannelClosed,
    }
}

#[cfg(all(feature = "grpc", has_protos))]
use crate::transport::{RaftClientPool, SharedPeerMap};

/// Configuration for a Raft node.
#[derive(Debug, Clone)]
pub struct RaftConfig {
    /// Unique node ID within the cluster.
    pub id: u64,

    /// Ticks a member waits without hearing from a leader before it starts an
    /// election. raft-rs draws each wait from `election_tick..2 * election_tick`.
    pub election_tick: usize,

    /// Ticks between a leader's heartbeats.
    pub heartbeat_tick: usize,

    /// Entry bytes raft-rs batches into one append message — a soft cap it
    /// exceeds only to send one entry alone
    /// ([`super::message_bound::CALL_PAYLOAD_BYTES`]).
    pub max_size_per_msg: u64,

    /// Maximum number of in-flight append messages.
    pub max_inflight_msgs: usize,

    /// Whether this node is a witness (vote-only, no state machine).
    pub is_witness: bool,

    /// The least time between two ticks. A round ticks once however late it
    /// runs, so a wait of n ticks lasts n intervals or longer: longer by what
    /// the rounds take, and by how late the host's timer wakes the driver.
    pub tick_interval: Duration,

    /// Skip ConfState bootstrap for joining nodes.
    ///
    /// When true, the node starts with an empty ConfState and waits for
    /// the leader to send a snapshot with the correct voter set.
    /// Per raft contract: joining nodes must NOT bootstrap themselves.
    pub skip_bootstrap: bool,

    /// Membership authority selected by the owning runtime.
    pub membership_policy: super::MembershipPolicy,
}

impl Default for RaftConfig {
    fn default() -> Self {
        Self {
            id: 1,
            // At the 10 ms tick a member hears from its leader every 30 ms
            // and waits 1 to 2 s for it, so a round that a slow disk stretches
            // to hundreds of milliseconds costs the zone no election.
            election_tick: ELECTION_TICK,
            heartbeat_tick: 3,
            max_size_per_msg: super::message_bound::CALL_PAYLOAD_BYTES as u64,
            max_inflight_msgs: 256,
            is_witness: false,
            tick_interval: TICK_INTERVAL,
            skip_bootstrap: false,
            membership_policy: super::MembershipPolicy::Managed,
        }
    }
}

/// Election tick for witness nodes: effectively infinite (~27 hours at 10ms/tick).
///
/// Prevents raft-rs from internally transitioning the witness to Candidate
/// state on election timeout. This is Layer 3 of TiKV-style witness defense:
///   - Layer 1: `priority = -1` (raft-rs native deprioritization)
///   - Layer 2: Drop outgoing campaign messages in `advance()`
///   - Layer 3: Prevent election timeout from ever firing
const WITNESS_ELECTION_TICK: usize = 10_000_000;

impl RaftConfig {
    /// Create a configuration for a witness node. A witness never founds a
    /// zone, so it never bootstraps a ConfState: its membership is what its
    /// storage holds, else what the leader's log or snapshot brings.
    pub fn witness(id: u64) -> Self {
        Self {
            id,
            is_witness: true,
            election_tick: WITNESS_ELECTION_TICK,
            skip_bootstrap: true,
            ..Default::default()
        }
    }

    /// The shortest time after which a member that hears no leader may
    /// start an election.
    pub fn shortest_election_timeout(&self) -> Duration {
        self.tick_interval
            .saturating_mul(u32::try_from(self.election_tick).unwrap_or(u32::MAX))
    }

    /// Convert to raft-rs Config.
    ///
    /// Witness nodes get `priority = -1` so raft-rs natively deprioritizes
    /// them during leader election (Layer 1 of TiKV-style witness defense).
    fn to_raft_config(&self) -> Config {
        Config {
            id: self.id,
            election_tick: self.election_tick,
            heartbeat_tick: self.heartbeat_tick,
            max_size_per_msg: self.max_size_per_msg,
            max_inflight_msgs: self.max_inflight_msgs,
            // An election timeout starts a pre-vote. A member unable to hear
            // a quorum can keep trying without advancing the cluster's term.
            pre_vote: true,
            priority: if self.is_witness { -1 } else { 0 },
            ..Default::default()
        }
    }
}

/// A point-in-time snapshot of a zone's raft membership, read from the
/// leader's `ProgressTracker`.  `voters` count toward quorum; `learners`
/// receive full replication but never vote; `caught_up_learners` are the
/// learners the leader has replicated up to its commit index (reachable AND
/// current).  Used by the JoinZone handler's learner-then-promote path to
/// classify an incoming join and decide, statelessly, whether a learner is
/// safe to promote — without a blind `AddLearnerNode` that would *demote* a
/// sitting voter, and without holding the RPC open to wait for catch-up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Membership {
    /// Voter node ids (union of joint-config incoming+outgoing, matching
    /// [`voter_ids_from_raw_node`]).
    pub voters: Vec<u64>,
    /// Learner node ids.
    pub learners: Vec<u64>,
    /// Learners whose replicated `matched` has reached the leader's commit
    /// index — i.e. reachable and caught up, so promoting one to voter can't
    /// strand quorum.  Always a subset of `learners`.
    pub caught_up_learners: Vec<u64>,
    /// The leader's commit index at the time this was read — the target a
    /// learner's `matched` is chasing.
    ///
    /// Carried alongside the lists because "is it caught up" and "how far off
    /// is it" are asked by the same caller: JoinZone refuses to promote a
    /// learner that has not caught up, and the joiner has to decide whether to
    /// keep waiting. Without a number it can only count attempts, which is how
    /// a healthy 36-second replay came to be reported as a failed join.
    pub commit_index: u64,
    /// Per-learner `matched` index, as `(node_id, matched)`.
    ///
    /// The other half of that decision: a learner whose `matched` is advancing
    /// is being fed and should be waited for however long its backlog is; one
    /// whose `matched` is stuck is the only case a budget can honestly fail.
    pub learner_matched: Vec<(u64, u64)>,
    /// The driver's count of applied membership changes when this was read.
    /// A change decided from this view names it
    /// ([`ZoneConsensus::propose_conf_change_from`]).
    epoch: Option<u64>,
}

/// When this node last received a message from its current leader, measured
/// in memory and never persisted: written by the driver on each step from the
/// leader, read by the handle for status.
struct LeaderContact {
    started: Instant,
    /// Milliseconds after `started`, plus one; zero before the first contact.
    last: AtomicU64,
}

impl LeaderContact {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = self.started.elapsed().as_millis() as u64;
        self.last
            .store(elapsed.saturating_add(1), Ordering::Relaxed);
    }

    fn age(&self) -> Option<Duration> {
        match self.last.load(Ordering::Relaxed) {
            0 => None,
            last => Some(
                self.started
                    .elapsed()
                    .saturating_sub(Duration::from_millis(last - 1)),
            ),
        }
    }
}

/// Ephemeral read view published by the Raft driver from its ProgressTracker.
#[derive(Debug, Default)]
pub(crate) struct MembershipSnapshot {
    voters: Vec<u64>,
    #[cfg(all(feature = "grpc", has_protos))]
    members: Vec<u64>,
    #[cfg(all(feature = "grpc", has_protos))]
    initialized: bool,
}

impl MembershipSnapshot {
    /// An unconfigured joiner must reply before receiving its first ConfState.
    /// Once configured, an address observation cannot confer membership.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn permits_route(&self, id: u64) -> bool {
        !self.initialized || self.members.binary_search(&id).is_ok()
    }
}

impl Membership {
    /// Is `node_id` a voter?
    #[inline]
    pub fn is_voter(&self, node_id: u64) -> bool {
        self.voters.contains(&node_id)
    }
    /// Is `node_id` a learner (and not a voter)?
    #[inline]
    pub fn is_learner(&self, node_id: u64) -> bool {
        self.learners.contains(&node_id)
    }
    /// Is `node_id` a learner that has caught up — reachable and replicated
    /// to the leader's commit index — hence safe to promote to voter?
    #[inline]
    pub fn is_caught_up_learner(&self, node_id: u64) -> bool {
        self.caught_up_learners.contains(&node_id)
    }
}

// ---------------------------------------------------------------------------
// RaftMsg — the message type for the actor channel
// ---------------------------------------------------------------------------

/// Messages sent from the [`ZoneConsensus`] handle to the [`ZoneConsensusDriver`] actor.
///
/// Each variant carries enough data for the driver to execute the operation
/// on `RawNode` sequentially. Request-response variants include a `oneshot`
/// sender for the caller to await the result.
pub enum RaftMsg {
    PeerUnreachable(u64),
    SnapshotStatus(u64, raft::SnapshotStatus),
    /// Feed an inbound Raft message (from a peer) into raft-rs.
    Step {
        msg: Message,
    },
    /// A network exchange acknowledges the driver's serialized admission.
    StepTransport {
        msg: Message,
        protocol: RaftMessageProtocol,
        tx: oneshot::Sender<Result<Vec<Message>>>,
    },
    /// Propose a client command for replication.
    Propose {
        data: Vec<u8>,
        file_operation: bool,
        tx: oneshot::Sender<Result<CommandResult>>,
    },
    /// Append a row only when its observation covers prior journal decisions
    /// in the log inherited or extended by this leader.
    #[cfg(all(feature = "grpc", has_protos))]
    AppendZoneDecision {
        term: u64,
        index: u64,
        key: String,
        value: Vec<u8>,
        tx: oneshot::Sender<Result<zone_journal::Admission>>,
    },
    /// The driver supplies the decision time for a lease grant or renewal.
    ProposeAdvisory {
        command: Command,
        tx: oneshot::Sender<Result<CommandResult>>,
    },
    /// Submit through a native storage authority; the actor checks its domain.
    ProposeStorage {
        submission: StorageSubmission,
        tx: oneshot::Sender<Result<CommandResult>>,
    },
    /// Capture the actual configuration before authenticated member probes.
    StorageActivationView {
        tx: oneshot::Sender<Result<StorageActivationView>>,
    },
    /// Recheck the original configuration after authenticated member preparation.
    #[cfg(all(feature = "grpc", has_protos))]
    CompleteReplicaControlPreparation {
        observed: StorageActivationView,
        tx: oneshot::Sender<Result<PreparedReplicaControl>>,
    },
    /// Consume an authenticated complete-member observation at the owning actor.
    #[cfg(all(feature = "grpc", has_protos))]
    ActivateReplicaControl {
        prepared: PreparedReplicaControl,
        operation_id: String,
        tx: oneshot::Sender<Result<CommandResult>>,
    },
    /// Durably prepare this driver's local reader before member qualification.
    PrepareReplicaControlReader {
        tx: oneshot::Sender<Result<()>>,
    },
    PrepareMemberReader {
        reader: MemberReader,
        local_only: bool,
        tx: oneshot::Sender<Result<()>>,
    },

    /// Propose a configuration change (add/remove node).
    /// The tx resolves after the ConfChange is **committed and applied** (not just enqueued).
    ProposeConfChange {
        submission: MembershipSubmission,
        tx: oneshot::Sender<Result<ConfState>>,
    },
    /// Campaign to become leader.
    Campaign {
        tx: oneshot::Sender<Result<()>>,
    },
    /// Linearizable read request (ReadIndex).
    ///
    /// Wait for a quorum round issued after admission and for the local
    /// state machine to apply through its confirmed index.
    ReadIndex {
        tx: oneshot::Sender<Result<()>>,
    },
    /// ReadIndex without the apply wait: resolve `tx` with the leader's
    /// commit index once raft-rs confirms it.
    LeaderCommit {
        tx: oneshot::Sender<Result<u64>>,
    },
    /// ReadIndex for the leadership itself: resolve `tx` with the term and
    /// leader the driver holds once a quorum confirms the round.
    ConfirmLeader {
        tx: oneshot::Sender<Result<TermLeader>>,
    },
    /// Resolve `tx` once the local state machine has applied through
    /// `index`. The second half of ReadIndex, offered on its own to callers
    /// that already know the index they need: a write forwarded to the
    /// leader, and a read that must observe this node's own writes.
    AwaitApplied {
        index: u64,
        tx: oneshot::Sender<Result<()>>,
    },
    /// Read the current raft membership — voters, learners, and which
    /// learners have caught up ([`Membership`]) — from the
    /// `ProgressTracker`.  A cheap point read used by the JoinZone handler
    /// to classify an incoming join and decide promotion statelessly,
    /// without holding the RPC open to wait for catch-up.
    Membership {
        tx: oneshot::Sender<Membership>,
    },
    /// Capture applied membership and its address records in one actor turn.
    #[cfg(all(feature = "grpc", has_protos))]
    MemberAddressView {
        tx: oneshot::Sender<Result<MemberAddressView>>,
    },
}

// ---------------------------------------------------------------------------
// ZoneConsensus — the public HANDLE (Clone + Send + Sync)
// ---------------------------------------------------------------------------

/// The public API for Raft operations.
///
/// All mutating operations (step, propose, campaign) go through an internal
/// `mpsc` channel to the [`ZoneConsensusDriver`] actor. Read operations (role,
/// term, leader_id) use atomic cached values updated by the driver after
/// each `advance()`. State machine reads use a shared `Arc<RwLock<S>>`.
///
/// This type is `Clone + Send + Sync` and can be freely shared across
/// gRPC handlers, kernel internals, and other contexts.
/// Transport context for transparent leader forwarding.
///
/// When a follower receives a propose(), instead of returning NotLeader,
/// it forwards the command to the leader via gRPC. This makes propose()
/// work correctly regardless of which node the caller is connected to.
///
/// Optional: embedded/single-node mode sets this to None (no forwarding).
#[cfg(all(feature = "grpc", has_protos))]
#[derive(Clone)]
struct ForwardContext {
    client_pool: RaftClientPool,
    peers: SharedPeerMap,
    zone_id: String,
    /// Cached API-level client for leader forwarding.
    /// Lazily connected on first use, evicted and reconnected on error.
    /// `Arc<tokio::sync::Mutex<..>>` so `ForwardContext` stays Clone + Send.
    cached_api_client: std::sync::Arc<tokio::sync::Mutex<Option<crate::transport::ForwardClient>>>,
}

pub struct ZoneConsensus<S: StateMachine + 'static> {
    /// Bounded channel sender to the driver actor.
    /// Capacity: [`DRIVER_CHANNEL_CAPACITY`]. Provides backpressure when
    /// the driver cannot keep up with incoming messages.
    msg_tx: mpsc::Sender<RaftMsg>,
    /// Shared state machine for read-only queries (no channel needed).
    state_machine: Arc<RwLock<S>>,
    /// Node configuration.
    config: RaftConfig,
    metadata_reader_preparation: Arc<tokio::sync::Mutex<()>>,
    member_reader_mask: Arc<AtomicU16>,
    required_member_readers: Arc<AtomicU16>,
    storage_upgrade: super::StorageUpgrade,
    file_format_active: Arc<AtomicBool>,
    /// Cached leader ID, updated by driver after each advance().  SSOT
    /// for [`Self::is_leader`] — `is_leader() = leader_id() == Some(self.id)`.
    cached_leader_id: Arc<AtomicU64>,
    /// Cached term, updated by driver after each advance().
    cached_term: Arc<AtomicU64>,
    /// Cached raft log commit index, updated by driver after each advance().
    /// Monotonically non-decreasing — grows with every committed entry.
    cached_commit_index: Arc<AtomicU64>,
    /// Cached raft log last index, updated by driver after each advance().
    /// Used by the transport layer to reject impossible leader commit hints
    /// before they reach raft-rs and trip its commit range assertion.
    cached_last_index: Arc<AtomicU64>,
    /// Cached membership (raft-rs SSOT: `ProgressTracker`),
    /// mirrored by the driver via `refresh_cached_status_from_raw_node`
    /// on every advance().  SSOT-clean for [`Self::voters`] — the RPC
    /// surface (`GetClusterInfo.config.voters`) reflects the authoritative
    /// raft ConfState, NOT the transport-layer peer address book (which
    /// is a superset containing learners, witnesses, and stale
    /// wipe-rejoin ghosts).
    cached_membership: Arc<parking_lot::RwLock<MembershipSnapshot>>,
    /// Last contact from the current leader, written by the driver.
    leader_contact: Arc<LeaderContact>,
    /// Replication observations published by the driver (memory only).
    replication: Arc<parking_lot::RwLock<ReplicationView>>,
    /// The highest index a write submitted through this node is known to
    /// have committed at, over the life of this process — the session
    /// token for read-your-writes. A forwarded write records the index the
    /// leader applied it at; a local read waits until the state machine has
    /// applied through it ([`Self::own_writes_visible`]). Memory only: the
    /// write itself is durable in the log.
    own_write_floor: Arc<AtomicU64>,
    /// Released by the state machine or its driver after application.
    /// Commit can advance before these state changes are visible.
    applied_index_atom: Arc<AtomicU64>,
    /// EC replication WAL (None for witness nodes that don't store data).
    replication_log: Option<Arc<ReplicationLog>>,
    /// Transport context for forwarding proposals to the leader.
    /// None in embedded/single-node mode.
    #[cfg(all(feature = "grpc", has_protos))]
    forward_ctx: Option<ForwardContext>,
    /// When this group last could not take up a newer format. Creates use the
    /// released command for a while after that without asking again.
    #[cfg(all(feature = "grpc", has_protos))]
    upgrade_declined: Arc<parking_lot::Mutex<Option<std::time::Instant>>>,
    /// Unified apply-side observer list — cached at construction so sync
    /// callers (kernel federation-mount install, ``ZoneMetaStore::new``
    /// DCache coherence) can register observers without holding the
    /// state-machine's async RwLock. Elements are
    /// [`super::state_machine::ApplyObserver`] (`(dedup_key, cb)`); only
    /// Vec mutations serialize through the inner lock. Keyed observers
    /// replace by key and scoped subscriptions unregister on drop. Each fires
    /// on every
    /// committed metadata-path command (mount wiring, DCache
    /// invalidation, A2A / auth-cache eviction all share this one spine).
    apply_observers_slot:
        Option<Arc<parking_lot::RwLock<Vec<super::state_machine::ApplyObserver>>>>,
    /// Shared advisory-lock state, cached at construction so sync
    /// callers (kernel ``DistributedLocks::new`` invoked from inside the
    /// mount-apply callback that fires on a tokio worker thread) can
    /// adopt the SSOT Arc without going through ``state_machine`` 's
    /// async ``RwLock`` — ``RwLock::blocking_read`` panics from inside a
    /// tokio runtime, which is exactly the call site that needed it.
    ///
    /// Capturing here is sound because the underlying ``Arc<Mutex<LockState>>``
    /// identity stays constant for the life of the state machine; only
    /// inner contents change (snapshot restore replaces ``*guard``, not
    /// the Arc). State machines without advisory state (witness, tests)
    /// leave this ``None`` and ``advisory_state_blocking`` is unreachable
    /// for them.
    advisory_handle: Option<Arc<parking_lot::Mutex<super::state_machine::LockState>>>,
}

#[cfg(all(feature = "grpc", has_protos))]
impl ZoneConsensus<super::FullStateMachine> {
    pub(crate) async fn confirmed_file_view(
        &self,
    ) -> Result<Option<super::file_versions::FileView>> {
        self.confirmed_read(|state| state.selected_file_view())
            .await
    }

    /// Read the selected installation for every member at this exact canonical data-zone root.
    pub async fn native_sources_at(
        &self,
        root: &str,
    ) -> Result<BTreeMap<u64, kernel::abc::meta_store::NativeMountReceipt>> {
        self.confirmed_read(|state| state.applied_native_sources(root))
            .await
    }

    pub(crate) async fn native_sources_covering(
        &self,
        path: &str,
        lookup: kernel::abc::meta_store::NativeLookup,
    ) -> Result<Option<kernel::abc::meta_store::NativeSources>> {
        self.confirmed_read(|state| self.applied_native_sources_covering(state, path, lookup))
            .await
    }

    pub(crate) fn applied_native_sources_covering(
        &self,
        state: &super::FullStateMachine,
        path: &str,
        lookup: kernel::abc::meta_store::NativeLookup,
    ) -> Result<Option<kernel::abc::meta_store::NativeSources>> {
        let zone = self.forward_ctx.as_ref().map(|ctx| ctx.zone_id.as_str());
        state.native_sources_covering(zone, path, lookup)
    }
}

impl<S: StateMachine + 'static> Clone for ZoneConsensus<S> {
    fn clone(&self) -> Self {
        Self {
            msg_tx: self.msg_tx.clone(),
            state_machine: self.state_machine.clone(),
            config: self.config.clone(),
            metadata_reader_preparation: self.metadata_reader_preparation.clone(),
            member_reader_mask: self.member_reader_mask.clone(),
            required_member_readers: self.required_member_readers.clone(),
            storage_upgrade: self.storage_upgrade.clone(),
            file_format_active: self.file_format_active.clone(),
            cached_leader_id: self.cached_leader_id.clone(),
            cached_term: self.cached_term.clone(),
            cached_commit_index: self.cached_commit_index.clone(),
            cached_last_index: self.cached_last_index.clone(),
            cached_membership: self.cached_membership.clone(),
            leader_contact: self.leader_contact.clone(),
            replication: self.replication.clone(),
            own_write_floor: self.own_write_floor.clone(),
            applied_index_atom: self.applied_index_atom.clone(),
            replication_log: self.replication_log.clone(),
            #[cfg(all(feature = "grpc", has_protos))]
            forward_ctx: self.forward_ctx.clone(),
            #[cfg(all(feature = "grpc", has_protos))]
            upgrade_declined: self.upgrade_declined.clone(),
            apply_observers_slot: self.apply_observers_slot.clone(),
            advisory_handle: self.advisory_handle.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// ZoneConsensusDriver — the private ACTOR (single owner, NOT Clone)
// ---------------------------------------------------------------------------

/// SAFETY: This struct owns the raft-rs `RawNode` **exclusively**.
///
/// DO NOT expose `raw_node` through any public method, add `pub` to any
/// field, or create methods that return references to `raw_node`.
/// Violating this breaks the raft-rs single-owner contract and causes
/// panics under concurrent load.
///
/// See: `"not leader but has new msg after advance"` panic.
///
/// Only the transport loop's single task may call methods on this struct.
pub struct ZoneConsensusDriver<S: StateMachine + 'static> {
    /// PRIVATE — NEVER make pub. raft-rs `RawNode` is NOT thread-safe.
    /// All access must go through the channel ([`RaftMsg`]). Exposing this
    /// field will cause `"not leader but has new msg after advance"` panics.
    raw_node: RawNode<RaftStorage>,
    pending_replication_replies: Vec<Message>,
    installing_snapshot: Option<snapshot_install::InstallingSnapshot>,
    /// Process-local identity and configuration generation for probe results.
    incarnation: Arc<()>,
    membership_epoch: Option<u64>,
    /// Derived from the mandatory Raft reader floor; updated after its commit.
    replica_control_reader_prepared: bool,
    member_reader_mask: Arc<AtomicU16>,
    required_member_readers: Arc<AtomicU16>,
    file_format_active: Arc<AtomicBool>,
    /// Derived from committed state at boot, apply and snapshot installation.
    replica_control_active: bool,
    mount_target_active: bool,
    // Last reader selection proposed by this leader in this term.
    pending_reader_selection: Option<(u64, u64)>,
    /// Shared state machine (shared with handle for reads).
    state_machine: Arc<RwLock<S>>,
    /// Node configuration.
    config: RaftConfig,
    receipts: ProposalReceipts,
    /// The inherited prefix or latest zone decision admitted in this leadership term.
    #[cfg(all(feature = "grpc", has_protos))]
    zone_decision_prefix: Option<(u64, u64)>,
    last_waiter_cleanup: Instant,
    /// Linearizable reads in admission order within this driver incarnation.
    pending_reads_by_ctx: BTreeMap<ReadContext, PendingRead>,
    /// Callers waiting for the local state machine to apply through an
    /// index: ReadIndex reads once their `ReadState` names it, and
    /// [`RaftMsg::AwaitApplied`]. Released after every apply and every
    /// snapshot install.
    applied_waiters: Vec<(u64, oneshot::Sender<Result<()>>)>,
    /// Requests that read or change this leader's configuration, held while
    /// it applies the log it was elected with.
    held_for_term_opening: Vec<term_opening::HeldRequest>,
    /// Local application progress shared with the handle and applied waiters.
    applied_index_atom: Arc<AtomicU64>,
    driver_publishes_applied: bool,
    /// Node, driver incarnation and monotonic request sequence.
    read_request_ids: ReadRequestIds,
    /// Proposal ID counter (shared with handle for ID generation).
    proposal_id: Arc<AtomicU64>,
    /// Last tick time.
    last_tick: Instant,
    /// The latest round, for the transport loop to report.
    round: Round,
    /// A failed persistence/apply cut requires reopening the durable log.
    failed: bool,
    /// Bounded channel receiver — messages from the handle.
    msg_rx: mpsc::Receiver<RaftMsg>,
    /// Cached leader ID (shared with handle for reads).
    cached_leader_id: Arc<AtomicU64>,
    /// Cached term (shared with handle for reads).
    cached_term: Arc<AtomicU64>,
    /// Cached commit index (shared with handle for reads).
    cached_commit_index: Arc<AtomicU64>,
    /// Cached last log index (shared with handle for transport validation).
    cached_last_index: Arc<AtomicU64>,
    /// Cached membership shared with the handle for status and authorization.
    cached_membership: Arc<parking_lot::RwLock<MembershipSnapshot>>,
    /// Last contact from the current leader, shared with the handle.
    leader_contact: Arc<LeaderContact>,
    /// Replication observations, shared with the handle.
    replication: Arc<parking_lot::RwLock<ReplicationView>>,
    /// A follower's outstanding ReadIndex for the leader's commit index.
    commit_probe: CommitProbe,
    /// Shared peer map whose registered layer this driver derives from the
    /// applied member-address records. Set by `set_peer_map()` before the
    /// transport loop starts.
    #[cfg(all(feature = "grpc", has_protos))]
    peer_map: Option<SharedPeerMap>,
    /// Whether this node dials peers over TLS (the cluster's SSOT, from the
    /// registry). Set alongside `peer_map`; schemes each recorded bare
    /// `host:port` into the matching `http`/`https` dial endpoint — under
    /// mTLS a plaintext dial cannot complete the handshake.
    #[cfg(all(feature = "grpc", has_protos))]
    dial_uses_tls: bool,
    /// Set at construction, after a snapshot install, and when an applied
    /// batch holds a member-address command or a ConfChange; cleared by
    /// [`Self::refresh_registered_routes`]. Ordinary applies never set it.
    #[cfg(all(feature = "grpc", has_protos))]
    routes_stale: bool,
    /// EC replication WAL (shared with handle via Arc).
    /// Used by the transport loop for EC background replication.
    replication_log: Option<Arc<ReplicationLog>>,
    /// SC raft-log compaction trigger: once this many entries have been applied
    /// since the last snapshot, the ready loop snapshots the (bounded, post-P1)
    /// state machine at the applied index and compacts the log up to its
    /// catch-up tail — bounding the log + join transfer. `0` disables it (unbounded log, the pre-P2
    /// behaviour). High default so only high-append zones (streams) ever cross
    /// it; low-churn metadata/lock zones never compact. From
    /// `NEXUS_SC_SNAPSHOT_THRESHOLD`.
    snapshot_threshold: u64,
    /// How long a peer may go without progress before compaction stops
    /// keeping the log for it: [`PROGRESS_WINDOW`].
    progress_window: Duration,
    /// Set when a `ConfChange` applies, cleared when a snapshot is created.
    /// Forces a snapshot refresh (independent of the size threshold) on the next
    /// ready after a membership change, so a freshly-joined member always
    /// receives a snapshot whose `conf_state` INCLUDES it. raft-rs
    /// (`Raft::restore`) discards a snapshot that omits the recipient — a stale
    /// snapshot from before the join would be ignored and strand the joiner in
    /// `Snapshot` state forever. The stored snapshot's membership must never lag
    /// the log's.
    membership_changed_since_snapshot: bool,
    /// Last log index at the most recent snapshot (0 = none yet). A cheap,
    /// in-memory trigger gate: the common no-compaction ready pays only an
    /// atomic `cached_last_index` load + a subtraction here, never a redb read
    /// or state-machine lock — so the compaction machinery adds no measurable
    /// latency to the ready loop. Advisory (over-triggers, since `last_index >=
    /// applied`); the authoritative applied-since-snapshot check runs only past
    /// this gate. Updated on snapshot create AND on inbound snapshot install.
    last_index_at_snapshot: u64,
}

// ---------------------------------------------------------------------------
// ZoneConsensus (handle) implementation
// ---------------------------------------------------------------------------

fn configuration_change(entry: &Entry) -> Result<ConfChangeV2> {
    use protobuf::Message as _;
    use raft_proto::ConfChangeI;
    if entry.get_entry_type() == EntryType::EntryConfChangeV2 {
        return ConfChangeV2::parse_from_bytes(&entry.data)
            .map_err(|e| RaftError::Serialization(e.to_string()));
    }
    let change = ConfChange::parse_from_bytes(&entry.data)
        .map_err(|e| RaftError::Serialization(e.to_string()))?;
    Ok(change.into_v2())
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Create a new Raft node, returning a (handle, driver) pair.
    ///
    /// The **handle** is Clone + Send + Sync and should be shared with gRPC
    /// handlers, kernel code, etc. The **driver** must be passed to the transport
    /// loop which will call [`ZoneConsensusDriver::process_messages`] and
    /// [`ZoneConsensusDriver::advance`] sequentially from a single task.
    ///
    /// A fresh founding store starts with its local voter. Existing stores
    /// recover their committed membership before publishing the handle.
    pub fn new(
        config: RaftConfig,
        storage: RaftStorage,
        mut state_machine: S,
        replication_log: Option<Arc<ReplicationLog>>,
    ) -> Result<(Self, ZoneConsensusDriver<S>)> {
        let mut raft_config = config.to_raft_config();
        raft_config
            .validate()
            .map_err(|e| RaftError::Config(e.to_string()))?;
        config
            .membership_policy
            .validate_storage(&config, &storage, &state_machine)?;
        if !config.skip_bootstrap && state_machine.last_applied_index() == 0 {
            storage.bootstrap_empty_store(config.id, None, None)?;
        }
        let logger = Logger::root(slog::Discard, o!());
        raft_config.applied = recovery::recover(&config, &storage, &mut state_machine, &logger)?;

        // Create the raw node
        let mut raw_node = RawNode::new(&raft_config, storage, &logger)
            .map_err(|e| RaftError::Raft(e.to_string()))?;
        // A zone whose only voter is this node has no leader to wait for, so
        // the node leads from here on. Its whole log is on disk and recovery
        // has applied everything committed, which is what raft-rs requires of
        // a member that wins an election on its own vote. A witness votes and
        // never leads.
        if !config.is_witness && voter_ids_from_raw_node(&raw_node) == [config.id] {
            raw_node
                .campaign()
                .map_err(|e| RaftError::Raft(e.to_string()))?;
        }

        // Capture the apply-side observer slot BEFORE moving
        // state_machine into the async RwLock — once inside, only async
        // callers can touch it, but ``ZoneConsensus::apply_observers_slot``
        // / ``register_apply_observer`` are called from sync contexts
        // (kernel federation-mount install, DCache coherence).
        let apply_observers_slot = state_machine.apply_observers_slot();
        // And for the advisory-lock state Arc — captured here so
        // ``advisory_state_blocking`` returns the SSOT Arc directly
        // without ``RwLock::blocking_read`` (which panics from inside
        // a tokio runtime, e.g. the mount-apply callback that
        // constructs ``DistributedLocks::new``).
        let advisory_handle = state_machine.advisory_handle();
        // Full state machines publish directly. For other implementations the
        // driver publishes their recovered position and each completed apply batch.
        let shared_progress = state_machine.last_applied_shared();
        let driver_publishes_applied = shared_progress.is_none();
        let applied_index_atom = shared_progress
            .unwrap_or_else(|| Arc::new(AtomicU64::new(state_machine.last_applied_index())));

        // Shared state.  The cached atoms exist so sync callers (boot
        // `bootstrap_or_join_zone`, doctor, stats) can read raft state
        // without acquiring the raw_node lock.  They are refreshed by
        // the driver loop's `update_cached_status` AFTER every ready
        // is acknowledged (post-storage write), which makes them lag
        // durability — never lead it.
        //
        // Seed from `raw_node` BEFORE constructing the driver: on a
        // freshly opened storage with persisted entries (snapshot
        // installed during a prior `nexusd-cluster join`, or routine
        // restart), `RawNode::new` already restored `raft_log` from
        // `Storage::initial_state` / `Storage::last_index`.  Leaving
        // the atoms at 0 until the first ready tick creates a window
        // where `last_log_index()` lies to sync callers, breaking
        // `check_zone_resumable`'s "log_last >= 1 implies state
        // durable past bootstrap milestone" invariant against the
        // legitimate just-loaded case.  One call to the SSOT mapping
        // helper pins all four atoms to truth from t=0.  For a zone's
        // only voter that truth includes the election above: its term
        // and the entry that opens it, which the first round writes.
        let group_readers = state_machine.required_member_readers()?;
        let mount_target_active = state_machine.mount_target_initialized()?;
        let file_format_active = Arc::new(AtomicBool::new(state_machine.file_format_enabled()?));
        let replica_control_active = state_machine.replica_control_activation()?.is_some();
        let state_machine = Arc::new(RwLock::new(state_machine));
        let proposal_id = Arc::new(AtomicU64::new(0));
        let cached_leader_id = Arc::new(AtomicU64::new(0));
        let cached_term = Arc::new(AtomicU64::new(0));
        let cached_commit_index = Arc::new(AtomicU64::new(0));
        let cached_last_index = Arc::new(AtomicU64::new(0));
        let cached_membership = Arc::new(parking_lot::RwLock::new(MembershipSnapshot::default()));
        let leader_contact = Arc::new(LeaderContact::new());
        let replication = Arc::new(parking_lot::RwLock::new(ReplicationView::default()));
        refresh_cached_status_from_raw_node(
            &raw_node,
            &cached_leader_id,
            &cached_term,
            &cached_commit_index,
            &cached_last_index,
            &cached_membership,
        );

        // Bounded channel with backpressure
        let (msg_tx, msg_rx) = mpsc::channel(DRIVER_CHANNEL_CAPACITY);

        let required_member_readers = Arc::new(AtomicU16::new(
            raw_node.store().membership_reader_baseline()? | group_readers,
        ));
        let member_reader_mask = Arc::new(AtomicU16::new(raw_node.store().member_reader_mask()?));
        let handle = ZoneConsensus {
            metadata_reader_preparation: Arc::new(tokio::sync::Mutex::new(())),
            member_reader_mask: member_reader_mask.clone(),
            required_member_readers: required_member_readers.clone(),
            storage_upgrade: raw_node.store().upgrade_policy(),
            file_format_active: file_format_active.clone(),
            msg_tx,
            state_machine: state_machine.clone(),
            config: config.clone(),
            cached_leader_id: cached_leader_id.clone(),
            cached_term: cached_term.clone(),
            cached_commit_index: cached_commit_index.clone(),
            cached_last_index: cached_last_index.clone(),
            cached_membership: cached_membership.clone(),
            leader_contact: leader_contact.clone(),
            replication: replication.clone(),
            own_write_floor: Arc::new(AtomicU64::new(0)),
            applied_index_atom: applied_index_atom.clone(),
            replication_log,
            #[cfg(all(feature = "grpc", has_protos))]
            forward_ctx: None,
            #[cfg(all(feature = "grpc", has_protos))]
            upgrade_declined: Arc::default(),
            apply_observers_slot,
            advisory_handle,
        };

        // Seed the compaction gate from any persisted snapshot so a restarted,
        // previously-compacted node's gate is correct with no warm-up window.
        let init_snap_index = raw_node
            .store()
            .first_index_impl()
            .map(|f| f.saturating_sub(1))
            .unwrap_or(0);

        let replica_control_reader_prepared = raw_node.store().replica_control_reader_required()?;
        let read_request_ids = ReadRequestIds::new(config.id);
        let driver = ZoneConsensusDriver {
            pending_replication_replies: Vec::new(),
            installing_snapshot: None,
            raw_node,
            incarnation: Arc::new(()),
            membership_epoch: Some(0),
            replica_control_reader_prepared,
            member_reader_mask,
            required_member_readers,
            file_format_active,
            replica_control_active,
            mount_target_active,
            pending_reader_selection: None,
            state_machine,
            config,
            receipts: ProposalReceipts::default(),
            #[cfg(all(feature = "grpc", has_protos))]
            zone_decision_prefix: None,
            last_waiter_cleanup: Instant::now(),
            round: Round::default(),
            pending_reads_by_ctx: BTreeMap::new(),
            applied_waiters: Vec::new(),
            held_for_term_opening: Vec::new(),
            applied_index_atom,
            driver_publishes_applied,
            read_request_ids,
            proposal_id,
            last_tick: Instant::now(),
            failed: false,
            msg_rx,
            cached_leader_id,
            cached_term,
            cached_commit_index,
            cached_last_index,
            cached_membership,
            leader_contact,
            replication,
            commit_probe: CommitProbe::default(),
            #[cfg(all(feature = "grpc", has_protos))]
            peer_map: None,
            #[cfg(all(feature = "grpc", has_protos))]
            dial_uses_tls: false,
            #[cfg(all(feature = "grpc", has_protos))]
            routes_stale: true,
            replication_log: handle.replication_log.clone(),
            snapshot_threshold: std::env::var("NEXUS_SC_SNAPSHOT_THRESHOLD")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(DEFAULT_SC_SNAPSHOT_THRESHOLD),
            progress_window: PROGRESS_WINDOW,
            membership_changed_since_snapshot: false,
            last_index_at_snapshot: init_snap_index,
        };

        Ok((handle, driver))
    }

    /// Set the forwarding context for transparent leader forwarding.
    ///
    /// Called by `setup_zone()` after creating the transport loop.
    /// Once set, `propose()` on a follower will forward to the leader
    /// via gRPC instead of returning `NotLeader`.
    #[cfg(all(feature = "grpc", has_protos))]
    pub fn set_forward_ctx(
        &mut self,
        client_pool: RaftClientPool,
        peers: SharedPeerMap,
        zone_id: String,
    ) {
        self.forward_ctx = Some(ForwardContext {
            client_pool,
            peers,
            zone_id,
            cached_api_client: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
        });
    }

    /// Get the node ID.
    pub fn id(&self) -> u64 {
        self.config.id
    }

    /// Get the node configuration.
    pub fn config(&self) -> &RaftConfig {
        &self.config
    }

    /// Check if this is a witness node.
    pub fn is_witness(&self) -> bool {
        self.config.is_witness
    }

    /// Check if this node is the leader (atomic read, no channel).
    ///
    /// SSOT — derives from [`Self::leader_id`].  raft-rs's invariant is
    /// `raft.leader_id == raft.id` iff `state == Leader`, so a single
    /// `cached_leader_id` atomic carries the full "am I leader" signal.
    /// Both `is_leader()` and `leader_id()` read the same atomic, so no
    /// caller of either ever observes an inconsistent view.
    pub fn is_leader(&self) -> bool {
        self.leader_id() == Some(self.config.id)
    }

    /// Get the current leader ID (atomic read, no channel).
    ///
    /// Companion to [`Self::is_leader`] — both read from
    /// `cached_leader_id` so they always agree.  `Some(self.id)` ↔
    /// `is_leader() == true`.
    pub fn leader_id(&self) -> Option<u64> {
        let leader = self.cached_leader_id.load(Ordering::Relaxed);
        if leader == 0 {
            None
        } else {
            Some(leader)
        }
    }

    /// Resolve the current leader ID through the forward-context
    /// peer_map into an operator-form address hint (`host:port`), or
    /// `None` if the leader is unknown, its address hasn't been
    /// learned yet, or there is no forward-context (embedded/single-
    /// node mode).
    ///
    /// Used by every `RaftError::NotLeader { leader_hint }`
    /// construction site inside `ZoneConsensus` to avoid leaking the
    /// raw u64 through the error's Display.  See
    /// [`crate::raft::RaftError::NotLeader`] for the rationale.
    #[cfg(all(feature = "grpc", has_protos))]
    fn leader_hint_addr(&self) -> Option<String> {
        let id = self.leader_id()?;
        let ctx = self.forward_ctx.as_ref()?;
        ctx.peers
            .read()
            .ok()?
            .route(id)
            .map(|addr| addr.to_operator_str())
    }

    /// Non-grpc build: no forward-context exists, so we cannot resolve
    /// the leader id to an address.  Return `None` — the operator sees
    /// the raw `NotLeader` variant without a hint, which is honest
    /// (single-node builds never actually forward).
    #[cfg(not(all(feature = "grpc", has_protos)))]
    fn leader_hint_addr(&self) -> Option<String> {
        None
    }

    /// Block until this node becomes leader of the zone, or `timeout`
    /// elapses.  Returns `true` if leader, `false` on timeout.
    ///
    /// SSOT for the "is_leader poll with sleep" primitive — both
    /// `ZoneHandle::wait_for_leader` and any raft-internal helper that
    /// proposes only as the leader (e.g. `share_subtree_core` to its
    /// destination zone) call into here.  Keeps the polling shape
    /// (atomic read + 50 ms sleep) in one place, identical to the
    /// atomic that `submit_to_channel` checks — so a successful
    /// `wait_for_leader` return is guaranteed to see `is_leader()=true`
    /// at the next propose, modulo leadership being lost cluster-wide
    /// (impossible for a 1-voter zone, normal retry path otherwise).
    pub fn wait_for_leader(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if self.is_leader() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.is_leader()
    }

    /// Get the current term (atomic read, no channel).
    pub fn term(&self) -> u64 {
        self.cached_term.load(Ordering::Relaxed)
    }

    /// Time since this node last received a message from its current
    /// leader: zero on the leader itself, `None` before the first contact
    /// since this zone became resident. Memory only, never persisted.
    pub fn leader_contact_age(&self) -> Option<Duration> {
        if self.is_leader() {
            Some(Duration::ZERO)
        } else {
            self.leader_contact.age()
        }
    }

    /// Snapshot of the current voter set (raft-rs SSOT).
    ///
    /// Reads from `cached_membership`, mirrored by the driver's
    /// `refresh_cached_status_from_raw_node` post-advance — same
    /// eventual-consistency semantics as [`Self::leader_id`] and
    /// [`Self::term`].  Consumers: `ZoneApiService::GetClusterInfo`
    /// (populates the RPC's `config.voters`).
    ///
    /// SSOT contract: the returned set is the union of `voters` and
    /// `voters_outgoing` (joint-config-safe), sorted+deduped.
    /// Learners are deliberately excluded — they must never count
    /// toward quorum, and `GetClusterInfo.config.voters` must reflect
    /// only quorum-eligible members.
    pub fn voters(&self) -> Vec<u64> {
        self.cached_membership.read().voters.clone()
    }

    /// Replication membership mirrored from the same authoritative tracker.
    /// This point read keeps network ingress independent of the actor channel.
    #[cfg(all(feature = "grpc", has_protos))]
    pub fn is_replication_member(&self, node_id: u64) -> bool {
        !self.msg_tx.is_closed()
            && self
                .cached_membership
                .read()
                .members
                .binary_search(&node_id)
                .is_ok()
    }

    /// Whether `peers` and this node are exactly the zone's members, voters,
    /// learners and witnesses alike. A list of routes cannot show by itself
    /// that a member has none.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn covers_membership(&self, peers: impl Iterator<Item = u64>) -> bool {
        let mut named: Vec<_> = peers.chain(std::iter::once(self.id())).collect();
        named.sort_unstable();
        named.dedup();
        let membership = self.cached_membership.read();
        !self.msg_tx.is_closed() && membership.initialized && membership.members == named
    }

    /// Whether this replica's configuration names this node and no other
    /// member, voter or learner: no other node holds a replica of the zone.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn is_only_member(&self) -> bool {
        self.cached_membership.read().members == [self.id()]
    }

    /// Get the current raft log commit index (atomic read, no channel).
    /// Monotonically non-decreasing; grows each time a log entry commits.
    /// Zero until the driver has executed at least one advance().
    ///
    /// **Do not gate reads on this value.** It reflects
    /// ``raft_log.committed`` which raft-rs can advance via ``step()``
    /// ahead of the next ``advance()``/``apply_entries`` call — meaning
    /// there is a short window where ``commit_index > applied_index``
    /// and the state machine does not yet reflect the latest entry.
    /// Consult ``applied_index()`` when the caller needs "the state
    /// machine has actually applied X" (sys_stat, list, linearizable
    /// replication checks).
    pub fn commit_index(&self) -> u64 {
        self.cached_commit_index.load(Ordering::Relaxed)
    }

    /// Get the current raft log last index (atomic read, no channel).
    ///
    /// This is a transport-safety hint, not a linearizability signal. It lets
    /// inbound raft RPC handling avoid passing a leader commit index beyond
    /// the local log into raft-rs while a fresh joiner is waiting for snapshot
    /// catch-up.
    pub fn last_index(&self) -> u64 {
        self.cached_last_index.load(Ordering::Relaxed)
    }

    /// Get the highest raft log index that has actually been applied to
    /// the state machine (atomic read, no channel).
    ///
    /// An acquire load observes the state-machine effects through this index.
    /// Machines with a shared progress counter publish directly during apply.
    /// The driver publishes other machines' progress after each successful batch.
    pub fn applied_index(&self) -> u64 {
        self.applied_index_atom.load(Ordering::Acquire)
    }

    /// Wait until the local state machine has applied through `index`, or
    /// `deadline` passes. `Err` carries the applied index reached.
    ///
    /// The applied index is the SSOT for "visible on this node"; the commit
    /// index is not — raft-rs can advance it in `step` before the entries are
    /// applied. Waiting is served by the driver's applied-waiter list, the
    /// same one a ReadIndex read waits in, so it costs no polling.
    pub async fn await_applied(
        &self,
        index: u64,
        deadline: tokio::time::Instant,
    ) -> std::result::Result<(), u64> {
        if self.applied_index() < index {
            let (tx, rx) = oneshot::channel();
            let registered = tokio::time::timeout_at(
                deadline,
                self.msg_tx.send(RaftMsg::AwaitApplied { index, tx }),
            )
            .await;
            if matches!(registered, Ok(Ok(()))) {
                let _ = tokio::time::timeout_at(deadline, rx).await;
            }
        }
        let applied = self.applied_index();
        if applied >= index {
            Ok(())
        } else {
            Err(applied)
        }
    }

    /// Whether this replica has applied every write submitted through this
    /// node so far. Two atomic loads: the fast path of
    /// [`Self::own_writes_visible`].
    #[inline]
    pub fn own_writes_applied(&self) -> bool {
        self.applied_index() >= self.own_write_floor.load(Ordering::Acquire)
    }

    /// Read-your-writes barrier for a read served from this replica.
    ///
    /// A write submitted through this node records the index it committed at
    /// (`own_write_floor`); a read that follows waits here, bounded by
    /// [`REPLICA_READ_BUDGET`], until the state machine has applied through
    /// it, and otherwise fails with [`RaftError::ReplicaBehind`] rather than
    /// answering from state that predates the caller's own write. A replica
    /// that has applied them answers immediately, with no network round trip
    /// — unlike ReadIndex ([`Self::read_linearizable`]), which asks the leader
    /// on every read and also orders reads after OTHER nodes' writes.
    pub async fn own_writes_visible(&self) -> Result<()> {
        if self.own_writes_applied() {
            return Ok(());
        }
        let required = self.own_write_floor.load(Ordering::Acquire);
        self.await_applied(required, tokio::time::Instant::now() + REPLICA_READ_BUDGET)
            .await
            .map_err(|applied| {
                let total = self
                    .replication
                    .write()
                    .replica_behind
                    .record(Instant::now());
                self.log_visibility_refusal("ReplicaBehind", total, Some(required), applied);
                RaftError::ReplicaBehind { required, applied }
            })
    }

    fn log_visibility_refusal(
        &self,
        reason: &str,
        total: Option<u64>,
        required: Option<u64>,
        applied: u64,
    ) {
        if let Some(total) = total {
            #[cfg(all(feature = "grpc", has_protos))]
            let zone = self.forward_ctx.as_ref().map(|ctx| ctx.zone_id.as_str());
            #[cfg(not(all(feature = "grpc", has_protos)))]
            let zone: Option<&str> = None;
            tracing::warn!(
                node_id = self.id(),
                zone,
                reason,
                refusals_total = total,
                required_index = required,
                applied_index = applied,
                "Raft local visibility deadline reached"
            );
        }
    }

    /// What this node observes about replication: per-peer progress on the
    /// leader, the leader's commit index and this replica's stall on a
    /// follower. Memory only.
    pub fn replication(&self) -> ReplicationStatus {
        self.replication.read().status(Instant::now())
    }

    /// Clone the state-machine's unified apply-side observer slot so a
    /// downstream consumer can ``push`` an observer that fires on every
    /// committed metadata-path command. Returns ``None`` for state
    /// machines that don't expose a slot (e.g. witness) — callers should
    /// treat ``None`` as "coherence is caller's responsibility" and skip
    /// the install.
    ///
    /// Most callers should prefer [`Self::register_apply_observer`],
    /// which encapsulates the ``push`` + ``None``-on-witness handling.
    pub fn apply_observers_slot(
        &self,
    ) -> Option<Arc<parking_lot::RwLock<Vec<super::state_machine::ApplyObserver>>>> {
        self.apply_observers_slot.clone()
    }

    /// Register an observer for the lifetime of this consensus instance.
    /// Every committed metadata command notifies observers in registration
    /// order. Each observer selects the command variants it handles.
    /// Witness state machines have no observer slot.
    pub fn register_apply_observer(
        &self,
        cb: Arc<dyn Fn(&super::state_machine::AppliedEntry) + Send + Sync>,
    ) {
        if let Some(slot) = self.apply_observers_slot.as_ref() {
            slot.write().push((None, cb));
        }
    }

    /// Register an observer owned by the returned runtime subscription.
    /// Dropping it removes this registration. An in-flight notification owns
    /// its snapshot and can finish after the subscription is dropped.
    #[must_use = "Keep the subscription for the lifetime of the observer"]
    pub fn subscribe_apply_observer<F>(&self, cb: F) -> Option<super::ApplySubscription>
    where
        F: Fn(&super::state_machine::AppliedEntry) + Send + Sync + 'static,
    {
        let slot = self.apply_observers_slot.as_ref()?;
        let cb: Arc<dyn Fn(&super::state_machine::AppliedEntry) + Send + Sync> = Arc::new(cb);
        self.register_apply_observer(Arc::clone(&cb));
        Some(super::ApplySubscription::new(slot, cb))
    }

    /// Register a **keyed** apply-side observer: registering again with
    /// the same `key` replaces the prior one (dropped under the same
    /// write lock before the push), so the observer stays a singleton
    /// across re-installs. Used by federation-mount wiring, which is
    /// re-installed 7+ times per zone (boot resume / join / mount /
    /// rewire) and must NOT accumulate — the pre-unification code held
    /// it in a single ``Option`` slot and overwrote. ``None`` slot
    /// (witness state machine) is a silent no-op.
    pub fn register_keyed_apply_observer(
        &self,
        key: &'static str,
        cb: Arc<dyn Fn(&super::state_machine::AppliedEntry) + Send + Sync>,
    ) {
        if let Some(slot) = self.apply_observers_slot.as_ref() {
            let mut guard = slot.write();
            guard.retain(|(k, _)| *k != Some(key));
            guard.push((Some(key), cb));
        }
    }

    /// Stable integer identity of the state machine backing this
    /// ``ZoneConsensus`` (used for dcache coherence fanout).
    ///
    /// Every ``Clone`` of a ``ZoneConsensus`` shares the same state
    /// machine Arc, so this value is equal across clones.
    /// Distinct state machines always yield distinct values (we use
    /// ``Arc::as_ptr`` of the state-machine RwLock — a pointer unique
    /// to the allocation and stable for its lifetime).
    ///
    /// Used by the kernel as the ``coherence_key`` of every
    /// ``ZoneMetaStore`` wrapping this consensus, so apply-side
    /// dcache invalidation can fan out across every crosslink mount
    /// of the same zone.
    pub fn coherence_id(&self) -> usize {
        Arc::as_ptr(&self.state_machine) as *const () as usize
    }

    /// Execute a read-only closure against the state machine.
    ///
    /// This provides safe read access for query operations (e.g., get_metadata)
    /// without going through the Raft log or the channel.
    ///
    /// **Consistency**: this is a *sequential-consistency* read — it
    /// returns whatever the local state machine currently sees,
    /// which on a follower may be behind the leader by up to the
    /// replication lag (ZooKeeper-default style). For a
    /// linearizable read (etcd / TiKV / Consul default), use
    /// [`read_linearizable`](Self::read_linearizable) instead.
    pub async fn with_state_machine<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&S) -> R,
    {
        let sm = self.state_machine.read().await;
        f(&*sm)
    }

    /// Execute a read-only closure against the state machine with
    /// **linearizable consistency** (ReadIndex).
    ///
    /// 1. The driver issues `RawNode::read_index(ctx)` for the newest
    ///    admitted read. Concurrent callers already waiting can share
    ///    its quorum round.
    /// 2. raft-rs sends `MsgReadIndex` to the leader (or, if we
    ///    are the leader, broadcasts a heartbeat quorum to confirm
    ///    we are still leader).
    /// 3. Once the leader confirms, raft-rs emits a `ReadState`
    ///    carrying the leader's `commit_index` as the read index
    ///    and echoing our `request_ctx`.
    /// 4. The driver waits for the local state machine to apply
    ///    entries up to that index, then resolves the caller's
    ///    oneshot.
    /// 5. The caller acquires `state_machine.read()` and runs the
    ///    closure.
    ///
    /// The resulting read observes every write that was committed
    /// cluster-wide before this call was issued. The ordinary path
    /// needs one quorum round and writes no log entry.
    ///
    /// Used by `ZoneMetaStore::get_lock` / `list_locks` so that
    /// `Kernel::lock_get` matches the industry-standard etcd
    /// contract ("reads are linearizable by default") without
    /// paying the full propose round-trip.
    pub async fn read_linearizable<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&S) -> R,
    {
        let state = self.linearizable_state().await?;
        Ok(f(&state))
    }

    async fn linearizable_state(&self) -> Result<RwLockReadGuard<'_, S>> {
        self.applied_read_barrier().await?;
        Ok(self.state_machine.read().await)
    }

    async fn applied_read_barrier(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::ReadIndex { tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn confirmed_read<R>(&self, read: impl FnOnce(&S) -> Result<R>) -> Result<R> {
        let state = bounded_replica_read(self.linearizable_state()).await?;
        read(&state)
    }

    /// Read for a decision the released daemon takes where it has applied.
    ///
    /// A group commits a parent's identity, a declared mount, a grant or a
    /// mount reference only after every member's store holds the reader for
    /// it, which takes the store out of the released format. A store that
    /// keeps that format for the life of this process therefore answers these
    /// decisions in full where this replica has applied. A store that has
    /// left the format, or may leave it, answers at a quorum-confirmed point.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn confirmed_unless_released<R>(
        &self,
        read: impl FnOnce(&S) -> Result<R>,
    ) -> Result<R> {
        if self.storage_upgradable() {
            return self.confirmed_read(read).await;
        }
        self.with_state_machine(read).await
    }

    /// The leader's commit index, confirmed through ReadIndex — the first
    /// half of [`Self::read_linearizable`], without its wait for the local
    /// apply. Every entry the leader had applied before this call is covered.
    pub async fn leader_commit_index(&self) -> Result<u64> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::LeaderCommit { tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }

    /// Execute a mutable closure against the state machine.
    ///
    /// Used for operations like snapshot restore that require `&mut S`.
    pub async fn with_state_machine_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut S) -> R,
    {
        let mut sm = self.state_machine.write().await;
        f(&mut *sm)
    }

    /// Serialize a command and submit it to the driver channel.
    ///
    /// Returns the oneshot receiver for callers that want to wait for commit
    /// (SC path). EC callers simply drop the receiver.
    fn submit_to_channel(
        &self,
        command: &Command,
    ) -> Result<oneshot::Receiver<Result<CommandResult>>> {
        if super::state_machine::volume_identity::writes(command) {
            return Err(RaftError::ProposalRejected(
                "volume identity is assigned at founding".into(),
            ));
        }
        if command.unchecked_zone_decision() {
            return Err(RaftError::ProposalRejected(
                "zone operation update requires a checked journal decision".into(),
            ));
        }
        if command.storage_protocol().is_some() && !matches!(command, Command::FileVersion(_)) {
            return Err(RaftError::Config(
                "command requires its native storage authority".into(),
            ));
        }
        self.enqueue_proposal(command)
    }

    fn enqueue_proposal(
        &self,
        command: &Command,
    ) -> Result<oneshot::Receiver<Result<CommandResult>>> {
        if !self.is_leader() {
            return Err(RaftError::NotLeader {
                leader_hint: self.leader_hint_addr(),
            });
        }

        let (tx, rx) = oneshot::channel();
        let message = if command.is_lock_command() {
            RaftMsg::ProposeAdvisory {
                command: command.clone(),
                tx,
            }
        } else {
            RaftMsg::Propose {
                data: bincode::serialize(command)?,
                file_operation: matches!(command, Command::FileVersion(_)),
                tx,
            }
        };
        self.msg_tx
            .try_send(message)
            .map_err(channel_try_send_err)?;

        Ok(rx)
    }

    /// FixedLocal validates restored history and excludes membership and peer
    /// ingress for its complete lifetime. Its sole voter executes this code.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn supports_conditional_metadata(&self) -> bool {
        self.config.membership_policy == super::MembershipPolicy::FixedLocal
    }

    /// Publish through the existing SC actor on an enforced isolated runtime.
    /// Generic and forwarded proposal doors retain their activation refusal.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn replace_conditional_metadata(
        &self,
        key: String,
        value: Vec<u8>,
        expected: Option<Vec<u8>>,
        incarnation: [u8; 16],
    ) -> Result<CommandResult> {
        let command = Command::WriteVersionedMetadata {
            key,
            value,
            expected,
            incarnation,
        };
        self.submit_storage_command(command, StorageProtocol::ConditionalMetadata)
            .await
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn adopt_protected_metadata(
        &self,
        key: String,
        expected_image: Option<Vec<u8>>,
        incarnation: [u8; 16],
    ) -> Result<CommandResult> {
        self.submit_storage_command(
            Command::AdoptProtectedMetadata {
                key,
                expected_image,
                incarnation,
            },
            StorageProtocol::ConditionalMetadata,
        )
        .await
    }

    #[cfg(all(feature = "grpc", has_protos))]
    async fn submit_storage_command(
        &self,
        command: Command,
        protocol: StorageProtocol,
    ) -> Result<CommandResult> {
        if command.requires_activation_qualification() {
            return Err(RaftError::UnsupportedOperation(
                "protocol activation requires qualified member observation",
            ));
        }
        if command.storage_protocol() != Some(protocol) {
            return Err(RaftError::InvalidState(
                "command belongs to a different storage protocol".into(),
            ));
        }
        let (supported, refusal) = match protocol {
            StorageProtocol::LogCodec(_) | StorageProtocol::MemberReaders => {
                return Err(RaftError::UnsupportedOperation(
                    "member format selection requires a qualified configuration",
                ))
            }
            StorageProtocol::Files => {
                return Err(RaftError::UnsupportedOperation(
                    "file format requires a prepared member configuration",
                ))
            }
            StorageProtocol::ReplicaControl => (
                self.supports_replica_binding().await?,
                "replica binding protocol is not activated",
            ),
            StorageProtocol::ParentMounts => (
                self.config.membership_policy == super::MembershipPolicy::FixedLocal,
                "parent mounts require qualified namespace membership",
            ),
            StorageProtocol::MountReferences => (
                self.config.membership_policy == super::MembershipPolicy::FixedLocal,
                "mount references require qualified target membership",
            ),
            StorageProtocol::ConditionalMetadata | StorageProtocol::RecordLifetime => (
                self.supports_conditional_metadata(),
                "conditional metadata requires fixed local membership",
            ),
            StorageProtocol::SignedCrl => (
                self.supports_signed_crl(),
                "signed CRL control requires fixed local membership",
            ),
        };
        if !supported {
            return Err(RaftError::UnsupportedOperation(refusal));
        }
        self.enqueue_storage(StorageSubmission {
            command,
            protocol,
            configuration: None,
        })
        .await
    }

    #[cfg(all(feature = "grpc", has_protos))]
    async fn enqueue_storage(&self, submission: StorageSubmission) -> Result<CommandResult> {
        if !self.is_leader() {
            return Err(RaftError::NotLeader {
                leader_hint: self.leader_hint_addr(),
            });
        }
        storage_activation::await_storage_commit(self.submit_storage(submission)?).await
    }

    fn submit_storage(
        &self,
        submission: StorageSubmission,
    ) -> Result<oneshot::Receiver<Result<CommandResult>>> {
        let (tx, receiver) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::ProposeStorage { submission, tx })
            .map_err(channel_try_send_err)?;
        Ok(receiver)
    }

    /// The record owner submits through its own admission domain and the
    /// common SC completion path.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn commit_record_storage(&self, command: Command) -> Result<CommandResult> {
        self.submit_storage_command(command, StorageProtocol::RecordLifetime)
            .await
    }

    /// Replica authority has a distinct admission domain. SC completion and
    /// original-operation uncertainty use the common storage submission path.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn commit_replica_control(&self, command: Command) -> Result<CommandResult> {
        self.submit_storage_command(command, StorageProtocol::ReplicaControl)
            .await
    }

    /// CRL authority and revocations commit in their own storage domain.
    #[cfg(all(
        feature = "grpc",
        has_protos,
        any(test, feature = "experimental-domain-join")
    ))]
    pub(crate) async fn commit_crl_control(&self, command: Command) -> Result<CommandResult> {
        self.submit_storage_command(command, StorageProtocol::SignedCrl)
            .await
    }

    /// Replica-control activation does not activate signed-CRL commands.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn supports_signed_crl(&self) -> bool {
        self.supports_conditional_metadata()
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn supports_replica_binding(&self) -> Result<bool> {
        if self.config.membership_policy == super::MembershipPolicy::FixedLocal {
            return Ok(true);
        }
        Ok(self
            .state_machine
            .read()
            .await
            .replica_control_activation()?
            .is_some())
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn rename_metadata(
        &self,
        old_key: String,
        new_key: String,
        is_pas: bool,
    ) -> Result<CommandResult> {
        self.submit_storage_command(
            Command::RenameMetadata {
                old_key,
                new_key,
                is_pas,
            },
            StorageProtocol::ConditionalMetadata,
        )
        .await
    }

    /// Propose a command with Eventual Consistency — fire and forget.
    ///
    /// Submits the command to Raft but does NOT wait for commit confirmation.
    /// The oneshot receiver is dropped immediately, so the driver's
    /// `let _ = proposal.tx.send(Ok(result))` harmlessly discards the result.
    ///
    /// Latency: ~5-10μs (serialize + channel send).
    pub async fn propose_ec(&self, command: Command) -> Result<()> {
        command.validate_ec_submission()?;
        let _rx = self.submit_to_channel(&command)?; // drop receiver
        Ok(())
    }

    /// Propose a command for replication (Strong Consistency).
    ///
    /// `Ok` means the command COMMITTED and this node's state machine has
    /// applied it, so a read here observes it. On the leader both happen
    /// before the proposal resolves. A follower with a forwarding context
    /// forwards the proposal to the leader via the gRPC Propose RPC, then
    /// waits for its own replica to apply through the index the leader
    /// reports; if that does not happen in time the answer is
    /// [`RaftError::CommittedNotVisible`], which carries the leader's result
    /// and the replica's lag — the write is not undone and must not be
    /// re-issued as if it had failed. Without a forwarding context (embedded
    /// mode) a follower returns `NotLeader`.
    ///
    /// # Timeout
    /// Commit and local visibility share one 10-second deadline.
    pub async fn propose(&self, command: Command) -> Result<CommandResult> {
        if let Command::FileVersion(op) = &command {
            if op
                .native_exporter()
                .is_some_and(|member| member != self.id())
            {
                return Err(RaftError::Config(
                    "native export belongs to another member".into(),
                ));
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(PROPOSAL_TIMEOUT_SECS);
        match self.propose_as_leader(&command, deadline).await {
            Err(RaftError::NotLeader { .. }) => self.forward_to_leader(command, deadline).await,
            result => result,
        }
    }

    /// Submit on this node only, in the form its group can take.
    ///
    /// A comparison against an absent row is the create-only command once
    /// every member's store may leave the format the previous release reads.
    /// Until then it stays the comparison that release makes, also when the
    /// group refuses the create-only command after all. The leader decides,
    /// so a member forwards the comparison as its caller wrote it. Log replay
    /// uses the stored command.
    pub(crate) async fn propose_as_leader(
        &self,
        command: &Command,
        deadline: tokio::time::Instant,
    ) -> Result<CommandResult> {
        if let Command::CasSetMetadata {
            key,
            value,
            expected_version: 0,
        } = command
        {
            if self.is_leader() && self.takes_up_create_only().await {
                let create = Command::CreateMetadata {
                    key: key.clone(),
                    value: value.clone(),
                };
                match self.submit_as_leader(&create, deadline).await {
                    // Nothing entered the log, and there is time left to submit.
                    Err(RaftError::ProposalRejected(_))
                        if tokio::time::Instant::now() < deadline
                            && self.keeps_released_creates() => {}
                    result => return result,
                }
            }
        }
        self.submit_as_leader(command, deadline).await
    }

    /// A committed replacement at the same log index proves the previous
    /// attempt never applied, so admission can run again.
    async fn submit_as_leader(
        &self,
        command: &Command,
        deadline: tokio::time::Instant,
    ) -> Result<CommandResult> {
        loop {
            let receipt =
                if let Some(StorageProtocol::LogCodec(reader)) = command.storage_protocol() {
                    self.submit_log_command(reader, command, deadline).await?
                } else {
                    self.submit_to_channel(command)?
                };
            match super::proposal::wait_for_commit(receipt, deadline).await {
                Err(RaftError::ProposalSuperseded { .. })
                    if tokio::time::Instant::now() < deadline => {}
                result => return result,
            }
        }
    }

    /// Report a forwarded command once this replica can see it: record the
    /// index that covers it as this node's read-your-writes floor, then wait
    /// for the local apply until `deadline`.
    ///
    /// A leader that predates `ProposeResponse.applied_index` does not say
    /// which index that is. Its commit index, read after it applied the
    /// command, covers the command too, so it is learned through ReadIndex —
    /// never assumed to be 0, which would report a write visible that this
    /// replica has not applied.
    #[cfg(all(feature = "grpc", has_protos))]
    async fn applied_here(
        &self,
        committed: super::proposal::Committed,
        deadline: tokio::time::Instant,
    ) -> Result<CommandResult> {
        let index = match committed.index {
            Some(index) => Some(index),
            None => tokio::time::timeout_at(deadline, self.leader_commit_index())
                .await
                .ok()
                .and_then(Result::ok),
        };
        let applied = if let Some(index) = index {
            self.own_write_floor.fetch_max(index, Ordering::AcqRel);
            match self.await_applied(index, deadline).await {
                Ok(()) => return Ok(committed.result),
                Err(applied) => applied,
            }
        } else {
            self.applied_index()
        };
        let total = self
            .replication
            .write()
            .committed_not_visible
            .record(Instant::now());
        self.log_visibility_refusal("CommittedNotVisible", total, index, applied);
        Err(RaftError::CommittedNotVisible {
            index,
            applied,
            result: Box::new(committed.result),
        })
    }

    /// Forward a proposal to the current leader via gRPC.
    ///
    /// Returns `NotLeader` if no forwarding context, or if no leader is
    /// known after a bounded wait (transparent initial-election
    /// handling, mirrors etcd's pattern).
    ///
    /// When ``leader_id()`` returns ``None`` the zone's voters are electing:
    /// this member has just joined, or the leader was lost. Waiting here is
    /// cheaper than returning an error and making the caller
    /// (``propose_adjust_counter``, federation RPC handlers) run its own
    /// backoff loop.
    ///
    /// Bound: `LEADER_DISCOVERY_TIMEOUT`. Voters that lose their leader start
    /// an election after `election_tick` to twice that many ticks (1 to 2 s
    /// at the default, longer on a host whose rounds tick late) and settle it
    /// in one round of votes, so the bound covers an election.
    async fn forward_to_leader(
        &self,
        command: Command,
        deadline: tokio::time::Instant,
    ) -> Result<CommandResult> {
        #[cfg(all(feature = "grpc", has_protos))]
        if let Some(ctx) = &self.forward_ctx {
            // Refused here rather than by the leader: a forward the bound
            // cannot carry would fail in transit, reading as an unknown outcome.
            super::message_bound::admit_entry(8 + bincode::serialized_size(&command)? as usize)?;
            let election_deadline = deadline
                .min(tokio::time::Instant::now() + super::proposal::LEADER_DISCOVERY_TIMEOUT);
            while self.leader_id().is_none() {
                if tokio::time::Instant::now() >= election_deadline {
                    return Err(RaftError::NotLeader { leader_hint: None });
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let committed = super::proposal::retry_leader_refusals(
                deadline,
                || self.leader_id(),
                |leader| self.forward_to_leader_once(ctx, leader, &command, deadline),
            )
            .await?;
            return self.applied_here(committed, deadline).await;
        }
        #[cfg(not(all(feature = "grpc", has_protos)))]
        let _ = (command, deadline);
        Err(RaftError::NotLeader {
            leader_hint: self.leader_hint_addr(),
        })
    }

    #[cfg(all(feature = "grpc", has_protos))]
    async fn forward_to_leader_once(
        &self,
        ctx: &ForwardContext,
        leader: Option<u64>,
        command: &Command,
        deadline: tokio::time::Instant,
    ) -> Result<super::proposal::Committed> {
        let leader_id = leader.ok_or(RaftError::NotLeader { leader_hint: None })?;

        // A current local leader can answer directly. A refusal returns to the
        // forwarding loop so it can sample the current leader on its next attempt.
        if leader_id == self.config.id {
            let result = self.propose_as_leader(command, deadline).await?;
            return Ok(super::proposal::Committed {
                result,
                index: Some(self.applied_index()),
            });
        }

        let leader_addr = {
            let peers = ctx.peers.read().unwrap();
            // peer_map miss here means we know a leader_id but have
            // no address for it — pass `None` for the hint (loud &
            // honest) rather than surface the bare id.  See
            // RaftError::NotLeader docstring.
            peers
                .route(leader_id)
                .cloned()
                .ok_or(RaftError::NotLeader { leader_hint: None })?
        };

        tracing::debug!(
            leader_node_id = leader_id,
            leader_addr = %leader_addr.to_operator_str(),
            zone = %ctx.zone_id,
            "Forwarding propose to leader"
        );

        // Each failure is propagated as what it is, never rewritten to `NotLeader`.
        match crate::transport::forward_propose(
            &ctx.client_pool,
            &leader_addr,
            command,
            &ctx.zone_id,
            deadline,
            &ctx.cached_api_client,
        )
        .await
        {
            Ok(result) => Ok(result),
            // The connection to the leader never came up, so the proposal never
            // left this node: nothing was applied and a retry is safe. It is not
            // `NotLeader` either — no node answered, so nothing is known about
            // leadership, and `NotLeader` would send the retry loop back to the
            // same unreachable address as though a leader had redirected it.
            Err(error @ RaftError::NotSubmitted { .. }) => {
                tracing::warn!(
                    leader_node_id = leader_id,
                    leader_addr = %leader_addr.to_operator_str(),
                    zone = %ctx.zone_id,
                    "Forward to leader NOT SENT — the connection was never established, \
                     nothing was submitted, safe to retry: {}",
                    error,
                );
                Err(error)
            }
            // The request was sent; what is missing is the answer. The leader may
            // have appended and committed it before the connection broke, so the
            // outcome is UNKNOWN — see `RaftError::proposal_outcome_unknown`.
            //
            // Rewriting it to `NotLeader` told the caller two false things: that
            // nothing was applied, and that the reason was leadership. #342 is
            // what that looks like from outside — a write reported as
            // `not leader, leader hint: None` whose value read back fine a moment
            // later, and a client that gave up on the rest of its sequence
            // believing the first step had not happened.
            Err(RaftError::Transport(e)) => {
                tracing::warn!(
                    leader_node_id = leader_id,
                    leader_addr = %leader_addr.to_operator_str(),
                    zone = %ctx.zone_id,
                    "Forward to leader SENT with no answer — the outcome is UNKNOWN, \
                     it may have committed; read back before retrying: {}",
                    e,
                );
                Err(RaftError::Transport(e))
            }
            Err(e) => Err(e),
        }
    }

    /// True Local-First EC write — bypasses Raft entirely.
    ///
    /// Appends to the replication WAL first, then applies to the local state
    /// machine. WAL-first ordering ensures crash safety: if we crash after
    /// WAL append but before local apply, the entry is recoverable via
    /// replication. The reverse order (apply-first) would leave local state
    /// ahead of the WAL, permanently losing the write from replication.
    ///
    /// If local apply fails, the WAL entry is removed to prevent replicating
    /// a write that the caller received as an error ("failed locally,
    /// committed remotely" would violate caller expectations).
    ///
    /// Only metadata operations (SetMetadata, DeleteMetadata) are supported.
    /// Lock operations require linearizability and must use SC ([`propose`]).
    ///
    /// Latency: ~5-50μs (redb write, no network).
    pub async fn propose_ec_local(&self, command: Command) -> Result<u64> {
        command.validate_ec_submission()?;
        // Reject BEFORE appending to the EC WAL. A successful-looking local
        // no-op would otherwise be returned as a replicated write token.
        if self
            .state_machine
            .read()
            .await
            .requires_strong_consistency(&command)?
        {
            return Err(RaftError::InvalidState(
                "EC write to SC-managed content is unsupported".into(),
            ));
        }
        let repl_log = self.replication_log.as_ref().ok_or_else(|| {
            RaftError::InvalidState("EC local writes require a ReplicationLog".into())
        })?;

        // Serialize command for WAL before acquiring lock
        let command_bytes = bincode::serialize(&command)?;

        // WAL-first: append to replication log before local apply.
        let seq = repl_log.append(&command_bytes)?;

        // Apply to local state machine (write lock).
        // On failure, compensate by removing the WAL entry so that
        // drain_unreplicated() does not ship a write the caller saw as failed.
        {
            let mut sm = self.state_machine.write().await;
            if let Err(e) = sm.apply_local(&command) {
                if let Err(cleanup_err) = repl_log.remove_entry(seq) {
                    tracing::error!(
                        seq,
                        error = %cleanup_err,
                        "failed to clean up WAL entry after apply_local failure"
                    );
                }
                return Err(e);
            }
        }

        Ok(seq)
    }

    /// Apply an EC entry received from a peer (background-replication
    /// receiver side).
    ///
    /// Uses LWW (Last Writer Wins) conflict resolution: compares the incoming
    /// entry's timestamp against the existing metadata to reject stale writes.
    /// Applies to local state machine only — no WAL append (that's the sender's
    /// concern). Used by the gRPC `ReplicateEntries` handler.
    pub async fn apply_ec_from_peer(
        &self,
        command: Command,
        entry_timestamp: u64,
    ) -> Result<CommandResult> {
        self.config.membership_policy.require_managed()?;
        if self
            .state_machine
            .read()
            .await
            .requires_strong_consistency(&command)?
        {
            tracing::warn!("acknowledging skipped EC entry for SC-managed content");
            return Ok(CommandResult::Success);
        }
        let mut sm = self.state_machine.write().await;
        sm.apply_ec_with_lww(&command, entry_timestamp)
    }

    /// Check if an EC write token has been replicated to a majority.
    ///
    /// Returns:
    /// - `Some("committed")` — write has been replicated
    /// - `Some("pending")` — write is local-only, awaiting replication
    /// - `None` — no replication log, or invalid token
    pub fn is_committed(&self, token: u64) -> Option<&str> {
        self.replication_log
            .as_ref()
            .and_then(|log| log.is_committed(token))
    }

    /// Current EC WAL bounds `(earliest_seq, max_seq)`, or `None` on a witness
    /// node with no replication log.  `earliest_seq` rises as compaction
    /// discards replicated / retention-aged entries; a peer whose next-needed
    /// seq is below it must catch up via an anti-entropy snapshot rather than
    /// incremental replay.  Exposed for observability and tests.
    pub fn ec_wal_bounds(&self) -> Option<(u64, u64)> {
        self.replication_log
            .as_ref()
            .map(|log| (log.earliest_seq(), log.max_seq()))
    }

    /// Propose a configuration change and wait for it to be committed.
    ///
    /// `context` carries the new node's gRPC address (etcd pattern).
    /// Returns the resulting `ConfState` after the change is applied.
    pub async fn propose_conf_change(
        &self,
        change_type: ConfChangeType,
        node_id: u64,
        context: Vec<u8>,
    ) -> Result<ConfState> {
        self.submit_conf_change(change_type, node_id, context, None)
            .await
    }

    /// Drop `node_id`, voter or learner, from this group. Leader only.
    pub async fn remove_member(&self, node_id: u64) -> Result<ConfState> {
        self.propose_conf_change(ConfChangeType::RemoveNode, node_id, Vec::new())
            .await
    }

    /// Propose a configuration change that was decided from `view`, a read
    /// of this replica's [`Self::membership`].
    ///
    /// The leader admits it only while that membership is still the one in
    /// effect. After any other change has applied it refuses, and the caller
    /// reads the membership and decides again.
    pub async fn propose_conf_change_from(
        &self,
        view: &Membership,
        change_type: ConfChangeType,
        node_id: u64,
        context: Vec<u8>,
    ) -> Result<ConfState> {
        let epoch = view
            .epoch
            .ok_or_else(|| RaftError::Config("membership observation space exhausted".into()))?;
        self.submit_conf_change(change_type, node_id, context, Some(epoch))
            .await
    }

    async fn submit_conf_change(
        &self,
        change_type: ConfChangeType,
        node_id: u64,
        context: Vec<u8>,
        decided_at: Option<u64>,
    ) -> Result<ConfState> {
        self.config.membership_policy.require_managed()?;
        if !self.is_leader() {
            return Err(RaftError::NotLeader {
                leader_hint: self.leader_hint_addr(),
            });
        }

        let mut cc = ConfChange::default();
        cc.set_change_type(change_type);
        cc.node_id = node_id;
        cc.context = context.into();
        let mut submission = self.prepare_member(cc).await?;
        submission.decide_at(decided_at);

        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::ProposeConfChange { submission, tx })
            .map_err(channel_try_send_err)?;

        match tokio::time::timeout(Duration::from_secs(PROPOSAL_TIMEOUT_SECS), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(RaftError::ProposalDropped),
            Err(_) => Err(RaftError::Timeout(PROPOSAL_TIMEOUT_SECS)),
        }
    }

    /// Read the current raft membership (voters, learners, caught-up
    /// learners).  Cheap point read of the `ProgressTracker`; every call
    /// re-reads.
    pub async fn membership(&self) -> Result<Membership> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::Membership { tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ProposalDropped)
    }

    /// Observe the owning leader's configuration for authenticated probes.
    /// The actor rechecks this ephemeral view at storage submission.
    pub async fn storage_activation_view(&self) -> Result<StorageActivationView> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::StorageActivationView { tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }

    /// Prepare the owning driver's durable local reader format.
    ///
    /// Voters, learners and witnesses can prepare without leading the zone.
    /// Success acknowledges the local storage transaction. Member authentication
    /// and replicated protocol activation have separate authorities. A dropped
    /// response can follow a committed preparation; repeating it is idempotent.
    pub async fn prepare_replica_control_reader(&self) -> Result<()> {
        self.config.membership_policy.require_managed()?;
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::PrepareReplicaControlReader { tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn prepare_file_reader(&self) -> Result<()> {
        self.prepare_member_reader(MemberReader::Files).await
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn prepare_member_reader(&self, reader: MemberReader) -> Result<()> {
        self.prepare_reader_store(reader, false).await
    }

    pub(crate) async fn prepare_reader_store(
        &self,
        reader: MemberReader,
        local_only: bool,
    ) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::PrepareMemberReader {
                reader,
                local_only,
                tx,
            })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }

    /// Process a message from another node (sends through channel to driver).
    ///
    /// Uses `send().await` (blocking until space is available) instead of
    /// `try_send()` because Step messages carry Raft protocol traffic
    /// (heartbeats, votes, append entries). Dropping them under load
    /// destabilizes elections and replication. True backpressure is the
    /// correct behavior: the peer's gRPC call blocks until the driver
    /// can accept the message.
    pub async fn step(&self, msg: Message) -> Result<()> {
        self.validate_step_message(&msg, RaftMessageProtocol::Legacy)
            .await?;
        self.msg_tx
            .send(RaftMsg::Step { msg })
            .await
            .map_err(|_| RaftError::ChannelClosed)
    }

    /// Acknowledge network admission after the owning driver checks the current
    /// reader floor. The response does not acknowledge persistence or commit of
    /// the Raft message. Cancellation leaves normal Raft retransmission intact.
    #[cfg(any(all(feature = "grpc", has_protos), test))]
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) async fn step_transport(
        &self,
        msg: Message,
        protocol: RaftMessageProtocol,
    ) -> Result<Vec<Message>> {
        self.validate_step_message(&msg, protocol).await?;
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .send(RaftMsg::StepTransport { msg, protocol, tx })
            .await
            .map_err(|_| RaftError::ChannelClosed)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }

    async fn validate_step_message(
        &self,
        msg: &Message,
        protocol: RaftMessageProtocol,
    ) -> Result<()> {
        self.config.membership_policy.require_managed()?;
        let readers = super::StorageReaders::for_member(
            protocol == RaftMessageProtocol::ReplicaControlV1,
            self.member_reader_mask.load(Ordering::Acquire),
        );
        // These log codecs install their disk floor only on accepted history.
        let readers = super::StorageReaders {
            metadata_presence: true,
            stream_delivery: true,
            ..readers
        };
        // ReadIndex also carries entries, whose data is an opaque request
        // context. Only proposal/append entries contain serialized commands.
        if matches!(
            msg.get_msg_type(),
            raft::eraftpb::MessageType::MsgAppend | raft::eraftpb::MessageType::MsgPropose
        ) {
            for entry in &msg.entries {
                self.config.membership_policy.validate_entry_for_reader(
                    entry,
                    if msg.get_msg_type() == raft::eraftpb::MessageType::MsgAppend {
                        readers
                    } else {
                        super::StorageReaders::default()
                    },
                )?;
            }
        }
        if msg.get_msg_type() == raft::eraftpb::MessageType::MsgSnapshot || msg.has_snapshot() {
            let snapshot = msg.get_snapshot();
            self.config.membership_policy.validate_file_storage(
                self.config.is_witness,
                readers.files,
                super::state_machine::file_snapshot_image(&snapshot.data),
            )?;
            self.state_machine.read().await.validate_raft_snapshot(
                snapshot,
                self.config.membership_policy,
                readers,
            )?;
        }
        Ok(())
    }

    /// Campaign now, as a member does when its wait for a leader runs out.
    /// Tests use it to choose which voter leads without waiting for a timer.
    pub async fn campaign(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::Campaign { tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ProposalDropped)?
    }
}

// ---------------------------------------------------------------------------
// ZoneConsensusDriver implementation
// ---------------------------------------------------------------------------

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// Get the node configuration.
    pub fn config(&self) -> &RaftConfig {
        &self.config
    }

    /// Set the shared peer map whose registered layer this driver derives
    /// from the applied member-address records, plus this node's dial-TLS
    /// posture (the cluster's SSOT via the registry) that schemes each
    /// record's bare authority into its dial endpoint. Must be called before
    /// the transport loop starts.
    #[cfg(all(feature = "grpc", has_protos))]
    pub fn set_peer_map(&mut self, peer_map: SharedPeerMap, dial_uses_tls: bool) {
        peer_map
            .write()
            .unwrap()
            .set_membership_view(self.cached_membership.clone());
        self.peer_map = Some(peer_map);
        self.dial_uses_tls = dial_uses_tls;
    }

    /// Compact after `threshold` applied entries, for tests that need a
    /// compacted log without thousands of writes.
    #[cfg(test)]
    pub(crate) fn set_snapshot_threshold(&mut self, threshold: u64) {
        self.snapshot_threshold = threshold;
    }

    /// Give a silent peer up after `window`, for tests that cannot wait out
    /// [`PROGRESS_WINDOW`].
    #[cfg(test)]
    pub(crate) fn set_progress_window(&mut self, window: Duration) {
        self.progress_window = window;
    }

    /// Get the EC replication log (if present).
    /// Used by the transport loop for EC background replication.
    pub fn replication_log(&self) -> Option<&Arc<ReplicationLog>> {
        self.replication_log.as_ref()
    }

    /// Clone the shared state-machine handle for a concurrent read.
    ///
    /// Used by the EC anti-entropy path: the transport loop reads the current
    /// state (`ec_state_snapshot`) for a `SnapshotEcState` transfer from a
    /// fire-and-forget task. Safe — this is the shared `Arc<RwLock<S>>` the
    /// read side already uses (`with_state_machine`); the apply loop takes the
    /// write lock, and the driver's exclusive `RawNode` is never touched here.
    pub fn state_machine_arc(&self) -> Arc<RwLock<S>> {
        self.state_machine.clone()
    }

    /// Whether this node is a learner that hears no leader: the zone names
    /// none, or the one it names has sent nothing for the shortest election
    /// wait. A voter that hears none for its own wait campaigns. A learner
    /// cannot, and depends on the zone's voters running.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn learner_hears_no_leader(&self) -> bool {
        let raft = &self.raw_node.raft;
        (raft.leader_id == 0 || raft.election_elapsed >= raft.election_timeout())
            && raft.prs().conf().learners().contains(&self.config.id)
    }

    /// Snapshot of the current voter set (raft-rs SSOT).
    ///
    /// Returns the union of incoming and outgoing voters in the active
    /// `JointConfig`, so during a joint-consensus transition both
    /// configurations are reflected — the safe interpretation for
    /// quorum sizing.  Learners are deliberately excluded: they must
    /// never count toward an EC replication quorum.
    ///
    /// Cheap: a raft-rs `ProgressTracker` read; no lock, no copy
    /// beyond a small `Vec`.  Suitable to call once per transport-loop
    /// tick.
    pub fn voter_ids(&self) -> Vec<u64> {
        voter_ids_from_raw_node(&self.raw_node)
    }

    /// Replication membership from the live Raft ProgressTracker, including
    /// incoming/outgoing voters, learners and learners awaiting joint exit.
    /// The address book supplies routes; it cannot add replication members.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn is_replication_member(&self, node_id: u64) -> bool {
        self.peer_progress(node_id).is_some()
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn peer_progress(&self, node_id: u64) -> Option<&raft::Progress> {
        self.raw_node.raft.prs().get(node_id)
    }

    /// Whether this node is the leader of its zone — a cheap `RawNode` state
    /// read. Gates the transport loop's leader-only quorum-at-risk WARN so a
    /// follower never false-alarms on a transient vote-send failure.
    pub fn is_leader(&self) -> bool {
        self.raw_node.raft.state == raft::StateRole::Leader
    }

    /// Whether raft-rs currently has work waiting in a `Ready`.
    ///
    /// Cheap `RawNode` state read.  The transport loop consults it before it
    /// decides to sleep, so a zone that still owes an append / apply / send
    /// never parks on it.
    pub fn has_ready(&self) -> bool {
        self.installing_snapshot.is_some() || self.raw_node.has_ready()
    }

    /// Whether ticking this zone right now is **provably unobservable**, so the
    /// transport loop may sleep with no timer at all until real work arrives.
    ///
    /// # Why this is safe (raft-rs 0.7 semantics, verified in `raft::Raft`)
    ///
    /// `RawNode::tick` dispatches on role:
    ///
    /// * `Follower` / `PreCandidate` / `Candidate` → `tick_election`, which
    ///   drives the election timeout.  A zone in any of these roles has
    ///   time-based work by definition, so this returns `false` for them and
    ///   the loop keeps its normal cadence.
    /// * `Leader` → `tick_heartbeat`, whose ONLY two effects are (a) at
    ///   `election_timeout`, step `MsgCheckQuorum` **iff `check_quorum` is on**
    ///   and abort a leader transfer if one is in flight, and (b) at
    ///   `heartbeat_timeout`, step `MsgBeat`, which `bcast_heartbeat`s to every
    ///   entry of the `ProgressTracker` **other than self**.
    ///
    /// We never enable `check_quorum` (`RaftConfig::to_raft_config` leaves the
    /// raft-rs default `false`) and never initiate a leader transfer, so (a) is
    /// inert.  When the tracker holds exactly one progress — this node — (b)
    /// broadcasts to nobody.  A leader in that configuration therefore produces
    /// no message, no state change and no `Ready` no matter how many ticks it
    /// takes, and skipping those ticks changes nothing: raft time is logical
    /// (counted ticks), not wall-clock, and no timeout in this state can change
    /// the role.  Linearizable reads do not depend on ticking either — raft-rs
    /// answers `MsgReadIndex` inline for a singleton (`Raft::step`, the
    /// `prs().is_singleton()` branch) instead of waiting for a heartbeat round.
    ///
    /// The predicate reads the `ProgressTracker` — the same set `bcast_heartbeat`
    /// iterates — rather than a shadow peer count, so "nobody to talk to" cannot
    /// drift from raft-rs's own view.  Note it counts learners too: a lone voter
    /// with a learner attached still has to heartbeat that learner.
    ///
    /// This is deliberately the narrowest predicate that covers the case that
    /// matters (a single-tenant zone nobody is using).  Multi-member zones —
    /// and any follower — keep exactly their previous tick cadence.
    ///
    /// A request held for the opening of this leader's term is answered by
    /// [`Self::advance`] within a budget measured by the tick clock, so the
    /// driver keeps its cadence while it holds one.
    pub fn tick_is_noop(&self) -> bool {
        self.raw_node.raft.state == raft::StateRole::Leader
            && self.raw_node.raft.prs().iter().len() == 1
            && self.held_for_term_opening.is_empty()
    }

    /// What the latest [`Self::advance`] cost and came to see.
    pub fn round(&self) -> &Round {
        &self.round
    }

    /// The instant this zone next needs a `tick()`, given the tick pacing in
    /// [`Self::advance`] (which is the SSOT for when a tick actually fires).
    pub fn next_tick_at(&self) -> Instant {
        self.last_tick + self.config.tick_interval
    }

    /// Tell raft-rs that a peer became unreachable.
    ///
    /// Required by raft-rs's driver contract — when the transport
    /// layer fails to deliver a message to ``peer_id``, the driver
    /// must call this so the leader's Progress tracker for that
    /// peer transitions out of ``Replicate`` state and resumes
    /// probing.  Without it, raft-rs assumes "no response yet,
    /// peer just slow" and stalls AppendEntries forever after the
    /// first transport hiccup — the failure mode that surfaced on
    /// the Win→Mac sharedzone path today.
    ///
    /// Idempotent and cheap (raft-rs no-ops when the peer is
    /// already in a non-Replicate state).
    pub fn report_unreachable(&mut self, peer_id: u64) {
        self.transport_report(RaftMsg::PeerUnreachable(peer_id));
    }

    fn transport_report(&mut self, report: RaftMsg) {
        if let Some(install) = self.installing_snapshot.as_mut() {
            install.transport_reports.push(report);
        } else {
            self.handle_msg(report);
        }
    }

    /// Record one send to `peer_id` for replication status: `failure` is its
    /// `(kind, description)`, `None` that it arrived; `carries_log` marks
    /// appends and snapshots, whose runs are kept apart from control
    /// messages'. Returns the run of failures it extends, or the run a
    /// delivered send ends.
    pub fn record_send(
        &self,
        peer_id: u64,
        carries_log: bool,
        failure: Option<(&'static str, &str)>,
        now: Instant,
    ) -> u64 {
        self.replication
            .write()
            .record_send(peer_id, carries_log, failure, now)
    }

    /// Tell raft-rs whether a snapshot send to ``peer_id`` succeeded.
    ///
    /// Companion to [`report_unreachable`].  When the transport
    /// layer fails to deliver a ``MsgSnapshot`` (or successfully
    /// delivers one), the driver must call this so raft-rs's
    /// Progress tracker for that peer can leave the ``Snapshot``
    /// state — either by retrying the snapshot on failure, or by
    /// resuming normal AppendEntries replication on success.
    /// Without it, a single snapshot send failure freezes
    /// replication to that peer permanently.
    pub fn report_snapshot(&mut self, peer_id: u64, status: raft::SnapshotStatus) {
        self.transport_report(RaftMsg::SnapshotStatus(peer_id, status));
    }

    /// Whether raft-rs still awaits the outcome of the snapshot at `index`
    /// it sent `peer_id`: this node leads and the peer's `Progress` is
    /// pending on that snapshot. Once the peer's own response, a membership
    /// change or a change of leader moves it on, no report is owed.
    pub fn awaits_snapshot(&self, peer_id: u64, index: u64) -> bool {
        let raft = &self.raw_node.raft;
        raft.state == raft::StateRole::Leader
            && raft.prs().get(peer_id).is_some_and(|progress| {
                progress.state == raft::ProgressState::Snapshot
                    && progress.pending_snapshot == index
            })
    }

    /// The last index of this node's log: on a leader, the index a peer
    /// holds once it has everything.
    pub fn last_log_index(&self) -> u64 {
        self.raw_node.raft.raft_log.last_index()
    }

    /// Drain all pending messages from the channel and process them.
    ///
    /// Each message is executed **sequentially** on `raw_node`, which is the
    /// entire point of this architecture — no concurrent access.
    pub fn process_messages(&mut self) {
        if self.installing_snapshot.is_some() {
            return;
        }
        while let Ok(msg) = self.msg_rx.try_recv() {
            self.handle_msg(msg);
        }
    }

    /// Await the next inbound [`RaftMsg`] and handle it.
    ///
    /// The transport loop selects on this so a proposal, a peer's step, or a
    /// campaign wakes the driver **immediately** instead of waiting out a timer
    /// tick.  Returns `false` once every [`ZoneConsensus`] handle for this zone
    /// has been dropped and the channel is closed — the caller must then stop
    /// selecting on it (a closed channel resolves instantly, forever).
    ///
    /// Cancel-safe by construction: the only `.await` is
    /// [`mpsc::Receiver::recv`], which loses no message when its future is
    /// dropped, and the handling that follows is synchronous — once `recv`
    /// resolves, this future runs to completion without another yield point, so
    /// a `select!` that picks another branch can never drop a received message
    /// on the floor.
    pub async fn recv_and_handle(&mut self) -> bool {
        if self.installing_snapshot.is_some() {
            return true; // The outstanding Ready needs to be advanced first.
        }
        match self.msg_rx.recv().await {
            Some(msg) => {
                self.handle_msg(msg);
                true
            }
            None => false,
        }
    }

    /// Execute one [`RaftMsg`] against `raw_node`.
    ///
    /// The single place messages are interpreted — shared by the drain
    /// ([`Self::process_messages`]) and the await ([`Self::recv_and_handle`]),
    /// so the two entry points can never drift in what a message means.
    fn handle_msg(&mut self, msg: RaftMsg) {
        match msg {
            RaftMsg::PeerUnreachable(peer) => self.raw_node.report_unreachable(peer),
            RaftMsg::SnapshotStatus(peer, status) => self.raw_node.report_snapshot(peer, status),
            RaftMsg::Step { msg } => {
                if let Err(error) = self.step_message(msg, RaftMessageProtocol::Legacy) {
                    tracing::warn!(%error, "raft step refused");
                }
            }
            RaftMsg::StepTransport { msg, protocol, tx } => {
                let _ = tx.send(self.step_with_replies(msg, protocol));
            }
            RaftMsg::Propose {
                data,
                file_operation,
                tx,
            } => {
                if file_operation && !self.file_format_active.load(Ordering::Acquire) {
                    let _ = tx.send(Err(RaftError::ProposalRejected(
                        "file format is not enabled for the zone".into(),
                    )));
                } else {
                    self.propose_data(data, tx);
                }
            }
            #[cfg(all(feature = "grpc", has_protos))]
            RaftMsg::AppendZoneDecision {
                term,
                index,
                key,
                value,
                tx,
            } => {
                self.append_zone_decision(term, index, key, value, tx);
            }
            RaftMsg::ProposeAdvisory { mut command, tx } => {
                if let Command::AcquireLock { now_secs, .. }
                | Command::ExtendLock { now_secs, .. } = &mut command
                {
                    *now_secs = super::state_machine::FullStateMachine::now();
                }
                self.propose_command(&command, tx);
            }
            RaftMsg::ProposeStorage { mut submission, tx } => {
                let admitted = self
                    .validate_storage_submission(&submission)
                    .and_then(|()| self.fence_fixed_root(&submission));
                if let Err(error) = admitted {
                    let _ = tx.send(Err(error.before_storage_submission()));
                    return;
                }
                // Match ordinary advisory lock admission. Never use a
                // forwarding node's wall clock to renew or spend a lease.
                if let Command::CommitStreamFrame { now_secs, .. }
                | Command::AcquireExclusiveLease { now_secs, .. }
                | Command::RenewExclusiveLease { now_secs, .. } = &mut submission.command
                {
                    *now_secs = super::state_machine::FullStateMachine::now();
                }
                let original_index = submission
                    .command
                    .selects_member_reader()
                    .then(|| self.raw_node.raft.raft_log.last_index());
                self.propose_command(&submission.command, tx);
                if let Some(before) = original_index {
                    let index = self.raw_node.raft.raft_log.last_index();
                    if index > before {
                        self.pending_reader_selection = Some((self.raw_node.raft.term, index));
                    }
                }
            }
            RaftMsg::StorageActivationView { tx } => {
                self.take_configuration_request(ConfigurationRequest::ActivationView(tx));
            }
            #[cfg(all(feature = "grpc", has_protos))]
            RaftMsg::CompleteReplicaControlPreparation { observed, tx } => {
                let _ = tx.send(self.complete_replica_control_preparation(observed));
            }
            #[cfg(all(feature = "grpc", has_protos))]
            RaftMsg::ActivateReplicaControl {
                prepared,
                operation_id,
                tx,
            } => {
                self.submit_replica_activation(prepared, operation_id, tx);
            }
            RaftMsg::PrepareReplicaControlReader { tx } => {
                let _ = tx.send(self.prepare_replica_control_reader());
            }
            RaftMsg::PrepareMemberReader {
                reader,
                local_only,
                tx,
            } => {
                let _ = tx.send(self.prepare_reader_store(reader, local_only));
            }

            RaftMsg::ProposeConfChange { submission, tx } => {
                self.take_configuration_request(ConfigurationRequest::Membership(submission, tx));
            }
            RaftMsg::Campaign { tx } => {
                tracing::debug!("raft.driver.campaign");
                let result = self
                    .raw_node
                    .campaign()
                    .map_err(|e| RaftError::Raft(e.to_string()));
                // Sync cached role so handle.is_leader() reflects the
                // post-campaign state before the next advance() cycle.
                // For single-node: campaign() grants self-vote → Leader.
                self.update_cached_status();
                let _ = tx.send(result);
            }
            RaftMsg::ReadIndex { tx } => self.queue_read(ReadReply::Applied(tx)),
            RaftMsg::LeaderCommit { tx } => self.queue_read(ReadReply::Index(tx)),
            RaftMsg::ConfirmLeader { tx } => self.queue_read(ReadReply::Leader(tx)),
            RaftMsg::AwaitApplied { index, tx } => {
                // Apply runs only on this task, so the check cannot race it.
                if self.applied_index_atom.load(Ordering::Acquire) >= index {
                    let _ = tx.send(Ok(()));
                } else {
                    self.applied_waiters.push((index, tx));
                }
            }
            RaftMsg::Membership { tx } => {
                let _ = tx.send(self.read_membership());
            }
            #[cfg(all(feature = "grpc", has_protos))]
            RaftMsg::MemberAddressView { tx } => {
                let _ = tx.send(self.member_address_view());
            }
        }
    }

    fn step_message(&mut self, msg: Message, protocol: RaftMessageProtocol) -> Result<()> {
        self.admit_raft_protocol(protocol)?;
        self.check_forwarded_membership(&msg)?;
        if msg.get_msg_type() == raft::eraftpb::MessageType::MsgSnapshot || msg.has_snapshot() {
            let files = super::state_machine::file_snapshot_image(&msg.get_snapshot().data);
            if files
                && !MemberReader::Files.included(self.member_reader_mask.load(Ordering::Acquire))
                || self.file_format_active.load(Ordering::Acquire) && !files
            {
                return Err(RaftError::Config(
                    "snapshot does not meet the zone file format requirement".into(),
                ));
            }
        }
        if msg.get_msg_type() == raft::eraftpb::MessageType::MsgPropose {
            for entry in &msg.entries {
                if entry.get_entry_type() != raft::eraftpb::EntryType::EntryNormal
                    || entry.data.is_empty()
                {
                    continue;
                }
                let (_, command) = Command::from_log_data(&entry.data)?;
                if command.is_create_only() {
                    return Err(RaftError::ProposalRejected(
                        "metadata creation requires admission by the zone leader".into(),
                    ));
                }
                if super::state_machine::volume_identity::writes(&command) {
                    return Err(RaftError::ProposalRejected(
                        "volume identity is assigned at founding".into(),
                    ));
                }
                if command.unchecked_zone_decision() {
                    return Err(RaftError::ProposalRejected(
                        "zone operation update requires a checked journal decision".into(),
                    ));
                }
            }
        }
        tracing::trace!(from = msg.from, to = msg.to, msg_type = ?msg.get_msg_type(),
            ?protocol, "raft.driver.step");
        let from = msg.from;
        // The RPC acknowledges protocol admission. Raft responses, emitted by
        // advance after persistence, carry consensus acknowledgement. Preserve
        // raft-rs's independent rejection of stale or unknown-peer responses.
        if let Err(error) = self.raw_node.step(msg) {
            tracing::warn!(%error, "raft step error");
        }
        if from != 0 && from != self.config.id && from == self.raw_node.raft.leader_id {
            self.leader_contact.touch();
        }
        Ok(())
    }

    fn propose_command(&mut self, command: &Command, tx: oneshot::Sender<Result<CommandResult>>) {
        match bincode::serialize(command) {
            Ok(data) => self.propose_data(data, tx),
            Err(error) => {
                let _ = tx.send(Err(RaftError::ProposalRejected(error.to_string())));
            }
        }
    }

    fn propose_data(&mut self, data: Vec<u8>, tx: oneshot::Sender<Result<CommandResult>>) {
        // The handle's leader check precedes this queue boundary. Check
        // again against the actor's actual role before allocating an ID
        // or calling RawNode::propose, which can otherwise reject a
        // queued write with the unhelpful generic "proposal dropped".
        if !self.is_leader() {
            self.update_cached_status();
            #[cfg(all(feature = "grpc", has_protos))]
            let leader_hint = self.peer_map.as_ref().and_then(|peers| {
                peers
                    .read()
                    .ok()?
                    .route(self.raw_node.raft.leader_id)
                    .map(|address| address.to_operator_str())
            });
            #[cfg(not(all(feature = "grpc", has_protos)))]
            let leader_hint = None;
            tracing::debug!(
                local_node_id = self.config.id,
                leader_node_id = self.raw_node.raft.leader_id,
                leader_addr = leader_hint.as_deref().unwrap_or("unknown"),
                term = self.raw_node.raft.term,
                "leadership changed before local proposal; nothing submitted"
            );
            let _ = tx.send(Err(RaftError::NotLeader { leader_hint }));
            return;
        }
        // Every path into the log passes here: data no append can carry is
        // refused before it can wedge replication.
        if let Err(error) = super::message_bound::admit_entry(8 + data.len()) {
            let _ = tx.send(Err(error));
            return;
        }
        // Generate the real proposal ID here in the driver
        let id = self.proposal_id.fetch_add(1, Ordering::SeqCst);

        let proposal_data = Command::frame_log_data(id, &data);

        tracing::debug!(proposal_id = id, "raft.driver.propose");
        match self.raw_node.propose(vec![], proposal_data) {
            Ok(()) => {
                self.await_proposed_entry(ProposalReply::Command(tx));
            }
            Err(e) => {
                let _ = tx.send(Err(RaftError::Raft(e.to_string())));
            }
        }
    }

    // The actor is the current leader and raft-rs has appended exactly one entry.
    fn await_proposed_entry(&mut self, reply: ProposalReply) {
        self.receipts.insert(
            self.raw_node.raft.raft_log.last_index(),
            self.raw_node.raft.term,
            reply,
        );
    }

    /// Advance the Raft state machine: tick, process ready, apply entries.
    ///
    /// Returns outgoing messages to be sent to peers. The transport loop
    /// should call this after [`process_messages`] in each iteration.
    ///
    /// This is the ONLY code path that touches `raw_node.ready()` and
    /// `raw_node.advance()` — no TOCTOU race is possible because we are
    /// the sole owner.
    pub async fn advance(&mut self) -> Result<Vec<Message>> {
        if self.failed {
            return Err(RaftError::InvalidState(
                "Raft driver stopped after a persistence or apply failure".into(),
            ));
        }
        let result = self.advance_ready().await;
        #[cfg(all(feature = "grpc", has_protos))]
        if result.is_ok() && self.routes_stale {
            self.refresh_registered_routes().await;
        }
        if result.is_err() {
            self.failed = true;
            self.msg_rx.close();
            while self.msg_rx.try_recv().is_ok() {}
            self.receipts = ProposalReceipts::default();
            self.pending_reads_by_ctx.clear();
            self.applied_waiters.clear();
            self.held_for_term_opening.clear();
            self.cached_leader_id.store(0, Ordering::Release);
        }
        result
    }

    /// Rebuild the peer map's registered layer from the applied
    /// member-address records — the only writer of that layer. Runs before
    /// the messages of the advance that made it stale are sent.
    #[cfg(all(feature = "grpc", has_protos))]
    async fn refresh_registered_routes(&mut self) {
        let Some(peer_map) = self.peer_map.clone() else {
            return;
        };
        let records = match self.state_machine.read().await.member_addresses() {
            Ok(Some(records)) => records,
            // A state machine without records (a witness) routes by
            // observation only.
            Ok(None) => {
                self.routes_stale = false;
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "member addresses unreadable; routes retained");
                return;
            }
        };
        let routes = records
            .into_iter()
            .filter_map(|(id, address)| {
                super::member_address::endpoint(id, &address, self.dial_uses_tls)
                    .map(|route| (id, route))
            })
            .collect();
        peer_map.write().unwrap().set_registered(routes);
        self.routes_stale = false;
    }

    async fn advance_ready(&mut self) -> Result<Vec<Message>> {
        let mut messages = vec![];
        let started = Instant::now();
        self.round = Round::default();
        if !self.held_for_term_opening.is_empty() {
            self.settle_held_requests(self.last_tick);
        }

        if self.installing_snapshot.is_none() {
            // A new Ready starts with the current tick and any pending reads.
            if self.last_tick.elapsed() >= self.config.tick_interval {
                self.raw_node.tick();
                if self.last_waiter_cleanup.elapsed() >= Duration::from_secs(PROPOSAL_TIMEOUT_SECS)
                {
                    self.receipts.discard_closed();
                    self.discard_closed_reads();
                    self.applied_waiters.retain(|(_, reply)| !reply.is_closed());
                    self.last_waiter_cleanup = Instant::now();
                }
                self.last_tick = Instant::now();
            }

            self.submit_ready_reads(self.last_tick);
            self.submit_commit_probe();
            if !self.raw_node.has_ready() {
                self.update_cached_status();
                self.observe_replication();
                return Ok(messages);
            }
        }
        let (mut ready, transport_reports) = self.take_installed_ready().await?;
        self.round.leadership = ready.ss().map(|seen| Leadership {
            role: seen.raft_state,
            leader: seen.leader_id,
            term: self.raw_node.raft.term,
        });

        // Handle messages to send
        if !ready.messages().is_empty() {
            messages.extend(ready.take_messages());
        }

        // Handle persisted messages
        if !ready.persisted_messages().is_empty() {
            messages.extend(ready.take_persisted_messages());
        }

        // Promote any freshly-confirmed ReadIndex requests to
        // `applied_waiters` (or resolve immediately if the
        // local apply pointer already covers the returned index).
        if !ready.read_states().is_empty() {
            let states = ready.take_read_states();
            self.promote_read_states(states).await;
        }

        // Ordering invariant (per raft-rs five_mem_node example / Raft paper §3):
        //   1. Apply snapshot first — apply_snapshot() clears log entries,
        //      so it must run before appending new entries.
        //   2. Persist entries and hard state — durable BEFORE side-effects.
        //   3. Apply committed entries to state machine — safe only after
        //      the log is durable; committed_entries were persisted in a
        //      prior round, so re-apply on crash is idempotent via last_applied.

        // 1. Handle snapshot (received from leader during catch-up / join)
        if !ready.snapshot().is_empty() {
            self.membership_epoch = self.membership_epoch.and_then(|epoch| epoch.checked_add(1));
            let snapshot = ready.snapshot();
            self.last_index_at_snapshot = snapshot.get_metadata().index;
            self.receipts
                .installed_snapshot(self.last_index_at_snapshot);
            #[cfg(all(feature = "grpc", has_protos))]
            {
                self.routes_stale = true;
            }
            // The install moved the applied index as far as an apply would.
            self.release_applied_waiters();
        }

        // 2. Persist entries and hard state, in one transaction
        if !ready.entries().is_empty() {
            self.prepare_metadata_log(ready.entries())?;
        }
        self.write_log(LogWrite {
            entries: ready.entries(),
            hard_state: ready.hs(),
            conf_state: None,
        })?;

        // 3. Acknowledge apply only after every committed entry succeeds.
        // On failure advance() closes this driver; reopening reconstructs the
        // unapplied suffix from the durable log and state-machine index.
        let committed = ready.take_committed_entries();
        if !committed.is_empty() {
            tracing::debug!(count = committed.len(), "raft.apply");
            self.round.applied = committed.len();
            self.apply_entries(committed).await?;
            self.release_applied_waiters();
        }

        // Advance the ready — NO TOCTOU: we never dropped ownership
        let mut light_rd = self.raw_node.advance(ready);

        // Persist the commit made visible by advance() before its application
        // effects, as required by raft-rs's LightReady contract.
        if light_rd.commit_index().is_some() {
            let hard_state = self.raw_node.raft.hard_state();
            self.write_log(LogWrite::hard_state(&hard_state))?;
        }

        // Handle light ready
        if !light_rd.messages().is_empty() {
            messages.extend(light_rd.take_messages());
        }

        if !light_rd.committed_entries().is_empty() {
            let committed = light_rd.take_committed_entries();
            self.round.applied += committed.len();
            self.apply_entries(committed).await?;
            self.release_applied_waiters();
        }

        self.raw_node.advance_apply();
        for report in transport_reports {
            self.handle_msg(report);
        }

        // Successful persistence and apply can commit the leader's first
        // entry. Submit reads before the transport loop decides to park.
        self.submit_ready_reads(self.last_tick);

        // Update cached status for handle reads
        self.update_cached_status();
        self.observe_replication();

        // Compaction follows successful apply. A failed compaction retains the
        // log and can be retried without acknowledging additional application.
        let step = Instant::now();
        if let Err(e) = self.maybe_snapshot_and_compact().await {
            tracing::warn!(
                error = %e,
                "raft SC snapshot+compact failed; log stays, retried next ready"
            );
        }
        self.round.compaction = step.elapsed();
        self.round.total = started.elapsed();

        // Layer 2: Witness campaign suppression (TiKV pattern).
        if self.config.is_witness {
            let before = messages.len();
            messages.retain(|m| {
                !matches!(
                    m.get_msg_type(),
                    raft::eraftpb::MessageType::MsgRequestVote
                        | raft::eraftpb::MessageType::MsgRequestPreVote
                )
            });
            let dropped = before - messages.len();
            if dropped > 0 {
                tracing::debug!(
                    "Witness node {} suppressed {} campaign message(s)",
                    self.config.id,
                    dropped
                );
            }
        }

        Ok(messages)
    }

    /// P2: bound the SC raft LOG. Once a full threshold of entries has been
    /// applied since the last snapshot, snapshot the (bounded, post-P1) state
    /// machine at the applied index and compact the log up to
    /// [`Self::compaction_start`]. A peer whose entries were kept catches up by
    /// appends. One further behind, or joining, catches up via an
    /// InstallSnapshot of the small snapshot (hot tail + segment index, not
    /// every historical entry) and cold-reads spilled data from CAS.
    ///
    /// Consistent cut: runs on the single ready-loop thread right after
    /// `advance_apply`, so the applied index, the SM state, and the conf_state
    /// all reflect exactly the same point. Non-fatal on failure — the log simply
    /// stays uncompacted and the next ready retries.
    async fn maybe_snapshot_and_compact(&mut self) -> Result<()> {
        let threshold = self.snapshot_threshold;
        if threshold == 0 {
            return Ok(()); // compaction disabled
        }
        // Cheap in-memory gate — no redb read, no SM lock — so a ready that
        // won't compact adds nothing measurable to the loop. `cached_last_index`
        // is a plain atomic refreshed by `update_cached_status` just above.
        let last_index = self.cached_last_index.load(Ordering::Acquire);
        let grew = last_index.saturating_sub(self.last_index_at_snapshot);
        if grew < threshold && !self.membership_changed_since_snapshot {
            return Ok(());
        }

        let first = self
            .raw_node
            .store()
            .first_index_impl()
            .map_err(|e| RaftError::Storage(format!("first_index: {e}")))?;

        // Read the applied index AND snapshot the state machine under ONE read
        // lock — a consistent cut. `applied` == the SM's last_applied because
        // apply runs only on this ready-loop thread and no apply happens between
        // here and the snapshot; the snapshot's data therefore matches its index
        // exactly (no data/index skew to reason about).
        // Refresh either when the log grew past the threshold OR when membership
        // changed since the last snapshot AND the log is already compacted — a
        // just-joined member needs a snapshot whose conf_state includes it, and
        // the compacted log means it can't replay from the front.
        let membership_refresh = self.membership_changed_since_snapshot && first > 1;
        let (applied, data) = {
            let sm = self.state_machine.read().await;
            let applied = sm.last_applied_index();
            // A membership refresh must re-stamp the snapshot's conf_state to
            // include a just-joined member even when the log did NOT grow a full
            // threshold — AND even when compaction has advanced `first` right up
            // to `applied` (`applied == first`), the common case when the
            // AddLearner entry is applied into an otherwise-quiescent, already
            // compacted log. Requiring `applied > first` there strands the
            // learner: the only stored snapshot predates it, so raft-rs discards
            // it (recipient absent from conf_state) and the learner never catches
            // up. So a refresh needs only `applied >= first` — snapshot AT the
            // applied entry, which is still in the log (`first <= applied`), with
            // the current conf_state. The growth path is unchanged: a full
            // threshold of genuinely new applied entries past `first`.
            // Growth counts from the last snapshot, not from `first`: the
            // retained catch-up tail must not make snapshots more frequent.
            let enough = if membership_refresh {
                applied >= first
            } else {
                applied >= first && applied.saturating_sub(self.last_index_at_snapshot) >= threshold
            };
            if !enough {
                return Ok(());
            }
            let data = sm
                .snapshot()
                .map_err(|e| RaftError::Storage(format!("sm snapshot: {e}")))?;
            (applied, data)
        };

        // Term of the applied index — still answerable (the entry is in the log:
        // first <= applied, nothing has compacted it). If not, skip rather than
        // stamp a snapshot with a wrong term.
        let term = match self.raw_node.store().term(applied) {
            Ok(t) => t,
            Err(_) => return Ok(()),
        };
        let conf_state = self
            .raw_node
            .store()
            .conf_state()
            .map_err(|e| RaftError::Storage(format!("conf_state: {e}")))?;

        let mut snapshot = Snapshot::default();
        {
            let meta = snapshot.mut_metadata();
            meta.index = applied;
            meta.term = term;
            *meta.mut_conf_state() = conf_state;
        }
        snapshot.data = data.into();

        // The store takes the index of the cut first. A lock command applies
        // without a store transaction, and a log cut at one keeps no entry
        // to show what followed the index the store holds.
        {
            let mut sm = self.state_machine.write().await;
            let commits = sm.store_commits();
            sm.store_applied_index()?;
            self.round.state_commits += sm.store_commits() - commits;
        }

        // Persist the snapshot (advances HardState.commit/term to cover it) and
        // compact, in one transaction. Storage keeps `term(first_index - 1)`
        // answerable across the compaction, so the leader stays appendable and
        // a peer whose next entry is `first_index` is fed by appends.
        let keep_from = self.compaction_start(applied, first, threshold);
        self.raw_node.store().compact(&snapshot, keep_from)?;
        self.round.log_commits += 1;
        // The fresh snapshot now reflects the current membership; reset the
        // cheap gate to measure the next window from here.
        self.membership_changed_since_snapshot = false;
        self.last_index_at_snapshot = applied;

        tracing::info!(
            index = applied,
            first_before = first,
            entries_compacted = keep_from - first,
            catch_up_kept = applied + 1 - keep_from,
            "raft SC log snapshot+compact"
        );
        Ok(())
    }

    /// Where a compaction starts the log. A leader keeps the entries the
    /// peers it is feeding still need, and compacts everything else:
    ///
    /// * a peer being sent a snapshot (`Progress` in `Snapshot`) continues
    ///   from the entry after that snapshot once it installs, so the log is
    ///   kept from there;
    /// * any other peer that made progress within [`PROGRESS_WINDOW`] — its
    ///   `matched` advanced or its `Progress` changed state, as the
    ///   replication view times them — continues from `matched + 1`. That
    ///   covers a learner whose last entries are in flight when a
    ///   single-voter leader compacts on its own append, a peer catching up
    ///   by appends however far behind it is, and a peer whose snapshot was
    ///   just reported delivered and whose `matched` has not answered for it
    ///   yet: a `matched + 1` below the log's first index keeps the log as
    ///   it is. One threshold of entries behind `matched` is kept as well:
    ///   a rejection that arrives after the acknowledgements it predates
    ///   makes raft-rs, probing, send again from the rejection's hint, which
    ///   is before `matched`. With those entries in the log that costs a
    ///   re-send; without them, a snapshot of the whole zone;
    /// * a peer silent for the whole window holds nothing back. When it
    ///   answers again it is sent the stored snapshot.
    ///
    /// Whatever the peers need, at most [`RETAINED_LOG_THRESHOLDS`]
    /// thresholds are kept behind `applied`. On a non-leader the whole
    /// applied log is compacted; on a leader a kept entry costs a peer's
    /// actual lag and the threshold behind it.
    fn compaction_start(&self, applied: u64, first: u64, threshold: u64) -> u64 {
        let raft = &self.raw_node.raft;
        let mut start = applied + 1;
        if raft.state == raft::StateRole::Leader {
            let view = self.replication.read();
            let now = Instant::now();
            for (id, progress) in raft.prs().iter() {
                if *id == self.config.id {
                    continue;
                }
                if progress.state == raft::ProgressState::Snapshot {
                    start = start.min(progress.pending_snapshot + 1);
                } else if view.progressed_within(*id, self.progress_window, now) {
                    start = start.min((progress.matched + 1).saturating_sub(threshold));
                }
            }
        }
        let bound = (applied + 1).saturating_sub(RETAINED_LOG_THRESHOLDS.saturating_mul(threshold));
        start.max(bound).max(first)
    }

    /// Commit `write` to the log store, if it holds anything.
    fn write_log(&mut self, write: LogWrite<'_>) -> Result<()> {
        if write.is_empty() {
            return Ok(());
        }
        let step = Instant::now();
        self.raw_node.store().write(write)?;
        self.round.log += step.elapsed();
        self.round.log_commits += 1;
        Ok(())
    }

    /// Apply committed entries to the state machine, holding it for the
    /// whole pass.
    async fn apply_entries(&mut self, entries: Vec<Entry>) -> Result<()> {
        let step = Instant::now();
        let logged = self.round.log;
        let state_machine = Arc::clone(&self.state_machine);
        let mut sm = state_machine.write().await;
        let commits = sm.store_commits();
        let outcome = self.apply_committed(&mut sm, entries);
        self.round.state_commits += sm.store_commits() - commits;
        self.round.apply += step.elapsed().saturating_sub(self.round.log - logged);
        outcome?;
        self.publish_applied_progress(|| sm.last_applied_index());
        Ok(())
    }

    /// Apply `entries` in log order: runs of commands, each one state-machine
    /// transaction, and membership entries one at a time between them. A run
    /// ends before a membership entry, before an entry that does not decode,
    /// at [`committed::RUN_BYTES`], and after a command whose effect the
    /// driver reads back.
    fn apply_committed(&mut self, sm: &mut S, entries: Vec<Entry>) -> Result<()> {
        let mut run = Run::default();
        for entry in entries {
            let reply = self.receipts.committed(entry.index, entry.term);
            let committed = match Committed::decode(&entry) {
                Ok(committed) => committed,
                Err(error) => {
                    self.apply_run(sm, &mut run)?;
                    return Err(error);
                }
            };
            let (command, pending) = match committed {
                Committed::Empty => (
                    Command::Noop,
                    Pending {
                        reply,
                        refusal: Some(RaftError::Raft("proposal committed as a no-op".into())),
                        read_back: ReadBack::default(),
                    },
                ),
                Committed::Command(command) => {
                    #[cfg(all(feature = "grpc", has_protos))]
                    if super::member_address::is_record_command(&command) {
                        self.routes_stale = true;
                    }
                    let read_back = ReadBack::after(&command);
                    (
                        command,
                        Pending {
                            reply,
                            refusal: None,
                            read_back,
                        },
                    )
                }
                Committed::Membership(change) => {
                    self.apply_run(sm, &mut run)?;
                    match self.raw_node.apply_conf_change(&change) {
                        Ok(cs) => {
                            self.apply_membership(sm, &entry, &change, cs, reply)?;
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(index = entry.index, error = %e, "raft.conf_change.rejected");
                            (
                                Command::Noop,
                                Pending {
                                    reply,
                                    refusal: Some(RaftError::Raft(e.to_string())),
                                    read_back: ReadBack::default(),
                                },
                            )
                        }
                    }
                }
            };
            let bytes = entry.data.len();
            if run.is_full_for(bytes) {
                self.apply_run(sm, &mut run)?;
            }
            let ends_run = pending.read_back.any();
            run.push(entry.index, command, bytes, pending);
            if ends_run {
                self.apply_run(sm, &mut run)?;
            }
        }
        self.apply_run(sm, &mut run)
    }

    /// Apply `run` as one state-machine transaction, then read back what its
    /// commands changed and answer their proposers, in entry order.
    fn apply_run(&mut self, sm: &mut S, run: &mut Run<Pending>) -> Result<()> {
        if run.is_empty() {
            return Ok(());
        }
        let (applied, outcome) = run.apply(sm);
        for entry in applied {
            self.read_back(entry.kept.read_back, sm)?;
            match (entry.kept.refusal, entry.kept.reply) {
                (Some(error), Some(reply)) => reply.fail(error),
                (None, Some(ProposalReply::Command(tx))) => {
                    let _ = tx.send(Ok(entry.result));
                }
                _ => {}
            }
        }
        outcome
    }

    /// Read back the driver state a just-applied command can have changed.
    fn read_back(&mut self, changed: ReadBack, sm: &S) -> Result<()> {
        if changed.mount_target {
            self.mount_target_active = sm.mount_target_initialized()?;
        }
        if changed.member_readers {
            self.required_member_readers
                .fetch_or(sm.required_member_readers()?, Ordering::Release);
        }
        if changed.file_format {
            self.file_format_active
                .store(sm.file_format_enabled()?, Ordering::Release);
        }
        if changed.replica_control {
            self.replica_control_active = sm.replica_control_activation()?.is_some();
        }
        Ok(())
    }

    /// Apply a membership entry raft-rs accepted: its configuration state
    /// commits to the log store, then its address effects commit in the
    /// state machine.
    fn apply_membership(
        &mut self,
        sm: &mut S,
        entry: &Entry,
        change: &ConfChangeV2,
        cs: ConfState,
        reply: Option<ProposalReply>,
    ) -> Result<()> {
        self.write_log(LogWrite::conf_state(&cs))?;
        sm.apply_membership(
            entry.index,
            &super::member_address::transition_effects(change),
        )?;
        self.membership_changed_since_snapshot = true;
        self.membership_epoch = self.membership_epoch.and_then(|epoch| epoch.checked_add(1));
        #[cfg(all(feature = "grpc", has_protos))]
        {
            self.routes_stale = true;
        }
        if entry.get_entry_type() == EntryType::EntryConfChange {
            let member = &change.changes[0];
            tracing::info!(index = entry.index, change_type = ?member.get_change_type(),
                peer_node_id = member.node_id, voters = ?cs.voters,
                voter_count = cs.voters.len(), "raft.conf_change.applied");
        } else {
            tracing::info!(index = entry.index, num_changes = change.changes.len(),
                voters = ?cs.voters, voter_count = cs.voters.len(), "raft.conf_change.applied");
            tracing::info!(index = entry.index, num_changes = change.changes.len(),
                voters = ?cs.voters, "raft.conf_change_v2.applied");
        }
        self.update_cached_status();
        if let Some(ProposalReply::Membership(tx)) = reply {
            let _ = tx.send(Ok(cs));
        }
        Ok(())
    }

    fn publish_applied_progress(&self, applied: impl FnOnce() -> u64) {
        if self.driver_publishes_applied {
            self.applied_index_atom.store(applied(), Ordering::Release);
        }
    }

    /// Release every waiter whose index the state machine's
    /// `last_applied` now covers. Called after every successful
    /// `apply_entries` pass and snapshot install.
    fn release_applied_waiters(&mut self) {
        if self.applied_waiters.is_empty() {
            return;
        }
        let applied = self.applied_index_atom.load(Ordering::Acquire);
        let mut i = 0;
        while i < self.applied_waiters.len() {
            if self.applied_waiters[i].0 <= applied {
                let (_, tx) = self.applied_waiters.swap_remove(i);
                let _ = tx.send(Ok(()));
            } else {
                i += 1;
            }
        }
    }

    /// Update the atomic cached status values from the current raw_node state.
    fn update_cached_status(&self) {
        refresh_cached_status_from_raw_node(
            &self.raw_node,
            &self.cached_leader_id,
            &self.cached_term,
            &self.cached_commit_index,
            &self.cached_last_index,
            &self.cached_membership,
        );
    }

    /// Publish what this node can observe about replication: the leader
    /// times every other member's `Progress`; a follower times its own
    /// applied index. Runs after every ready; a few map updates per member.
    fn observe_replication(&self) {
        let now = Instant::now();
        let raft = &self.raw_node.raft;
        let mut view = self.replication.write();
        if raft.state == raft::StateRole::Leader {
            let learners = raft.prs().conf().learners();
            view.observe_leader(
                raft.raft_log.committed,
                raft.prs()
                    .iter()
                    .filter(|(id, _)| **id != self.config.id)
                    .map(|(id, pr)| {
                        (
                            *id,
                            pr.state,
                            pr.matched,
                            pr.next_idx,
                            learners.contains(id),
                        )
                    }),
                now,
            );
        } else {
            view.observe_follower(self.applied_index_atom.load(Ordering::Acquire));
        }
    }

    /// A follower or learner cannot see its own lag in raft-rs's messages:
    /// heartbeats carry `min(leader commit, matched)`. Ask the leader for its
    /// commit index with a paced ReadIndex; the answer arrives as a
    /// `ReadState` and is recorded by [`Self::promote_read_states`]. raft-rs
    /// forwards it to the leader, which answers from its commit index once
    /// leadership is confirmed — no log write. A witness keeps no state to
    /// lag, and the leader is its own answer.
    fn submit_commit_probe(&mut self) {
        let raft = &self.raw_node.raft;
        if self.config.is_witness || raft.state == raft::StateRole::Leader || raft.leader_id == 0 {
            self.commit_probe.reset();
            return;
        }
        let now = Instant::now();
        if !self.commit_probe.due(now) {
            return;
        }
        let Some(context) = self.read_request_ids.allocate() else {
            return;
        };
        self.raw_node.read_index(context.to_vec());
        self.commit_probe.sent(context, now);
    }
}

/// Mirror the SSOT fields from `raw_node.raft.*` into their
/// cached slots.  SSOT for "which raft-rs field feeds which cached
/// atom / lock" — called both at construction (so sync readers see
/// the persisted-storage-restored values from t=0) and from the
/// driver loop's post-ready `update_cached_status` (so subsequent
/// ticks keep the mirrors fresh after storage writes).  Without this
/// single SSOT, a new cached_* field added to one site but not the
/// other would silently drift — the exact hazard that produced the
/// boot-race bug this helper exists to close.
///
/// Voters and all replication members share one ephemeral view. Status reads
/// copy the voter list; admission checks read membership without allocating.
fn refresh_cached_status_from_raw_node(
    raw_node: &RawNode<RaftStorage>,
    leader_id: &AtomicU64,
    term: &AtomicU64,
    commit_index: &AtomicU64,
    last_index: &AtomicU64,
    membership: &parking_lot::RwLock<MembershipSnapshot>,
) {
    leader_id.store(raw_node.raft.leader_id, Ordering::Relaxed);
    term.store(raw_node.raft.term, Ordering::Relaxed);
    commit_index.store(raw_node.raft.raft_log.committed, Ordering::Relaxed);
    last_index.store(raw_node.raft.raft_log.last_index(), Ordering::Relaxed);
    // Mirror the raft-rs `ProgressTracker` voter set via the same
    // helper `ZoneConsensusDriver::voter_ids` uses, so a future
    // semantics change (witness filter, joint-config handling, …)
    // has one place to land and cannot silently drift between the
    // driver's live read and the handle's cached mirror.
    #[cfg(all(feature = "grpc", has_protos))]
    let members = {
        let mut members: Vec<u64> = raw_node.raft.prs().iter().map(|(id, _)| *id).collect();
        members.sort_unstable();
        members
    };
    *membership.write() = MembershipSnapshot {
        voters: voter_ids_from_raw_node(raw_node),
        #[cfg(all(feature = "grpc", has_protos))]
        initialized: !members.is_empty() || raw_node.raft.raft_log.applied > 0,
        #[cfg(all(feature = "grpc", has_protos))]
        members,
    };
}

/// Read the raft-rs `ProgressTracker` voter set from `raw_node` and
/// return a sorted+deduped `Vec<u64>`.  SSOT for the "how do we ask
/// raft-rs for its authoritative voter list" question — every reader
/// (live driver access via [`ZoneConsensusDriver::voter_ids`],
/// handle-side cache refresh via [`refresh_cached_status_from_raw_node`])
/// routes through here so a future change to voter-set semantics
/// (e.g., filtering witnesses, joint-config outgoing-voters handling)
/// has exactly one place to land.
///
/// Returns the union of incoming and outgoing voters in the active
/// `JointConfig` (raft-rs's `voters().ids()` semantics), so a caller
/// during a joint-consensus transition sees both configurations —
/// the safe interpretation for quorum sizing.  Learners are
/// deliberately excluded: they must never count toward quorum.
///
/// Cheap: a raft-rs `ProgressTracker` read; no lock, no copy beyond
/// a small `Vec`.  Suitable to call once per transport-loop tick.
fn voter_ids_from_raw_node(raw_node: &RawNode<RaftStorage>) -> Vec<u64> {
    let mut ids: Vec<u64> = raw_node.raft.prs().conf().voters().ids().iter().collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Read the raft-rs `ProgressTracker` learner set from `raw_node`,
/// sorted+deduped.  Companion to [`voter_ids_from_raw_node`] — learners
/// receive replication but do not vote, so they are tracked separately
/// (never folded into the voter set that sizes quorum).
#[inline]
fn learner_ids_from_raw_node(raw_node: &RawNode<RaftStorage>) -> Vec<u64> {
    let mut ids: Vec<u64> = raw_node
        .raft
        .prs()
        .conf()
        .learners()
        .iter()
        .copied()
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// Snapshot voters + learners + caught-up learners into a [`Membership`]
    /// via the SSOT readers, so the JoinZone handler classifies a join and
    /// decides promotion off the same authoritative `ProgressTracker` view the
    /// cached status mirrors.  A learner is "caught up" when the leader has
    /// replicated up to its commit index to it (`matched >= committed`) —
    /// reachable AND current, so promoting it can't strand quorum.
    #[inline]
    fn read_membership(&self) -> Membership {
        let raw_node = &self.raw_node;
        let committed = raw_node.raft.raft_log.committed;
        let voters = voter_ids_from_raw_node(raw_node);
        let learners = learner_ids_from_raw_node(raw_node);
        let caught_up_learners = learners
            .iter()
            .copied()
            .filter(|&id| progress_matched(raw_node, id) >= committed)
            .collect();
        let learner_matched = learners
            .iter()
            .copied()
            .map(|id| (id, progress_matched(raw_node, id)))
            .collect();
        Membership {
            voters,
            learners,
            caught_up_learners,
            commit_index: committed,
            learner_matched,
            epoch: self.membership_epoch,
        }
    }
}

/// `matched` index the leader has confirmed replicated to `peer_id`, or
/// `0` if the peer has no `Progress` entry yet.  Feeds the learner→voter
/// promotion gate in [`ZoneConsensusDriver::read_membership`]: a learner with `matched >=
/// committed` is reachable AND caught up, so promoting it cannot strand
/// quorum.  `#[inline]`: a zero-cost `ProgressTracker` field read.
#[inline]
fn progress_matched(raw_node: &RawNode<RaftStorage>, peer_id: u64) -> u64 {
    raw_node
        .raft
        .prs()
        .get(peer_id)
        .map(|p| p.matched)
        .unwrap_or(0)
}

#[cfg(feature = "grpc")]
impl ZoneConsensus<super::state_machine::FullStateMachine> {
    /// Sync wrapper around ``FullStateMachine::iter_dt_mount_entries``
    /// for the kernel's startup DT_MOUNT replay.  Blocks on the
    /// state-machine RwLock via ``block_in_place`` + ``handle.block_on``
    /// so the read always observes the durable post-apply state.
    ///
    /// The prior ``try_read`` shape returned an empty Vec on contention
    /// — indistinguishable from "no DT_MOUNTs exist" — and at boot on
    /// restart the raft driver is actively applying entries restored
    /// from storage, so every try_read lost the race and
    /// ``replay_mounts_for_zone`` silently saw 0 entries against a zone
    /// whose state machine actually held DT_MOUNTs (the ``/shared``
    /// gateway).  The cross-zone mount install in ``dlc.mount`` then
    /// fell back to the node-local store under the ``#44`` warning,
    /// and federated cross-node reads on the affected mount returned
    /// FileNotFound until a fresh DT_MOUNT replicated to drive a new
    /// apply-cb fire.  No reconcile loop existed to catch the empty
    /// scan — the doc claim of "come back later" was false.
    ///
    /// ``block_in_place`` requires a multi-threaded outer runtime,
    /// which every async caller of ``ZoneManager`` already uses
    /// (``#[tokio::main(flavor = "multi_thread")]``).  Sound because
    /// ``replay_mounts_for_zone`` first waits for
    /// ``applied_index >= commit_index`` via
    /// ``wait_for_state_machine_caught_up`` — by the time we reach
    /// here the apply pass has released its write lock and the
    /// blocking read returns immediately in the steady-state.  The
    /// blocking shape only matters at the boot-window edge where the
    /// driver is still finalising the last apply; we wait that out
    /// rather than aliasing the result to "empty".
    pub fn iter_dt_mount_entries(
        &self,
        handle: &tokio::runtime::Handle,
    ) -> super::Result<Vec<(String, super::state_machine::MountDecl)>> {
        let sm = tokio::task::block_in_place(|| handle.block_on(self.state_machine.read()));
        sm.iter_dt_mount_entries()
    }

    /// Sync handle to the state machine's shared advisory lock state.
    ///
    /// Returns a clone of the SSOT ``Arc<Mutex<LockState>>`` cached at
    /// ``ZoneConsensus`` construction. No async lock involved — the
    /// previous implementation called ``state_machine.blocking_read()``
    /// which panics when invoked from inside a tokio runtime worker
    /// (e.g. the mount-apply callback that constructs
    /// ``DistributedLocks::new``).
    ///
    /// Sound because ``FullStateMachine.advisory`` holds the same Arc
    /// for life — snapshot restore swaps inner ``LockState`` under the
    /// existing parking_lot mutex (see ``FullStateMachine::restore_snapshot``).
    pub fn advisory_state_blocking(
        &self,
    ) -> Arc<parking_lot::Mutex<crate::raft::state_machine::LockState>> {
        Arc::clone(
            self.advisory_handle
                .as_ref()
                .expect("FullStateMachine always returns Some(advisory_handle)"),
        )
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "grpc", has_protos))]
    mod peer_routes;
    mod snapshot_retention;

    use super::*;
    use crate::raft::state_machine::{FullStateMachine, WitnessStateMachine};
    use crate::storage::RedbStore;
    use tempfile::TempDir;

    /// Create a test node pair (handle + driver).
    fn create_test_node() -> (
        ZoneConsensus<WitnessStateMachine>,
        ZoneConsensusDriver<WitnessStateMachine>,
        TempDir,
    ) {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("witness")).unwrap();
        let state_machine = WitnessStateMachine::new(&store).unwrap();

        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };

        let (handle, driver) = ZoneConsensus::new(config, storage, state_machine, None).unwrap();
        (handle, driver, dir)
    }

    #[tokio::test]
    async fn test_node_creation() {
        let (handle, _driver, _dir) = create_test_node();

        assert_eq!(handle.id(), 1);
        assert!(!handle.is_witness());
    }

    #[tokio::test]
    async fn test_driver_report_unreachable_and_snapshot_are_safe_pass_throughs() {
        // Pin the contract that transport_loop relies on: the driver
        // exposes `report_unreachable` and `report_snapshot` that
        // never panic, even when the peer_id is unknown to raft-rs
        // (the realistic case — a freshly-joined Learner reporting
        // failure before its Progress entry has been populated, or
        // a stale peer_id from a wipe-rejoin still queued in the
        // mpsc channel).  raft-rs's underlying `report_*` calls
        // no-op gracefully on unknown peers, but we want a guard at
        // our boundary too so a future raft-rs version change
        // doesn't silently destabilise the driver loop.
        let (_handle, mut driver, _dir) = create_test_node();

        // Unknown peer — must be a no-op, not a panic.
        driver.report_unreachable(9_999_999);
        driver.report_snapshot(9_999_999, raft::SnapshotStatus::Failure);
        driver.report_snapshot(9_999_999, raft::SnapshotStatus::Finish);

        // Self id — also safe (raft-rs no-ops; we never send to self
        // but the failure channel could in theory deliver one).
        let self_id = driver.config().id;
        driver.report_unreachable(self_id);
        driver.report_snapshot(self_id, raft::SnapshotStatus::Failure);
    }

    #[tokio::test]
    async fn test_witness_node() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("witness")).unwrap();
        let state_machine = WitnessStateMachine::new(&store).unwrap();

        let config = RaftConfig::witness(1);
        let (handle, _driver) = ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        assert!(handle.is_witness());
        assert!(
            handle.voters().is_empty() && handle.last_index() == 0,
            "a witness never bootstraps a ConfState of its own"
        );
    }

    #[tokio::test]
    async fn test_bootstrap_conf_state() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();

        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };

        let (handle, _driver) = ZoneConsensus::new(config, storage, state_machine, None).unwrap();
        assert_eq!(handle.id(), 1);
        assert_eq!(handle.voters(), vec![1u64]);
    }

    /// A zone's only voter has no leader to wait for. It leads when it is
    /// constructed, at the zone's founding and at every reopening.
    #[tokio::test]
    async fn a_sole_voter_leads_from_construction() {
        let dir = TempDir::new().unwrap();
        let open = |skip_bootstrap| {
            let storage = RaftStorage::open(dir.path()).unwrap();
            let store = RedbStore::open(dir.path().join("sm")).unwrap();
            let state_machine = FullStateMachine::new(&store).unwrap();
            let config = RaftConfig {
                id: 1,
                skip_bootstrap,
                // No tick falls due in this test, so the election timer has no part in it.
                tick_interval: Duration::from_secs(3600),
                ..Default::default()
            };
            ZoneConsensus::new(config, storage, state_machine, None).unwrap()
        };

        let (handle, mut driver) = open(false);
        assert!(handle.is_leader());
        assert_eq!(handle.leader_id(), Some(1));
        let founded = handle.term();
        // The rounds that follow persist the election and commit the term's first entry.
        assert!(!driver.raw_node.raft.commit_to_current_term());
        while driver.has_ready() {
            driver.advance().await.unwrap();
        }
        assert!(driver.raw_node.raft.commit_to_current_term());
        assert!(handle.is_leader());
        assert_eq!(handle.term(), founded);
        drop((handle, driver));

        let (handle, _driver) = open(true);
        assert!(handle.is_leader());
        assert_eq!(handle.term(), founded + 1);
    }

    /// Any other member is constructed a follower: one of several voters
    /// waits for the others, and a witness votes and never leads.
    #[tokio::test]
    async fn a_member_that_cannot_lead_alone_waits_for_a_leader() {
        let (one_of_two, _driver, _dir) = super::test_cluster::node(1, &[1, 2]);
        assert!(!one_of_two.is_leader());
        assert_eq!(one_of_two.leader_id(), None);

        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        storage
            .write(LogWrite::conf_state(&ConfState {
                voters: vec![1],
                ..Default::default()
            }))
            .unwrap();
        let store = RedbStore::open(dir.path().join("witness")).unwrap();
        let state_machine = WitnessStateMachine::new(&store).unwrap();
        let (witness, _driver) =
            ZoneConsensus::new(RaftConfig::witness(1), storage, state_machine, None).unwrap();
        assert_eq!(witness.voters(), vec![1u64]);
        assert!(!witness.is_leader());
        assert_eq!(witness.leader_id(), None);
    }

    /// #7 dynamic-membership regression: `cached_membership` mirror MUST
    /// update after a ConfChange applies, otherwise the handle-side
    /// `voters()` reads a stale set and `GetClusterInfo` under-reports
    /// membership after every join/leave.  Drives the raft loop
    /// through a real `AddNode` propose-commit-apply cycle and asserts
    /// (a) the handle-side cache reflects the new voter, and (b) the
    /// driver-side live read agrees — the SSOT invariant that motivated
    /// extracting `voter_ids_from_raw_node`.
    ///
    /// Uses `AddNode` rather than `AddLearnerNode` so the test
    /// exercises the actual voter-count path (learners deliberately
    /// excluded from `voter_ids()`).  Single-node cluster: self is
    /// majority for the AddNode commit, so the ConfChange lands
    /// without a live peer 2.
    #[tokio::test]
    async fn test_cached_membership_updates_on_conf_change_apply() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let cs = ConfState {
            voters: vec![1],
            ..Default::default()
        };
        storage.write(LogWrite::conf_state(&cs)).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();

        let config = RaftConfig {
            id: 1,
            skip_bootstrap: true,
            tick_interval: Duration::from_millis(10),
            ..Default::default()
        };
        let (handle, mut driver) =
            ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        assert!(
            handle.is_leader(),
            "a zone's only voter leads from construction"
        );
        driver.process_messages();
        driver
            .advance()
            .await
            .expect("the round that persists the election");
        assert_eq!(
            handle.voters(),
            vec![1u64],
            "pre-conf-change baseline: voters() reflects the seeded [1] set"
        );

        // Propose adding voter 2.  On a 1-voter cluster self is
        // majority, so the AddNode commits + applies without a live
        // peer 2 — see the `test_advance_recovers_from_rejected_conf_change`
        // sibling for the same propose pattern.
        let mut cc = ConfChange::default();
        cc.set_change_type(ConfChangeType::AddNode);
        cc.node_id = 2;
        driver
            .raw_node
            .propose_conf_change(vec![], cc)
            .expect("propose AddNode(2)");

        // Advance until the cache reflects [1, 2].  Bounded loop so
        // a hang shows up as a test failure rather than a CI timeout.
        let mut mirrored = false;
        for _ in 0..50 {
            driver.process_messages();
            driver
                .advance()
                .await
                .expect("advance during AddNode apply must be Ok");
            if handle.voters() == vec![1u64, 2u64] {
                mirrored = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            mirrored,
            "cached_membership must reflect the applied ConfChange within the bounded advance loop; \
             saw {:?} on last read",
            handle.voters()
        );

        #[cfg(all(feature = "grpc", has_protos))]
        {
            assert!(
                !handle.covers_membership(std::iter::empty()),
                "2 is missing"
            );
            assert!(handle.covers_membership(std::iter::once(2)));
            assert!(handle.covers_membership([1, 2].into_iter()), "itself named");
            assert!(
                !handle.covers_membership([2, 3].into_iter()),
                "3 is no member"
            );
        }

        // SSOT mirror invariant: handle-side cache and driver-side
        // live read of raw_node's ProgressTracker must agree, or
        // `GetClusterInfo` reports a different membership than the
        // one the driver's replication loop uses for quorum sizing.
        assert_eq!(
            handle.voters(),
            driver.voter_ids(),
            "handle.voters() (cached) must equal driver.voter_ids() (live) after ConfChange apply"
        );
    }

    /// `tick_is_noop` gates whether the transport loop may sleep with no timer
    /// at all, so it has to be exactly right about which raft states have
    /// time-based work.  A member waiting for a leader owes an election
    /// timeout.  A tenant zone goes from lone leader (owes nothing) to leader
    /// with a learner attached (owes that learner a heartbeat) to leader with
    /// a second voter (owes heartbeats + quorum).
    #[tokio::test]
    async fn tick_is_noop_only_while_a_lone_leader_has_nobody_to_talk_to() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();
        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };
        let (handle, mut driver) =
            ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        // A member that waits for a leader has time-based work: its election
        // timeout is how the zone replaces a leader it has lost.
        let (_waiting, follower, _follower_dir) = super::test_cluster::node(1, &[1, 2]);
        assert!(
            !follower.tick_is_noop(),
            "a follower must keep ticking: its election timeout replaces a lost leader"
        );

        // The zone's only voter leads from construction. Its election is in
        // the first Ready, which keeps the loop awake until it is persisted.
        assert!(handle.is_leader());
        assert!(driver.has_ready());
        while driver.has_ready() {
            driver.process_messages();
            driver.advance().await.expect("advance after construction");
        }
        assert!(
            driver.tick_is_noop(),
            "a lone leader broadcasts to nobody, so its ticks are unobservable — this is the \
             state an idle single-tenant zone parks in"
        );

        // A learner joins: it is not a voter, but the leader still has to
        // heartbeat it, so ticking is observable again.
        let mut cc = ConfChange::default();
        cc.set_change_type(ConfChangeType::AddLearnerNode);
        cc.node_id = 2;
        driver
            .raw_node
            .propose_conf_change(vec![], cc)
            .expect("propose AddLearnerNode(2)");
        let mut applied = false;
        for _ in 0..50 {
            driver.process_messages();
            driver
                .advance()
                .await
                .expect("advance during AddLearnerNode");
            if !driver.tick_is_noop() {
                applied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            applied,
            "a lone voter with a learner attached must keep ticking — bcast_heartbeat iterates \
             learners too, so parking would starve the learner of heartbeats"
        );

        // And with a real second voter, plainly not a no-op.
        let mut cc = ConfChange::default();
        cc.set_change_type(ConfChangeType::AddNode);
        cc.node_id = 3;
        driver
            .raw_node
            .propose_conf_change(vec![], cc)
            .expect("propose AddNode(3)");
        for _ in 0..50 {
            driver.process_messages();
            driver.advance().await.expect("advance during AddNode");
            if driver.voter_ids().len() > 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            driver.voter_ids().len() > 1 && !driver.tick_is_noop(),
            "a multi-voter zone keeps exactly its previous tick cadence"
        );
    }

    /// The message path the parked loop depends on: a proposal submitted on the
    /// handle must be observable through `recv_and_handle`, which is what wakes
    /// a parked zone.  Also pins its closed-channel signal, without which the
    /// loop would spin on a dropped zone.
    #[tokio::test]
    async fn recv_and_handle_delivers_a_proposal_and_reports_channel_close() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();
        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };
        let (handle, mut driver) =
            ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        // `propose` only enqueues on the leader, which the only voter is.
        assert!(handle.is_leader());
        driver.process_messages();
        driver
            .advance()
            .await
            .expect("the round that persists the election");

        let proposer = handle.clone();
        let proposal = tokio::spawn(async move {
            proposer
                .propose(Command::SetMetadata {
                    key: "wake".to_string(),
                    value: b"me".to_vec(),
                })
                .await
        });

        // The await that replaces the timer: it must resolve once the proposal
        // lands, with no tick in between.
        tokio::time::timeout(Duration::from_secs(5), driver.recv_and_handle())
            .await
            .expect("recv_and_handle must wake on a proposal, not wait for a tick")
            .then_some(())
            .expect("channel must still be open while a handle is alive");

        for _ in 0..50 {
            driver
                .advance()
                .await
                .expect("advance to commit the proposal");
            if proposal.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        proposal
            .await
            .expect("proposal task")
            .expect("proposal must commit");

        // Every handle gone → the channel closes and the loop must stop
        // selecting on it (a closed channel resolves instantly, forever).
        drop(handle);
        assert!(
            !driver.recv_and_handle().await,
            "recv_and_handle must report a closed channel so the loop can drop that arm"
        );
    }

    /// #7 regression: `ZoneConsensus::voters` (used by
    /// `ZoneApiService::GetClusterInfo`) reads from raft-rs ConfState,
    /// NOT the transport peer_addrs union that made the leader appear
    /// twice.  Contract: fresh 1-voter bootstrap ⇒ `voters() == [self.id]`;
    /// handle and driver mirrors agree; no duplicates; the transport
    /// address book does NOT bleed into the voter set.
    #[tokio::test]
    async fn test_voters_ssot_matches_confstate_not_peer_addrs() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();

        // The bug (#7) was that the transport address book bled into
        // `GetClusterInfo.config.voters`; voters come from
        // `cached_membership` populated from raft-rs's `ProgressTracker`,
        // which for a fresh 1-voter bootstrap holds exactly `[self.id]`.
        let config = RaftConfig {
            id: 42,
            ..Default::default()
        };
        let (handle, driver) = ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        let handle_voters = handle.voters();
        assert_eq!(
            handle_voters,
            vec![42u64],
            "voters() must reflect raft ConfState (self only after fresh bootstrap), \
             not the transport peer address book"
        );

        // Mirror invariant: handle-side cache matches driver-side
        // live read of raw_node's ProgressTracker.
        assert_eq!(
            handle_voters,
            driver.voter_ids(),
            "handle.voters() (cached mirror) must equal driver.voter_ids() (live raw_node read)"
        );

        // No duplicates — the exact 'leader appears twice' symptom
        // this SSOT refactor closes.
        let mut sorted = handle_voters.clone();
        sorted.dedup();
        assert_eq!(
            sorted, handle_voters,
            "voters() must not contain duplicates (issue #7)"
        );
    }

    // ── learner-then-promote membership change (raft-canonical) ──────
    //
    // These cover the JoinZone learner-then-promote gate at the driver
    // layer (the async `membership()` / `await_peer_caught_up()` handle
    // methods round-trip through the driver channel, which the manual
    // pump-in-task test harness would deadlock, so we exercise the
    // driver-side primitives directly — the actual correctness core).

    /// Build a fresh single-voter node and drive it to leadership — the
    /// setup shared by the promotion-gate tests.
    async fn leader_1voter() -> (
        ZoneConsensus<FullStateMachine>,
        ZoneConsensusDriver<FullStateMachine>,
        TempDir,
    ) {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let cs = ConfState {
            voters: vec![1],
            ..Default::default()
        };
        storage.write(LogWrite::conf_state(&cs)).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();
        let config = RaftConfig {
            id: 1,
            skip_bootstrap: true,
            tick_interval: Duration::from_millis(10),
            ..Default::default()
        };
        let (handle, mut driver) =
            ZoneConsensus::new(config, storage, state_machine, None).unwrap();
        assert!(
            handle.is_leader(),
            "a zone's only voter leads from construction"
        );
        driver.process_messages();
        driver
            .advance()
            .await
            .expect("the round that persists the election");
        (handle, driver, dir)
    }

    /// Advance `driver` until the applied membership satisfies `done`.
    async fn advance_until_membership(
        driver: &mut ZoneConsensusDriver<FullStateMachine>,
        done: impl Fn(&Membership) -> bool,
    ) {
        for _ in 0..100 {
            driver.process_messages();
            driver
                .advance()
                .await
                .expect("advance during membership apply");
            let state = driver.read_membership();
            let joint = !driver
                .raw_node
                .store()
                .conf_state()
                .unwrap()
                .voters_outgoing
                .is_empty();
            if done(&state) && !joint {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "membership change did not apply within the bounded loop: {:?} {:?}",
            driver.read_membership(),
            driver.raw_node.store().conf_state()
        );
    }

    async fn storage_after_promotion() -> (TempDir, RaftConfig, u64, ConfState) {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let sm = FullStateMachine::new(&store).unwrap();
        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };
        let (handle, mut driver) = ZoneConsensus::new(config, storage, sm, None).unwrap();
        assert!(handle.is_leader());
        driver.advance().await.unwrap();
        // Separate learner admission and promotion across the bounded Ready batches on restart.
        driver.raw_node.propose(Vec::new(), Vec::new()).unwrap();
        let fence = driver.raw_node.raft.raft_log.last_index();
        while handle.applied_index() < fence {
            driver.advance().await.unwrap();
        }

        let mut add = ConfChange::default();
        add.set_change_type(ConfChangeType::AddLearnerNode);
        add.node_id = 2;
        driver.raw_node.propose_conf_change(vec![], add).unwrap();
        advance_until_membership(&mut driver, |m| m.learners == [2]).await;

        let historical = driver.raw_node.store().conf_state().unwrap();

        let mut promote = ConfChange::default();
        promote.set_change_type(ConfChangeType::AddNode);
        promote.node_id = 2;
        driver
            .raw_node
            .propose_conf_change(vec![], promote)
            .unwrap();
        advance_until_membership(&mut driver, |m| m.voters == [1, 2]).await;
        let promotion = handle.commit_index();
        assert_eq!(handle.applied_index(), promotion);
        let config = driver.config().clone();
        (dir, config, promotion, historical)
    }

    #[tokio::test]
    async fn restarting_a_promoted_voter_set_preserves_it_throughout_recovery() {
        let (dir, config, promotion, _) = storage_after_promotion().await;
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let sm = FullStateMachine::new(&store).unwrap();
        assert_eq!(sm.last_applied_index(), promotion);
        let (handle, mut restarted) = ZoneConsensus::new(config, storage, sm, None).unwrap();
        // A small delivery budget makes intermediate membership observable between Ready batches.
        restarted.raw_node.raft.set_max_committed_size_per_ready(1);
        for _ in 0..=promotion {
            let mut visible = handle.voters();
            visible.sort_unstable();
            let mut durable = restarted.raw_node.store().conf_state().unwrap().voters;
            durable.sort_unstable();
            assert_eq!(
                (visible, durable),
                (vec![1, 2], vec![1, 2]),
                "restart regressed public or durable membership"
            );
            if !restarted.raw_node.has_ready() {
                return;
            }
            restarted.advance().await.unwrap();
        }
        panic!("restart did not finish delivering its committed log");
    }

    #[tokio::test]
    async fn restart_recovers_a_legacy_membership_replay_interrupted_after_demotion() {
        let (dir, config, promotion, historical) = storage_after_promotion().await;
        let storage = RaftStorage::open(dir.path()).unwrap();
        // A previous runtime could persist this earlier configuration while redelivering
        // the AddLearner entry. Its committed log and the application's durable index
        // already include the subsequent promotion.
        storage.write(LogWrite::conf_state(&historical)).unwrap();
        drop(storage);

        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let sm = FullStateMachine::new(&store).unwrap();
        assert_eq!(sm.last_applied_index(), promotion);
        assert_eq!(
            storage.initial_state().unwrap().hard_state.commit,
            promotion
        );
        let (handle, _driver) = ZoneConsensus::new(config, storage, sm, None).unwrap();
        let mut voters = handle.voters();
        voters.sort_unstable();
        assert_eq!(
            voters,
            [1, 2],
            "opened a configuration older than the committed promotion"
        );
    }

    #[tokio::test]
    async fn restart_finishes_the_address_effect_of_a_persisted_joint_transition() {
        use raft::eraftpb::{ConfChangeSingle, ConfChangeTransition};
        let (handle, mut driver, dir) = leader_1voter().await;
        let before = handle.applied_index();
        let mut change = ConfChangeV2::default();
        change.set_transition(ConfChangeTransition::Explicit);
        change.context = b"nexus-2:9000".to_vec().into();
        let mut peer = ConfChangeSingle::default();
        peer.set_change_type(ConfChangeType::AddNode);
        peer.node_id = 2;
        change.changes.push(peer);
        driver
            .raw_node
            .propose_conf_change(vec![], change.clone())
            .unwrap();

        // Stop between the durable ConfState and the address transaction for the same entry.
        let ready = driver.raw_node.ready();
        let index = ready.entries().last().unwrap().index;
        driver
            .raw_node
            .mut_store()
            .write(LogWrite::entries(ready.entries()))
            .unwrap();
        if let Some(hard) = ready.hs() {
            driver
                .raw_node
                .mut_store()
                .write(LogWrite::hard_state(hard))
                .unwrap();
        }
        let _light = driver.raw_node.advance_append(ready);
        let hard = driver.raw_node.raft.hard_state();
        assert_eq!(hard.commit, index);
        driver
            .raw_node
            .mut_store()
            .write(LogWrite::hard_state(&hard))
            .unwrap();
        let joint = driver.raw_node.apply_conf_change(&change).unwrap();
        assert_eq!(joint.voters_outgoing, [1]);
        driver
            .raw_node
            .mut_store()
            .write(LogWrite::conf_state(&joint))
            .unwrap();
        assert_eq!(handle.applied_index(), before);
        assert!(before < index);
        let config = driver.config().clone();
        drop(driver);
        drop(handle);

        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let sm = FullStateMachine::new(&store).unwrap();
        let (_handle, mut reopened) = ZoneConsensus::new(config, storage, sm, None).unwrap();
        for _ in 0..=index {
            if !reopened.raw_node.has_ready() {
                break;
            }
            reopened.advance().await.unwrap();
        }
        assert_eq!(
            applied_member_addresses(&reopened).await,
            (vec![(2, "nexus-2:9000".to_owned())], index)
        );
        let recovered = reopened.raw_node.store().conf_state().unwrap();
        assert_eq!(recovered.voters_outgoing, joint.voters_outgoing);
    }

    async fn applied_member_addresses(
        driver: &ZoneConsensusDriver<FullStateMachine>,
    ) -> (Vec<(u64, String)>, u64) {
        let sm = driver.state_machine.read().await;
        let mut records = sm.member_addresses().unwrap().unwrap();
        records.sort();
        (records, sm.last_applied_index())
    }

    /// A V1 change writes its address effect at its own log index: the
    /// AddLearnerNode context becomes the learner's record, and RemoveNode
    /// deletes it, each committed with that entry's applied marker.
    #[tokio::test]
    async fn conf_change_v1_writes_and_deletes_the_member_address_at_its_index() {
        let (_handle, mut driver, _dir) = leader_1voter().await;

        let mut add = ConfChange::default();
        add.set_change_type(ConfChangeType::AddLearnerNode);
        add.node_id = 2;
        add.context = b"https://nexus-2:9000".to_vec().into();
        driver.raw_node.propose_conf_change(vec![], add).unwrap();
        let add_index = driver.raw_node.raft.raft_log.last_index();
        advance_until_membership(&mut driver, |m| m.learners == vec![2]).await;
        assert_eq!(
            applied_member_addresses(&driver).await,
            (vec![(2, "nexus-2:9000".to_string())], add_index)
        );

        let mut remove = ConfChange::default();
        remove.set_change_type(ConfChangeType::RemoveNode);
        remove.node_id = 2;
        driver.raw_node.propose_conf_change(vec![], remove).unwrap();
        let remove_index = driver.raw_node.raft.raft_log.last_index();
        advance_until_membership(&mut driver, |m| m.learners.is_empty()).await;
        assert_eq!(
            applied_member_addresses(&driver).await,
            (Vec::new(), remove_index)
        );
    }

    /// The V2 arm derives the same effect from the shared context: a single
    /// add is named, several adds are not, and a removal deletes.
    #[tokio::test]
    async fn conf_change_v2_writes_and_deletes_the_member_address_at_its_index() {
        use raft::eraftpb::ConfChangeSingle;
        fn v2(changes: &[(ConfChangeType, u64)], context: &[u8]) -> ConfChangeV2 {
            ConfChangeV2 {
                changes: changes
                    .iter()
                    .map(|&(change_type, node_id)| ConfChangeSingle {
                        change_type,
                        node_id,
                        ..Default::default()
                    })
                    .collect::<Vec<_>>()
                    .into(),
                context: context.to_vec().into(),
                ..Default::default()
            }
        }
        let (_handle, mut driver, _dir) = leader_1voter().await;

        driver
            .raw_node
            .propose_conf_change(
                vec![],
                v2(&[(ConfChangeType::AddLearnerNode, 3)], b"nexus-3:9000"),
            )
            .unwrap();
        let add_index = driver.raw_node.raft.raft_log.last_index();
        advance_until_membership(&mut driver, |m| m.learners == vec![3]).await;
        assert_eq!(
            applied_member_addresses(&driver).await,
            (vec![(3, "nexus-3:9000".to_string())], add_index)
        );

        // Two adds share one context, so neither is named; the joint
        // transition and raft-rs's automatic leave apply without records.
        driver
            .raw_node
            .propose_conf_change(
                vec![],
                v2(
                    &[
                        (ConfChangeType::AddLearnerNode, 4),
                        (ConfChangeType::AddLearnerNode, 5),
                    ],
                    b"nexus-4:9000",
                ),
            )
            .unwrap();
        advance_until_membership(&mut driver, |m| m.learners == vec![3, 4, 5]).await;
        assert_eq!(
            applied_member_addresses(&driver).await.0,
            vec![(3, "nexus-3:9000".to_string())]
        );

        driver
            .raw_node
            .propose_conf_change(vec![], v2(&[(ConfChangeType::RemoveNode, 3)], b""))
            .unwrap();
        let remove_index = driver.raw_node.raft.raft_log.last_index();
        advance_until_membership(&mut driver, |m| m.learners == vec![4, 5]).await;
        assert_eq!(
            applied_member_addresses(&driver).await,
            (Vec::new(), remove_index)
        );
    }

    /// The promotion gate: a learner is tracked distinctly from voters, and
    /// an UNREACHABLE learner (its `matched` stays 0 < the leader's commit
    /// index) is NOT reported in `caught_up_learners` — so the stateless
    /// JoinZone handler never promotes it to voter (the guard against
    /// stranding quorum with an unreachable voter). The positive path (a
    /// caught-up learner IS promoted) needs a real replicating peer and is
    /// covered by the live cross-machine acceptance, not a single-node unit.
    #[tokio::test]
    async fn test_unreachable_learner_is_not_caught_up_so_not_promotable() {
        let (_handle, mut driver, _dir) = leader_1voter().await;

        // Field-wise rather than against a whole literal: `commit_index` is
        // whatever this fixture's log happens to be, so pinning it would assert
        // the fixture rather than the membership, and filling it from a second
        // `read_membership` call would make that field compare equal to itself.
        let baseline = driver.read_membership();
        assert_eq!(baseline.voters, vec![1], "baseline: self is sole voter");
        assert!(baseline.learners.is_empty(), "baseline: no learners");
        assert!(
            baseline.caught_up_learners.is_empty(),
            "baseline: no caught-up learners"
        );
        assert!(
            baseline.learner_matched.is_empty(),
            "baseline: no learner has a replication position yet"
        );

        // Add node 2 as a LEARNER — there is no live peer 2 to replicate to.
        let mut cc = ConfChange::default();
        cc.set_change_type(ConfChangeType::AddLearnerNode);
        cc.node_id = 2;
        driver
            .raw_node
            .propose_conf_change(vec![], cc)
            .expect("propose AddLearnerNode(2)");

        let mut applied = false;
        for _ in 0..50 {
            driver.process_messages();
            driver
                .advance()
                .await
                .expect("advance during AddLearnerNode apply");
            if driver.read_membership().learners == vec![2] {
                applied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            applied,
            "AddLearnerNode(2) must apply within the bounded loop"
        );

        let m = driver.read_membership();
        assert_eq!(m.voters, vec![1], "a learner must NOT enter the voter set");
        assert_eq!(m.learners, vec![2]);
        assert!(m.is_voter(1) && !m.is_learner(1));
        assert!(m.is_learner(2) && !m.is_voter(2));
        // The unreachable learner's matched stays 0 < committed, so it is
        // NOT caught up ⇒ the handler will not promote it. The safety gate.
        assert_eq!(progress_matched(&driver.raw_node, 2), 0);
        assert!(
            m.caught_up_learners.is_empty() && !m.is_caught_up_learner(2),
            "an unreachable learner must not be reported caught-up (never promotable)"
        );
    }

    #[tokio::test]
    async fn test_with_state_machine() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();

        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };

        let (handle, _driver) = ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        let result = handle
            .with_state_machine(|sm| sm.get_metadata("/nonexistent"))
            .await;
        assert!(result.unwrap().is_none());
    }

    /// Regression: a committed ConfChange that empties the voter set makes
    /// raft-rs `apply_conf_change` return "removed all voters". The driver
    /// must treat it as a *rejected* change — advance `applied_index` past
    /// it and keep returning `Ok` — rather than propagating the error and
    /// leaking the `Ready`, which previously re-delivered the same entry
    /// every tick (an infinite apply-error loop that starved the shared
    /// tokio runtime and stalled the gRPC server's new-connection path).
    #[tokio::test]
    async fn test_advance_recovers_from_rejected_conf_change() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let cs = ConfState {
            voters: vec![1],
            ..Default::default()
        };
        storage.write(LogWrite::conf_state(&cs)).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();

        let config = RaftConfig {
            id: 1,
            skip_bootstrap: true,
            tick_interval: Duration::from_millis(10),
            ..Default::default()
        };
        let (handle, mut driver) =
            ZoneConsensus::new(config, storage, state_machine, None).unwrap();

        assert!(
            handle.is_leader(),
            "a zone's only voter leads from construction"
        );
        driver.process_messages();
        driver
            .advance()
            .await
            .expect("advance before conf change must be Ok");

        // Propose removing the only voter. On a single-voter group this
        // commits via self-ack, then fails at apply with "removed all
        // voters" — exactly the wipe-rejoin failure mode.
        let mut cc = ConfChange::default();
        cc.set_change_type(ConfChangeType::RemoveNode);
        cc.node_id = 1;
        driver
            .raw_node
            .propose_conf_change(vec![], cc)
            .expect("propose RemoveNode");

        let applied_before = handle.applied_index();

        // Every advance() must stay Ok and applied_index must move past the
        // rejected entry. On the pre-fix code advance() returned Err here
        // forever and applied_index never advanced.
        for _ in 0..50 {
            driver.process_messages();
            driver
                .advance()
                .await
                .expect("advance must stay Ok after a rejected conf change");
            if handle.applied_index() > applied_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert!(
            handle.applied_index() > applied_before,
            "applied_index must advance past the rejected conf change \
             (was {applied_before}, now {})",
            handle.applied_index(),
        );
        // The rejected self-removal left membership unchanged, so the node
        // is still a working leader.
        assert!(
            handle.is_leader(),
            "leader must survive a rejected self-removal",
        );
    }

    /// Mini transport loop for tests — mirrors production TransportLoop.
    /// Each driver runs in its own task, routes messages via handles.
    async fn run_test_driver(
        mut driver: ZoneConsensusDriver<FullStateMachine>,
        my_idx: usize,
        all_handles: Vec<ZoneConsensus<FullStateMachine>>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                _ = shutdown_rx.changed() => break,
            }

            driver.process_messages();
            match driver.advance().await {
                Ok(messages) => {
                    for msg in messages {
                        let target_idx = msg.to as usize - 1;
                        if target_idx < all_handles.len() && target_idx != my_idx {
                            let _ = all_handles[target_idx].step(msg).await;
                        }
                    }
                }
                Err(e) => tracing::warn!("test driver advance error: {}", e),
            }
        }
    }

    #[tokio::test]
    async fn test_three_node_consensus() {
        // Step 1: create all nodes (handles + drivers).
        //
        // Under the opaque-ID contract a real 3-node cluster forms by:
        //   - one node `create_zone` (1-voter)
        //   - the other two `JoinZone` → leader proposes AddNode
        // For this unit test we pre-seed the committed 3-voter
        // ConfState directly into each node's storage and set
        // `skip_bootstrap=true`, simulating "AddNode for everyone has
        // already committed".  The behavior under test is what
        // happens AFTER membership stabilizes — leader election,
        // proposal replication, ReadIndex linearizability.
        let mut handles = Vec::new();
        let mut drivers = Vec::new();
        let mut _dirs = Vec::new();

        for id in 1..=3u64 {
            let dir = TempDir::new().unwrap();
            let storage = RaftStorage::open(dir.path()).unwrap();
            // Pre-seed the committed ConfState — the path the AddNode
            // ConfChange would have taken in production.
            let cs = ConfState {
                voters: vec![1, 2, 3],
                ..Default::default()
            };
            storage.write(LogWrite::conf_state(&cs)).unwrap();

            let store = RedbStore::open(dir.path().join("sm")).unwrap();
            let state_machine = FullStateMachine::new(&store).unwrap();

            let config = RaftConfig {
                id,
                // Address book — no ConfState role anymore.
                skip_bootstrap: true,
                tick_interval: Duration::from_millis(10),
                ..Default::default()
            };

            let (handle, driver) =
                ZoneConsensus::new(config, storage, state_machine, None).unwrap();
            handles.push(handle);
            drivers.push(driver);
            _dirs.push(dir);
        }

        // Step 2: spawn each driver in its own task (production-like)
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        for (i, driver) in drivers.into_iter().enumerate() {
            let all_handles = handles.clone();
            let shutdown_rx = shutdown_tx.subscribe();
            tokio::spawn(run_test_driver(driver, i, all_handles, shutdown_rx));
        }

        // Yield to let spawned driver tasks start
        tokio::task::yield_now().await;

        // Step 3: trigger election on node 1
        handles[0].campaign().await.unwrap();

        // Wait for leader election.
        // The drivers run on 10ms intervals; election needs ~3 rounds of
        // message exchange (MsgVote → MsgVoteResp → leader heartbeat).
        let mut leader_elected = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if handles.iter().any(|h| h.is_leader()) {
                leader_elected = true;
                break;
            }
        }
        assert!(leader_elected, "Leader election must complete");

        let mut leader_count = 0;
        let mut leader_idx = 0;
        for (i, handle) in handles.iter().enumerate() {
            if handle.is_leader() {
                leader_count += 1;
                leader_idx = i;
            }
        }
        assert_eq!(leader_count, 1, "Expected exactly 1 leader");

        // Step 4: propose a command on the leader
        let cmd = Command::SetMetadata {
            key: "/test.txt".into(),
            value: b"hello world".to_vec(),
        };
        let result = handles[leader_idx].propose(cmd).await.unwrap();
        assert!(
            matches!(result, CommandResult::Success),
            "Proposal should succeed"
        );

        // Wait for replication: poll until all nodes have the data,
        // instead of a blanket sleep.
        let mut all_replicated = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut ok = true;
            for handle in &handles {
                let has_it = handle
                    .with_state_machine(|sm| sm.get_metadata("/test.txt"))
                    .await
                    .map(|v| v.is_some())
                    .unwrap_or(false);
                if !has_it {
                    ok = false;
                    break;
                }
            }
            if ok {
                all_replicated = true;
                break;
            }
        }
        assert!(all_replicated, "Replication to all nodes must complete");

        // Step 5: EC propose — returns immediately without waiting for commit
        let ec_cmd = Command::SetMetadata {
            key: "/ec-test.txt".into(),
            value: b"eventual".to_vec(),
        };
        let ec_result = handles[leader_idx].propose_ec(ec_cmd).await;
        assert!(ec_result.is_ok(), "EC propose should return Ok immediately");

        // Step 6: linearizable read via ReadIndex.
        // Fire on every node (including followers) so we exercise
        // both the leader-local fast path and the follower
        // forward-to-leader path. Every caller must observe the
        // write from step 4.
        for (i, handle) in handles.iter().enumerate() {
            let value = tokio::time::timeout(
                Duration::from_secs(5),
                handle.read_linearizable(|sm| sm.get_metadata("/test.txt")),
            )
            .await
            .unwrap_or_else(|_| panic!("ReadIndex on node {i} must complete"))
            .unwrap_or_else(|e| panic!("read_linearizable on node {i}: {e}"))
            .unwrap_or_else(|e| panic!("get_metadata on node {i}: {e:?}"));
            assert_eq!(
                value,
                Some(b"hello world".to_vec()),
                "node {i} linearizable read must see the committed write"
            );
        }

        // Shutdown all drivers
        let _ = shutdown_tx.send(true);
    }

    /// Regression test: single-node ConfState must include self as voter.
    ///
    /// raft-rs's `RawNode` expects the node to be in the voter set before
    /// `campaign()`; an empty voter set panics at `raft.rs:1225`. A founder's
    /// bootstrap writes ConfState `voters=[self.id]`.
    ///
    /// This test is deterministic: no async, no timers, no polling.
    /// It verifies the persisted ConfState directly after ZoneConsensus::new().
    #[test]
    fn test_single_node_conf_state_includes_self() {
        let dir = TempDir::new().unwrap();

        // Create ZoneConsensus, then drop to release redb lock.
        {
            let storage = RaftStorage::open(dir.path()).unwrap();
            let store = RedbStore::open(dir.path().join("sm")).unwrap();
            let state_machine = FullStateMachine::new(&store).unwrap();

            let config = RaftConfig {
                id: 1,
                ..Default::default()
            };

            // Before the fix, this skipped ConfState bootstrap when peers
            // was empty, leaving voters=[].
            let (_handle, _driver) =
                ZoneConsensus::new(config, storage, state_machine, None).unwrap();
        }

        // Re-open storage (redb lock released) and verify ConfState.
        let storage = RaftStorage::open(dir.path()).unwrap();
        let state = Storage::initial_state(&storage).unwrap();
        assert_eq!(
            state.conf_state.voters,
            vec![1],
            "Single-node ConfState must include self as voter"
        );
    }

    #[tokio::test]
    async fn test_propose_ec_not_leader_returns_error() {
        // One of two voters whose peer is away: a follower that hears no leader.
        let (handle, _driver, _dir) = super::test_cluster::node(1, &[1, 2]);
        let cmd = Command::SetMetadata {
            key: "/test".into(),
            value: b"data".to_vec(),
        };
        let result = handle.propose_ec(cmd).await;
        assert!(result.is_err(), "EC propose on non-leader should fail");
        assert!(
            matches!(result.unwrap_err(), RaftError::NotLeader { .. }),
            "Should be NotLeader error"
        );
    }

    /// A campaign's outcome is on the handle when the campaign returns: the
    /// driver publishes the role it reached before it answers, ahead of the
    /// round that persists the new term.
    #[tokio::test]
    async fn a_campaign_is_on_the_handle_before_the_next_round() {
        let dir = TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let state_machine = FullStateMachine::new(&store).unwrap();

        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };

        let (handle, mut driver) =
            ZoneConsensus::new(config, storage, state_machine, None).unwrap();
        while driver.has_ready() {
            driver.advance().await.unwrap();
        }
        // The zone's only voter gives up its term, as a member does on
        // hearing of a later one.
        let term = driver.raw_node.raft.term;
        driver
            .raw_node
            .raft
            .become_follower(term + 1, raft::INVALID_ID);
        driver.update_cached_status();
        assert!(!handle.is_leader());

        // The campaign waits for the driver's answer, so it runs on its own
        // task while this one hands the driver its message.
        let campaign_handle = handle.clone();
        let campaign_task = tokio::spawn(async move { campaign_handle.campaign().await });
        tokio::task::yield_now().await;
        driver.process_messages();
        campaign_task.await.unwrap().unwrap();

        assert!(
            handle.is_leader(),
            "the handle shows the campaign's outcome with no round in between"
        );
        assert_eq!(handle.leader_id(), Some(1));
    }
}
