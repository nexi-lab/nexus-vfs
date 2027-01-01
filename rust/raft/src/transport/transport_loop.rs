//! Transport loop — background task that drives the Raft actor event loop.
//!
//! This task owns the [`ZoneConsensusDriver`] exclusively and calls
//! [`process_messages()`] + [`advance()`] sequentially to maintain the
//! raft-rs single-owner invariant.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────┐  process_messages()  ┌──────────────┐
//! │  mpsc channel msgs   │ ───────────────────> │ ZoneConsensusDriver│
//! │  (step/propose/etc.) │                      │ (owns RawNode)│
//! └──────────────────────┘                      └──────┬───────┘
//!                                                      │ advance()
//!                                                      ▼
//!                                              ┌──────────────────┐
//!                                              │  Outgoing msgs   │
//!                                              │  → RaftClientPool│
//!                                              └──────────────────┘
//!                                                      │
//!                                              ┌──────────────────┐
//!                                              │  EC bg replicate │
//!                                              │  drain WAL →     │
//!                                              │  replicate peers │
//!                                              └──────────────────┘
//! ```

mod round_report;
mod voter_contact;
use voter_contact::VoterContact;

use super::client::{ClientConfig, RaftClient, RaftClientPool, StepMethod};
use super::proto::nexus::raft::EcReplicationEntry;
use super::replication_replies::{self, ReplicationReplies};
use super::snapshot_transfer::{Pacing, Route, SnapshotTransfers};
use super::{NodeAddress, SharedPeerMap};
use crate::raft::message_bound::{MAX_RAFT_MESSAGE_BYTES, MAX_RAFT_PAYLOAD_BYTES};
use crate::raft::{RaftMessageProtocol, StateMachine, ZoneConsensusDriver};
use protobuf::Message as ProtobufV2Message;
use raft::eraftpb::MessageType;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

use std::time::Duration as StdDuration;

/// The outcome of one outbound Raft message, owed to raft-rs by the loop that
/// owns the driver.
///
/// raft-rs's transport contract has two parts, and a peer's `Progress` stalls
/// if either is skipped:
///
/// * every message that did not reach its peer is answered with
///   `report_unreachable`, so a `Replicate` peer falls back to probing;
/// * every `MsgSnapshot` that raft-rs still awaits is answered with exactly
///   one `report_snapshot` — `Finish` once the receiver accepted it,
///   `Failure` otherwise. Sending a snapshot moves the peer to `Snapshot`,
///   where `Progress::is_paused` is unconditionally true: heartbeats keep
///   flowing but no append or snapshot is generated again until the report
///   (or the receiver's own append response) arrives. A `Finish` moves it
///   to `Probe`, so the next heartbeat response probes the receiver's log
///   and a snapshot that was accepted but never installed is detected and
///   re-sent. A snapshot is delivered by its own transfer
///   ([`super::snapshot_transfer`]), whose one report covers every call it
///   made. A transfer raft-rs stopped awaiting — a newer `MsgSnapshot` went
///   to the same peer, the peer's own response settled the snapshot, the
///   peer left, or this node stopped leading — ends without a report: the
///   `Progress` it was owed to has left that snapshot, and a report then
///   would be applied to whatever the peer is sent next.
#[derive(Debug)]
pub(super) struct SendReport {
    pub(super) peer_id: u64,
    pub(super) payload: Payload,
    /// `None` when the message was held back without being sent (see
    /// [`HeldBack`]): raft-rs is still told, the peer's send health is not.
    pub(super) outcome: Option<Result<Option<ReplicationReplies>, SendFailure>>,
}

/// Why a message did not reach its peer — each kind is handled differently.
#[derive(Debug)]
pub(super) enum SendFailure {
    /// The message exceeds a message bound: ours, checked before sending, or
    /// the receiver's, which answered `OutOfRange` / `ResourceExhausted`.
    /// Re-sent unchanged it fails the same way, so it is held back
    /// ([`HeldBack`]). The channel is healthy.
    Oversized(String),
    /// The channel is broken, or the call outlasted its deadline. A broken
    /// channel is re-dialed; an append timing out alone does not discard the
    /// connection shared by the peer's other messages.
    Connection(String),
    /// The receiver answered and refused. The channel is healthy.
    Refused(String),
}

impl std::fmt::Display for SendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Oversized(why) | Self::Connection(why) | Self::Refused(why)) = self;
        write!(f, "{}: {why}", self.kind())
    }
}

impl SendFailure {
    /// The failure's class, as reported: a run of failures is one problem
    /// only while its class stays the same.
    fn kind(&self) -> &'static str {
        match self {
            Self::Oversized(_) => "message too large",
            Self::Connection(_) => "connection",
            Self::Refused(_) => "refused",
        }
    }

    pub(super) fn of(error: super::TransportError) -> Self {
        use super::TransportError;
        match error {
            // A status the client made up for a failure of the channel itself
            // — a reset, a broken pipe, an HTTP/2 GOAWAY — carries that
            // failure as its source, whatever code it was given; a status the
            // receiver sent has none.
            TransportError::Status(status) if std::error::Error::source(&status).is_some() => {
                Self::Connection(status.to_string())
            }
            TransportError::Status(status) => match status.code() {
                tonic::Code::OutOfRange | tonic::Code::ResourceExhausted => {
                    Self::Oversized(status.to_string())
                }
                tonic::Code::Unavailable => Self::Connection(status.to_string()),
                _ => Self::Refused(status.to_string()),
            },
            TransportError::Rpc(why) => Self::Refused(why),
            other => Self::Connection(other.to_string()),
        }
    }
}

/// What raft-rs is sending a peer, as far as re-sending it is concerned: the
/// same append regenerated after a failure has the same type and index range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Payload {
    msg_type: MessageType,
    /// The append's previous index; zero for other types.
    index: u64,
    /// The last index carried: the append's last entry, or the snapshot's.
    pub(super) last: u64,
}

impl Payload {
    pub(super) fn of(message: &raft::eraftpb::Message) -> Self {
        let last = match message.get_msg_type() {
            MessageType::MsgSnapshot => message.get_snapshot().get_metadata().index,
            _ => message.get_entries().last().map_or(0, |entry| entry.index),
        };
        Self {
            msg_type: message.get_msg_type(),
            index: message.index,
            last,
        }
    }

    fn snapshot(&self) -> bool {
        self.msg_type == MessageType::MsgSnapshot
    }

    /// Whether the message is an append with entries, as opposed to one that
    /// only conveys the commit index.
    fn carries_entries(&self) -> bool {
        self.msg_type == MessageType::MsgAppend && self.last != 0
    }

    /// Whether a message carrying this payload delivers `other` as well: the
    /// same payload, or an append whose entries include all of `other`'s.
    fn covers(&self, other: &Self) -> bool {
        self == other
            || (self.carries_entries()
                && other.carries_entries()
                && self.index <= other.index
                && other.last <= self.last)
    }

    #[cfg(test)]
    fn reaches(&self) -> u64 {
        self.last.max(self.index)
    }

    /// Whether the message feeds the peer's log, as opposed to a control
    /// message (heartbeat, vote, response) that may keep arriving while
    /// every append is refused.
    fn carries_log(&self) -> bool {
        matches!(
            self.msg_type,
            MessageType::MsgAppend | MessageType::MsgSnapshot
        )
    }
}

/// A peer's append that was too large, held back from being re-sent.
///
/// raft-rs regenerates an undelivered append on every heartbeat response —
/// tens of times a second — and an oversized one fails identically each
/// time, burning the link on a transfer the receiver discards. Until
/// `retry_at` the same payload is reported undelivered without being sent;
/// heartbeats and every other message still flow. The retry backs off so a
/// receiver that is upgraded (raising its bound) is found again.
struct HeldBack {
    payload: Payload,
    retry_at: Instant,
    backoff: StdDuration,
}

/// First hold-back of an oversized payload; doubles per failed retry.
const OVERSIZED_RETRY_FIRST: StdDuration = StdDuration::from_secs(1);
const OVERSIZED_RETRY_MAX: StdDuration = StdDuration::from_secs(60);

/// An append waiting its turn to a peer that is fed one at a time.
struct QueuedAppend {
    payload: Payload,
    addr: NodeAddress,
    message: raft::eraftpb::Message,
    deadline: StdDuration,
}

/// The size of an append's entries, as raft-rs counts them against
/// `max_size_per_msg`.
fn entry_bytes(append: &raft::eraftpb::Message) -> u64 {
    append
        .get_entries()
        .iter()
        .map(|entry| u64::from(entry.compute_size()))
        .sum()
}

/// Whether `next` starts at the entry `append` ends with, under the same
/// leadership, so that one append can say what the two say.
fn follows_on(append: &raft::eraftpb::Message, next: &raft::eraftpb::Message) -> bool {
    let (index, log_term) = append
        .get_entries()
        .last()
        .map_or((append.index, append.log_term), |entry| {
            (entry.index, entry.term)
        });
    next.term == append.term && next.index == index && next.log_term == log_term
}

/// How appends are admitted to one peer. Calls that share a link share its
/// rate, and every one of them has to finish inside its own deadline.
///
/// * raft-rs regenerates an unanswered append on every heartbeat response —
///   tens of times a second — while the first copy may need seconds to cross
///   a slow link. A payload already in flight to the peer, or queued for it,
///   is not taken again, and nothing is reported for the copy: the call that
///   carries the payload, alone or joined with others, reports for it.
/// * A peer is pipelined — sent appends as fast as raft-rs generates them,
///   up to its in-flight window — only once it has been seen to hold the
///   whole log, which is when its link is known to carry what the zone
///   writes. Until then, and again once an append with entries fails to
///   reach it, the peer is fed one append at a time: while one is in flight
///   the others wait here, in the order raft-rs generated them, and each
///   delivery sends the next. raft-rs generates an append per write, so
///   those that follow on from one another are joined into one when their
///   turn comes, up to `max_size_per_msg` of entries. So a backlog — after an election, a restart,
///   a snapshot, an outage — is never sent as a burst.
///   raft-rs is told nothing about the wait, so the peer stays in
///   `Replicate` and what is queued is read from the log once. An append
///   without entries waits its turn too: its previous index is the end of
///   what was generated before it, and a peer that received it first would
///   reject it and send raft-rs back to probing.
/// * Fed this way a peer receives one call's payload per round trip — the
///   link's rate when the link is the slower of the two. A peer the zone
///   writes to faster than that stays behind until the zone quiets, and is
///   sent a snapshot if it falls past the log the leader retains.
/// * The queue holds at most raft-rs's in-flight window
///   (`max_inflight_msgs`, each append at most `CALL_PAYLOAD_BYTES` unless a
///   lone entry is larger: about 16 MiB). raft-rs opens that window by one
///   on every heartbeat response; what it generates past a full queue is
///   read from the log and dropped here, and once the queue has drained
///   raft-rs is told the peer is unreachable, which makes it generate again
///   from what the peer has acknowledged. So a backlog longer than the
///   queue is read from the log more than once: at most one append per
///   heartbeat response beyond the queue, and each of those once more when
///   its turn comes.
/// * A failed append empties the queue: raft-rs is told of the failure and
///   generates again from what the peer has acknowledged.
/// * The leader opens the pipeline when Raft has matched the peer through
///   the log tip and the local queue is empty. Probing or snapshotting
///   returns the peer to serial delivery.
///
/// Heartbeats are never held.
#[derive(Default)]
struct AppendsToPeer {
    /// The calls crossing to the peer and when each one's deadline ends. A
    /// call's report clears its entry; the deadline covers a call that ends
    /// without one.
    in_flight: HashMap<Payload, Instant>,
    /// Whether the peer has been seen to hold the whole log since it was
    /// last fed one append at a time.
    pipelined: bool,
    queue: VecDeque<QueuedAppend>,
    /// An append was turned away from the full queue since the queue last
    /// drained; what raft-rs generated after it does not follow on from the
    /// queue's tail and is turned away as well.
    turned_away: bool,
}

impl AppendsToPeer {
    /// A commit-only append can overtake its predecessor on a separate RPC
    /// stream. Queue it while a data call is carrying that log index.
    fn can_pipeline(&self, payload: &Payload) -> bool {
        self.pipelined
            && (payload.carries_entries()
                || !self
                    .in_flight
                    .keys()
                    .any(|data| data.index < payload.index && payload.index <= data.last))
    }

    /// Whether a call carrying `payload` is in flight or queued.
    fn holds(&self, payload: &Payload) -> bool {
        self.in_flight.keys().any(|sent| sent.covers(payload))
            || self.queue.iter().any(|queued| queued.payload == *payload)
    }

    /// Take the next append off the queue, joined with those behind it that
    /// follow on from it while their entries fit `max_entry_bytes` together.
    fn next_queued(&mut self, max_entry_bytes: u64) -> Option<QueuedAppend> {
        let mut next = self.queue.pop_front()?;
        let mut bytes = entry_bytes(&next.message);
        let mut joined = false;
        while let Some(following) = self.queue.pop_front() {
            let added = entry_bytes(&following.message);
            if !follows_on(&next.message, &following.message)
                || (added > 0 && bytes + added > max_entry_bytes)
            {
                self.queue.push_front(following);
                break;
            }
            let QueuedAppend {
                addr, mut message, ..
            } = following;
            next.addr = addr;
            next.message.commit = next.message.commit.max(message.commit);
            next.message.mut_entries().extend(message.take_entries());
            bytes += added;
            joined = true;
        }
        if joined {
            next.payload = Payload::of(&next.message);
            next.deadline = send_deadline(next.message.compute_size() as usize);
        }
        Some(next)
    }
}

/// How long a voter must be continuously unreachable before the quorum-at-risk
/// WARN fires — short enough to catch a stuck bring-up fast, long enough to
/// ignore a transient blip or normal election churn.
const VOTER_UNREACHABLE_WARN_AFTER: StdDuration = StdDuration::from_secs(5);
/// A voter with no send failure for this long is treated as recovered: its
/// episode state is dropped so a later failure re-arms a fresh WARN. Kept well
/// above the raft-rs probe interval so a still-dead voter (which keeps
/// generating probe-send failures) is never prematurely reset to "healthy".
const VOTER_RECOVERED_AFTER: StdDuration = StdDuration::from_secs(10);

/// Fail-loud on a persistently-unreachable VOTER that blocks quorum.
///
/// Diagnostic only — it changes NO raft behavior. It exists because a voter the
/// leader admitted but cannot reach silently stalls commit (`safe_commit` never
/// advances); the operator otherwise has to reverse-engineer node IDs from
/// send-failure spam. State is in-memory only (never persisted), and the voter
/// set is read from the raft-rs `ProgressTracker` SSOT on each check — no shadow
/// membership list.
#[derive(Default)]
struct QuorumHealth {
    /// peer_id → (episode start, last failure seen). An "episode" is a run of
    /// send failures with no ≥ [`VOTER_RECOVERED_AFTER`] gap.
    failing: HashMap<u64, (Instant, Instant)>,
    /// Peers already WARNed this episode — the WARN fires ONCE per episode, not
    /// every tick, so it never spams the hot loop.
    warned: HashSet<u64>,
}

impl QuorumHealth {
    /// Record a transport send failure for `peer_id`.
    fn note_failure(&mut self, peer_id: u64, now: Instant) {
        self.failing
            .entry(peer_id)
            .and_modify(|(_, last)| *last = now)
            .or_insert((now, now));
    }

    /// Voters that just crossed into "unreachable long enough that quorum is
    /// actually at risk" and haven't been WARNed yet this episode. GCs
    /// recovered peers. Only the leader evaluates — it owns commit progress.
    fn newly_at_risk(
        &mut self,
        voters: &[u64],
        is_leader: bool,
        now: Instant,
    ) -> Vec<(u64, StdDuration)> {
        // Drop recovered peers (no recent failure) so a fresh failure re-arms.
        let recovered: Vec<u64> = self
            .failing
            .iter()
            .filter_map(|(peer, (_, last))| {
                (now.duration_since(*last) > VOTER_RECOVERED_AFTER).then_some(*peer)
            })
            .collect();
        for peer in recovered {
            self.failing.remove(&peer);
            self.warned.remove(&peer);
        }
        if !is_leader {
            return Vec::new();
        }
        let unreachable: Vec<u64> = voters
            .iter()
            .copied()
            .filter(|peer| {
                self.failing.get(peer).is_some_and(|(first, _)| {
                    now.duration_since(*first) >= VOTER_UNREACHABLE_WARN_AFTER
                })
            })
            .collect();
        // Only shout when quorum is ACTUALLY threatened (reachable < majority) —
        // a single dead voter in a healthy 3-voter zone is not a deadlock.
        let quorum = voters.len() / 2 + 1;
        if voters.len().saturating_sub(unreachable.len()) >= quorum {
            return Vec::new();
        }
        unreachable
            .into_iter()
            .filter(|peer| self.warned.insert(*peer))
            .map(|peer| {
                let since = self
                    .failing
                    .get(&peer)
                    .map(|(first, _)| now.duration_since(*first))
                    .unwrap_or_default();
                (peer, since)
            })
            .collect()
    }
}

/// Outcome of an EC replication attempt — surfaced back from a spawned
/// send task to the driver loop so `ec_peer_state` can be updated
/// without taking a lock across `await` points.  Mirrors the
/// `SendReport` pattern: per-peer state lives only on the
/// run-loop side and is mutated only via drained channel events.
#[derive(Debug)]
enum EcCompletion {
    Acked { peer_id: u64, applied_up_to: u64 },
    Failed { peer_id: u64, error: String },
}

/// Base backoff interval for EC replication retries.
const EC_BACKOFF_BASE: Duration = Duration::from_millis(100);
/// Maximum backoff interval (cap) for EC replication retries.
///
/// The cap and the default `wait_nodes_caught_up` test budget used to
/// match exactly at 60 s — once a peer hit the cap the next retry was
/// scheduled past every test's timeout, so a single transient send
/// failure looked like a permanent stall (nexi-lab/nexus-vfs#64).
/// 10 s bounds the at-cap latency well under those budgets while
/// still letting genuinely-unreachable peers compress their retry
/// rate.  Backoff climbs only on a real send failure and resets to
/// [`EC_BACKOFF_BASE`] on the first `Acked`, so a peer that was
/// briefly down reconverges within at most one cap interval once it
/// is reachable again.
///
/// There is deliberately NO "fresh WAL entries reset `next_attempt`"
/// path: new writes must not override the failure backoff.  A
/// fast-failing peer (connection refused, sub-millisecond error)
/// clears `in_flight` immediately, so a per-write reset would re-probe
/// it every ~10 ms tick — hammering, not recovery.  The `in_flight`
/// gate only rate-limits *timing-out* peers (held for `EC_SEND_TIMEOUT`),
/// so backoff is the sole floor for fast-fails and must be respected.
/// Genuine unreachability is surfaced by tonic H2 keep-alive and
/// raft-rs `Progress` (`report_unreachable`), not by this cap.
const EC_BACKOFF_CAP: Duration = Duration::from_secs(10);

/// What one outbound Raft call is allowed before its payload is counted:
/// connect setup on a cold channel plus a round trip over a WAN path
/// (Tailscale or DERP), not a bare LAN heartbeat. It bounds the lifetime of
/// the task spawned for the call.
///
/// Real unreachable-peer detection lives elsewhere: tonic's H2
/// keep-alive (30 s ping / 10 s timeout) and raft-rs `Progress`
/// state managed via `report_unreachable` (PR #4230) handle it on
/// their own time scales without depending on this per-call cap.
const RAFT_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(30);

/// The slowest link an append up to the raft message bound is still
/// expected to cross in one call.
///
/// A fixed deadline makes every call larger than `deadline × bandwidth`
/// undeliverable: each attempt is cancelled, reported as a failure and
/// re-sent from the first byte, forever. An entry may be as large as
/// `message_bound::MAX_ENTRY_BYTES`, so the deadline grows with the encoded
/// payload at this rate (1 Mbit/s, below a relayed WAN path). A dead
/// connection still fails early through the HTTP/2 keep-alive.
const SEND_FLOOR_BYTES_PER_SEC: u64 = 128 * 1024;

/// Deadline for one outbound Raft call carrying `bytes` of payload: a raft
/// message, or one slice of a snapshot.
pub(super) const fn send_deadline(bytes: usize) -> StdDuration {
    StdDuration::from_secs(
        RAFT_SEND_TIMEOUT.as_secs() + (bytes as u64).div_ceil(SEND_FLOOR_BYTES_PER_SEC),
    )
}

/// The client configuration of a transport loop's pool. The loop gives every
/// call its own deadline ([`send_deadline`], the EC timeouts), so the
/// channel's per-request ceiling is the longest of them and never ends a
/// call before its deadline does.
pub(super) fn client_config(tls: lib::transport_primitives::SharedTlsConfig) -> ClientConfig {
    ClientConfig {
        request_timeout: send_deadline(MAX_RAFT_MESSAGE_BYTES),
        tls,
        ..Default::default()
    }
}

/// Timeout for a single EC replication send.
///
/// EC replication is background data movement; it must not stall the
/// transport loop that drives Raft ticks and elections.  Unreachable
/// peers are retried by the per-peer backoff below.
///
/// Sized for a cold gRPC client first-connect: `client_pool.get`
/// performs a tonic/H2 handshake (TLS negotiation when enabled, DNS
/// resolution, and on Tailscale a DERP warm-up) before the EC
/// replication call itself can even start.  Over a cross-machine
/// Tailscale path the round-trip on a freshly-minted channel
/// routinely sits in the 300-700 ms band, well above the previous
/// 250 ms budget; one spurious timeout would put the peer into the
/// backoff loop even though the link was fine.  2 s gives the cold
/// path adequate room while staying within tonic's H2 keep-alive
/// window so it cannot mask genuine peer unreachability — the keep-
/// alive will surface a dead peer on its own time scale and the
/// per-peer backoff still bounds the retry rate.
const EC_SEND_TIMEOUT: StdDuration = StdDuration::from_secs(2);

/// Timeout for an anti-entropy `SnapshotEcState` transfer.
///
/// Unlike an incremental batch (bounded by `EC_MAX_ENTRIES_PER_BATCH`), a
/// snapshot re-materializes the whole metadata state, so it can be large and
/// take proportionally longer to serialize and ship.  It gets the base raft
/// call budget ([`RAFT_SEND_TIMEOUT`]) rather than the tight 2 s incremental
/// budget; this path is rare (only a peer lagging past `EC_WAL_RETENTION`
/// triggers it) and the per-peer backoff still bounds the retry rate on a
/// genuinely dead peer.
const EC_SNAPSHOT_TIMEOUT: StdDuration = StdDuration::from_secs(30);

/// Maximum entries to send per peer per EC replication cycle.
/// Caps memory and prevents the tonic request timeout from being exceeded
/// on large backlogs.
const EC_MAX_ENTRIES_PER_BATCH: usize = 500;

/// WAL retention window (entries) for EC compaction.
///
/// Compaction normally holds every entry any known peer still needs
/// (including a peer that has never acked), so a briefly-offline peer
/// catches up by plain WAL replay on reconnect — no snapshot, no loss.
/// But a peer that is gone or wedged must not pin the WAL forever, so a
/// peer lagging more than this many entries behind `max_seq` is
/// sacrificed to an anti-entropy snapshot (`needs_snapshot`) and the WAL
/// is compacted past it. 10k bounds WAL growth (~20 `EC_MAX_ENTRIES_PER_BATCH`
/// batches) while giving a slow peer a wide replay window before it costs
/// a snapshot.
///
/// This is the default; a deployment can override it via the
/// `NEXUS_EC_WAL_RETENTION` env var (read once into `TransportLoop`), e.g. a
/// memory-constrained edge node that prefers a tighter WAL and accepts more
/// anti-entropy snapshots.
const EC_WAL_RETENTION: u64 = 10_000;

/// What ended a [`TransportLoop::run`] wait.
///
/// Named rather than inlined so the `select!` stays a pure "what happened"
/// decision and every consequence is handled in one `match` outside the
/// borrow scope the arms need.
enum Woken {
    /// The zone is shutting down.
    Shutdown,
    /// A [`RaftMsg`] arrived and was handled by the driver.
    Message,
    /// Every handle for this zone is gone; the message channel is closed.
    MessageChannelClosed,
    /// Raft's next tick came due.
    Deadline,
}

/// Sleep until `deadline`, or forever when there is none.
///
/// `None` is the parked case: raft has no timed work and there is no peer, so
/// the only thing that can matter is an arriving message, which the sibling
/// `select!` arm covers.  Returning a never-completing future — rather than a
/// long sleep — is what makes an idle zone cost literally zero wakeups instead
/// of merely fewer.
async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending::<()>().await,
    }
}

/// Per-peer EC replication state.
struct PeerReplicationState {
    /// Highest sequence number this peer has acknowledged.
    acked_seq: u64,
    /// Current backoff duration (exponential, capped at [`EC_BACKOFF_CAP`]).
    backoff: Duration,
    /// Earliest time to attempt the next replication to this peer.
    next_attempt: Instant,
    /// Peer has fallen behind compacted WAL — needs full snapshot to catch up.
    needs_snapshot: bool,
    /// True between spawning a fire-and-forget EC send task and
    /// receiving its [`EcCompletion`] back through the run-loop
    /// channel.  Prevents the next tick from spawning a duplicate
    /// concurrent send to the same peer — without this gate, a peer
    /// stuck on a slow handshake would accumulate one send task
    /// per tick and the acks would race in arbitrary order through
    /// the completion channel.
    in_flight: bool,
}

impl PeerReplicationState {
    fn new() -> Self {
        Self {
            acked_seq: 0,
            backoff: EC_BACKOFF_BASE,
            next_attempt: Instant::now(),
            needs_snapshot: false,
            in_flight: false,
        }
    }

    /// Reset backoff after a successful replication.
    fn reset_backoff(&mut self) {
        self.backoff = EC_BACKOFF_BASE;
        self.next_attempt = Instant::now();
    }

    /// Double the backoff (capped) after a failed replication.
    fn increase_backoff(&mut self) {
        self.backoff = (self.backoff * 2).min(EC_BACKOFF_CAP);
        self.next_attempt = Instant::now() + self.backoff;
    }
}

/// Background task that drives the Raft event loop and sends messages to peers.
///
/// Owns the [`ZoneConsensusDriver`] exclusively — this is the single task that
/// touches `RawNode`.
pub struct TransportLoop<S: StateMachine + 'static> {
    /// The ZoneConsensusDriver to drive (exclusive ownership).
    driver: ZoneConsensusDriver<S>,
    /// Known peers (node_id → address). Shared so ConfChange can add peers at runtime.
    peers: SharedPeerMap,
    /// Connection pool for sending messages to peers.
    client_pool: RaftClientPool,
    /// Zone ID for multi-zone message routing.
    zone_id: String,
    /// This node's ID (for EC replication sender identification).
    node_id: u64,
    /// This node's advertise address.  Carried in every outbound
    /// `StepMessageRequest.sender_address` so receivers learn
    /// `(self.node_id -> self_address)` on first contact — the
    /// transport peer-map's runtime SSOT under the opaque-ID
    /// contract.  Empty string means "no advertise address known"
    /// and disables learning on the receiver.
    self_address: String,
    /// Per-peer EC replication tracking (peer_id → state).
    ec_peer_state: HashMap<u64, PeerReplicationState>,
    /// EC WAL retention window (entries).  Defaults to [`EC_WAL_RETENTION`];
    /// overridable via `NEXUS_EC_WAL_RETENTION` for memory-constrained
    /// deployments (a smaller window bounds the WAL tighter at the cost of
    /// more anti-entropy snapshots for slow peers).  Read once at construction.
    ec_wal_retention: u64,
    /// Sender half of the send-report channel. Cloned into each
    /// `send_messages_fire_and_forget` task, which reports a failed send and
    /// the outcome of every `MsgSnapshot` back to this loop without holding a
    /// reference to the driver across `await` points.
    report_tx: mpsc::UnboundedSender<SendReport>,
    /// Receiver half of the send-report channel. Drained at the top of each
    /// [`Self::run`] iteration into `driver.report_unreachable` /
    /// `driver.report_snapshot` — see [`SendReport`].
    report_rx: mpsc::UnboundedReceiver<SendReport>,
    /// Sender half of the EC-completion channel.  Cloned into each
    /// `spawn_ec_replications` task so success/failure can be reported
    /// back without taking a lock on `ec_peer_state` across `await`
    /// points.  Mirrors `report_tx` — same fire-and-forget pattern.
    ec_completion_tx: mpsc::UnboundedSender<EcCompletion>,
    /// Receiver half of the EC-completion channel.  Drained at the top
    /// of each [`Self::run`] iteration; ack updates land before the
    /// next round of `spawn_ec_replications` consults `ec_peer_state`.
    ec_completion_rx: mpsc::UnboundedReceiver<EcCompletion>,
    /// Per-peer send-failure tracking behind the quorum-at-risk WARN.
    /// Ephemeral diagnostic state — never persisted, never feeds raft.
    quorum_health: QuorumHealth,
    slow_rounds: round_report::SlowRounds,
    /// Members whose last message had no route, warned about once. An id
    /// leaves the set when it routes again, so losing a route warns once per
    /// loss rather than once per message. Ephemeral diagnostic state.
    unrouted: HashSet<u64>,
    /// Per peer, the oversized payload being held back — see [`HeldBack`].
    held_back: HashMap<u64, HeldBack>,
    /// How appends are admitted to each peer — see [`AppendsToPeer`].
    appends: HashMap<u64, AppendsToPeer>,
    /// Per peer, the `MsgSnapshot` being delivered. Each transfer reports
    /// once, through [`Self::apply_send_report`], like any other send.
    snapshot_transfers: SnapshotTransfers,
    /// The snapshot transfers' connections: `client_pool`'s configuration on
    /// connections of their own. A slice in flight — and, on a lossy link,
    /// everything queued behind its retransmissions — is in another stream
    /// than a peer's heartbeats and appends, and a failure on either side
    /// re-dials only its own connection.
    snapshot_pool: RaftClientPool,
    /// EC anti-entropy snapshot tasks. Each reads the state machine, so it
    /// holds the zone's store: the loop joins them before it returns, and the
    /// zone's storage is released when [`Self::run`] ends.
    snapshot_readers: tokio::task::JoinSet<()>,
    /// The sends in flight to peers: Raft messages and EC entries. They are
    /// this loop's tasks and [`Self::run`] ends them before it returns, so a
    /// zone that stopped or was removed on this node sends nothing more. A
    /// send still waiting for a peer that is down would otherwise reach that
    /// peer when it returns, on behalf of a zone this node no longer holds.
    sends: tokio::task::JoinSet<()>,
    voter_contact: VoterContact,
}

impl<S: StateMachine + Send + Sync + 'static> TransportLoop<S> {
    /// Create a new transport loop.
    ///
    /// `peers` is a `SharedPeerMap` shared with the `ZoneConsensusDriver` and `ZoneRaftRegistry`,
    /// so ConfChange can insert new peers visible to the transport loop at runtime.
    pub fn new(
        driver: ZoneConsensusDriver<S>,
        peers: SharedPeerMap,
        client_pool: RaftClientPool,
    ) -> Self {
        let node_id = driver.config().id;
        let (report_tx, report_rx) = mpsc::unbounded_channel();
        let (ec_completion_tx, ec_completion_rx) = mpsc::unbounded_channel();
        Self {
            driver,
            peers,
            snapshot_pool: RaftClientPool::with_config(client_pool.config().clone()),
            client_pool,
            zone_id: String::new(),
            node_id,
            self_address: String::new(),
            ec_peer_state: HashMap::new(),
            ec_wal_retention: std::env::var("NEXUS_EC_WAL_RETENTION")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&r| r > 0)
                .unwrap_or(EC_WAL_RETENTION),
            report_tx,
            report_rx,
            ec_completion_tx,
            ec_completion_rx,
            quorum_health: QuorumHealth::default(),
            slow_rounds: Default::default(),
            unrouted: HashSet::new(),
            held_back: HashMap::new(),
            appends: HashMap::new(),
            snapshot_transfers: SnapshotTransfers::new(Pacing::default()),
            snapshot_readers: tokio::task::JoinSet::new(),
            sends: tokio::task::JoinSet::new(),
            voter_contact: VoterContact::default(),
        }
    }

    /// Set the zone ID for multi-zone message routing.
    pub fn with_zone_id(mut self, zone_id: String) -> Self {
        self.zone_id = zone_id;
        self
    }

    /// Set this node's advertise address — see [`Self::self_address`].
    pub fn with_self_address(mut self, self_address: String) -> Self {
        self.self_address = self_address;
        self
    }

    /// Run the transport loop until shutdown is signaled.
    ///
    /// Each iteration: drain channel messages → advance raft → send outgoing → EC replicate.
    ///
    /// # Waking
    ///
    /// The loop is **event-driven with a raft deadline**, not a fixed-rate
    /// poller.  It wakes on whichever comes first: a message for this zone (a
    /// proposal, a peer's step, a campaign — every [`RaftMsg`] variant), the
    /// instant raft next needs a `tick()`, or shutdown.
    ///
    /// Two consequences, both intended:
    ///
    /// * A write no longer waits out a timer.  Previously a proposal that
    ///   landed just after a tick sat in the channel for up to
    ///   `tick_interval` before anyone looked at it; that latency is gone from
    ///   every zone, busy or idle.  Batching is preserved where it matters:
    ///   [`ZoneConsensusDriver::process_messages`] still drains the whole
    ///   queue before `advance`, so proposals that arrive while we are
    ///   fsyncing coalesce into the next append exactly as group commit
    ///   intends — the batch size now follows the offered load instead of a
    ///   fixed window.
    /// * A zone with nothing to do sleeps with **no timer at all**.  See
    ///   [`ZoneConsensusDriver::tick_is_noop`] for the raft-rs argument that
    ///   its ticks are unobservable; combined with an empty peer map (nothing
    ///   to replicate to, so [`Self::spawn_ec_replications`] has no deadline
    ///   of its own) the correct wait is "until someone calls", which is what
    ///   parking expresses.  Idle zone count stops being a CPU variable.
    ///
    /// The loop does NOT select on the send-report, snapshot-transfer or
    /// EC-completion channels: all are fed only by sends to peers, and a zone
    /// with any peer never parks — it keeps the `tick_interval` cadence, which
    /// drains those channels every tick.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        tracing::info!(
            "Transport loop started (zone={}, tick_interval={}ms, peers={})",
            if self.zone_id.is_empty() {
                "<single>"
            } else {
                &self.zone_id
            },
            self.driver.config().tick_interval.as_millis(),
            self.peers.read().unwrap().len()
        );

        // Cleared once every `ZoneConsensus` handle for this zone is gone and
        // the driver's channel closes.  A closed channel resolves instantly and
        // forever, so its arm must leave the `select!` or the loop spins.
        let mut msg_channel_open = true;

        loop {
            // Decide how to wait, then wait.  Scoped so the disjoint field
            // borrows the `select!` needs end before the body takes `&mut self`.
            let woken_by = {
                let Self {
                    driver,
                    peers,
                    zone_id,
                    ..
                } = &mut self;

                // Park only when nothing can need us on a timer: raft has no
                // observable tick (`tick_is_noop`), no `Ready` is outstanding,
                // and there is no peer to replicate to.  Any of those turning
                // true again arrives as a message (ConfChange, inbound step,
                // local propose), which wakes us.
                let park = driver.tick_is_noop()
                    && !driver.has_ready()
                    && peers.read().unwrap().is_empty();
                let deadline = (!park).then(|| driver.next_tick_at());
                if park {
                    tracing::trace!(zone = %zone_id, "transport loop parked (no timed work)");
                }

                tokio::select! {
                    biased;
                    _ = shutdown.changed() => Woken::Shutdown,
                    still_open = driver.recv_and_handle(), if msg_channel_open => {
                        if still_open { Woken::Message } else { Woken::MessageChannelClosed }
                    }
                    _ = sleep_until_opt(deadline) => Woken::Deadline,
                }
            };
            match woken_by {
                Woken::Shutdown => {
                    tracing::info!("Transport loop shutting down");
                    break;
                }
                Woken::MessageChannelClosed => msg_channel_open = false,
                Woken::Message | Woken::Deadline => {}
            }

            // 0a. Hand raft-rs the outcome of previously spawned sends. Must
            //     run before `process_messages` / `advance` so the next
            //     tick's outgoing-message set reflects the updated
            //     `Progress` state. Cheap: non-blocking try_recv drain,
            //     returns immediately when the channel is empty.
            let failure_scan_now = Instant::now();
            while let Ok(report) = self.report_rx.try_recv() {
                self.apply_send_report(report, failure_scan_now);
            }
            self.apply_snapshot_reports(failure_scan_now);
            // Fail-loud when a VOTER (read from `driver.voter_ids()` — the
            // ProgressTracker SSOT) has been unreachable past the threshold and
            // that costs us quorum. Once per episode; diagnostic only, no raft
            // behavior change.
            {
                let voters = self.driver.voter_ids();
                let is_leader = self.driver.is_leader();
                for (peer_id, since) in
                    self.quorum_health
                        .newly_at_risk(&voters, is_leader, failure_scan_now)
                {
                    let voter_addr = self
                        .peers
                        .read()
                        .unwrap()
                        .route(peer_id)
                        .map(|a| a.to_operator_str())
                        .unwrap_or_else(|| "<unknown>".to_string());
                    let quorum = voters.len() / 2 + 1;
                    tracing::warn!(
                        zone = %self.zone_id,
                        voter = peer_id,
                        %voter_addr,
                        unreachable_secs = since.as_secs(),
                        voters = voters.len(),
                        quorum,
                        "voter unreachable long enough to BLOCK QUORUM — this zone cannot commit \
                         (safe_commit stalls). Most common cause: a stale-identity join (a node that \
                         changed its node_id after joining, or rejoined a re-founded zone — \
                         identity.json survives data-dir wipes). Fix: `nexusd-cluster remove-voter \
                         <peer_addr> <zone>` to drop the dead voter, or re-found with a fresh \
                         --identity-dir on EVERY node."
                    );
                }
            }

            // 0b. Drain EC replication completions from previously
            //     spawned send tasks.  Must run before
            //     `spawn_ec_replications` below so the next round of
            //     peer scheduling sees up-to-date `acked_seq` /
            //     `backoff` / `in_flight` state.  Cheap non-blocking
            //     drain — same pattern as the failure drain above.
            while let Ok(completion) = self.ec_completion_rx.try_recv() {
                match completion {
                    EcCompletion::Acked {
                        peer_id,
                        applied_up_to,
                    } => {
                        if let Some(state) = self.ec_peer_state.get_mut(&peer_id) {
                            state.in_flight = false;
                            state.acked_seq = state.acked_seq.max(applied_up_to);
                            state.reset_backoff();
                            tracing::debug!(
                                peer_node_id = peer_id,
                                applied_up_to,
                                "EC entries replicated to peer"
                            );
                        }
                    }
                    EcCompletion::Failed { peer_id, error } => {
                        if let Some(state) = self.ec_peer_state.get_mut(&peer_id) {
                            state.in_flight = false;
                            state.increase_backoff();
                            tracing::debug!(
                                peer_node_id = peer_id,
                                backoff_ms = state.backoff.as_millis(),
                                "EC replication failed: {}",
                                error
                            );
                        }
                    }
                }
            }

            // 1. Drain all pending channel messages (step, propose, campaign)
            self.driver.process_messages();

            // 2. Advance raft state + apply entries + get outgoing messages
            match self.driver.advance().await {
                Ok(messages) => {
                    self.report_round();
                    self.refresh_append_progress();
                    if !messages.is_empty() {
                        self.send_messages_fire_and_forget(messages);
                    }
                }
                Err(e) => {
                    tracing::error!(zone = %self.zone_id, error = %e, "Raft driver stopped; durable recovery required");
                    break;
                }
            }
            self.end_unawaited_snapshot_transfers();
            self.voter_contact
                .poll(&self.driver, &self.peers, &self.client_pool, &self.zone_id);

            // 3. EC Phase C: fire-and-forget replication to peers.  Each
            //    peer's send runs as a task of its own; completion lands
            //    back via `ec_completion_rx` and is drained at the top
            //    of the next tick.  The transport loop never awaits an
            //    EC send — raft heartbeats and elections are not held
            //    behind a slow EC handshake.
            self.spawn_ec_replications();
            while self.sends.try_join_next().is_some() {}
            while self.snapshot_readers.try_join_next().is_some() {}
        }
        self.sends.shutdown().await;
        self.voter_contact.shutdown().await;
        // The driver — owner of the raft storage and the state machine — drops
        // with `self`; a snapshot reader still running is the last other holder.
        self.snapshot_readers.shutdown().await;
    }

    /// Log the leadership the latest round came to see, and rounds slow
    /// enough to cost this zone an election.
    fn report_round(&mut self) {
        let round = *self.driver.round();
        if let Some(seen) = round.leadership {
            tracing::info!(
                zone = %self.zone_id,
                role = ?seen.role,
                leader = seen.leader,
                term = seen.term,
                "raft leadership changed"
            );
        }
        let limit = self.driver.config().shortest_election_timeout();
        if let Some(report) = self.slow_rounds.observe(&round, limit, Instant::now()) {
            let slowest = report.slowest;
            tracing::warn!(
                zone = %self.zone_id,
                rounds = report.rounds,
                election_timeout_ms = limit.as_millis() as u64,
                slowest_ms = slowest.total.as_millis() as u64,
                log_ms = slowest.log.as_millis() as u64,
                log_commits = slowest.log_commits,
                apply_ms = slowest.apply.as_millis() as u64,
                state_commits = slowest.state_commits,
                applied = slowest.applied,
                compaction_ms = slowest.compaction.as_millis() as u64,
                "raft rounds outlasted the shortest election timeout"
            );
        }
    }

    /// Select routes for this zone's current Raft members. Learned or retained
    /// addresses carry no authority to receive metadata, WAL or EC snapshots.
    fn snapshot_replication_peers(&self) -> Vec<(u64, NodeAddress)> {
        self.peers
            .read()
            .unwrap()
            .routes()
            .filter(|(id, _)| *id != self.node_id && self.driver.is_replication_member(*id))
            .map(|(id, address)| (id, address.clone()))
            .collect()
    }

    /// End the snapshot transfers raft-rs stopped awaiting: the peer's own
    /// response moved its `Progress` past the snapshot, the peer left the
    /// zone, or this node stopped leading.
    fn end_unawaited_snapshot_transfers(&mut self) {
        let driver = &self.driver;
        self.snapshot_transfers
            .retain_awaited(|peer_id, index| driver.awaits_snapshot(peer_id, index));
    }

    /// Reconcile send admission with the leader's view after Raft processes
    /// inbound acknowledgements or changes its role or membership.
    fn refresh_append_progress(&mut self) {
        if self.appends.is_empty() {
            return;
        }
        let driver = &self.driver;
        if !driver.is_leader() {
            self.appends.clear();
            return;
        }
        self.appends.retain(|peer_id, appends| {
            let Some(progress) = driver.peer_progress(*peer_id) else {
                return false;
            };
            if progress.state != raft::ProgressState::Replicate {
                appends.pipelined = false;
                // Raft may rewind its optimistic next index after a rejection.
                // Only the probe for that predecessor is still useful. A
                // snapshot supersedes every queued append.
                appends.queue.retain(|queued| {
                    progress.state == raft::ProgressState::Probe
                        && queued.payload.index == progress.next_idx.saturating_sub(1)
                });
                appends.turned_away = false;
            } else if !appends.pipelined && appends.queue.is_empty() && !appends.turned_away {
                appends.pipelined = progress.matched == driver.last_log_index();
            }
            true
        });
    }

    /// Apply the reports of finished snapshot transfers. A report is for the
    /// snapshot raft-rs was awaiting when the transfer started; if the
    /// peer's `Progress` has moved on since — its own response settled the
    /// snapshot between the transfer's last call and this drain — the report
    /// has nothing to say to raft-rs or about the peer, and is dropped.
    fn apply_snapshot_reports(&mut self, now: Instant) {
        while let Some(report) = self.snapshot_transfers.next_outcome() {
            if self
                .driver
                .awaits_snapshot(report.peer_id, report.payload.last)
            {
                self.apply_send_report(report, now);
            }
        }
    }

    /// Send a peer's next queued append if none is in flight to it — see
    /// [`AppendsToPeer`].
    fn feed_next_append(&mut self, peer_id: u64, now: Instant) {
        let max_entry_bytes = self.driver.config().max_size_per_msg;
        let Some(appends) = self.appends.get_mut(&peer_id) else {
            return;
        };
        appends.in_flight.retain(|_, ends| now < *ends);
        if !appends.in_flight.is_empty() {
            return;
        }
        match appends.next_queued(max_entry_bytes) {
            Some(next) => {
                appends.in_flight.insert(next.payload, now + next.deadline);
                self.spawn_send(next.addr, next.message, next.payload, next.deadline);
            }
            None if appends.turned_away => {
                appends.turned_away = false;
                self.driver.report_unreachable(peer_id);
            }
            None => {}
        }
    }

    /// Take an append raft-rs generated for a peer: send it, queue it, or
    /// drop it — see [`AppendsToPeer`].
    fn admit_append(
        &mut self,
        addr: NodeAddress,
        message: raft::eraftpb::Message,
        payload: Payload,
        deadline: StdDuration,
        now: Instant,
    ) {
        let peer_id = message.to;
        let window = self.driver.config().max_inflight_msgs;
        let appends = self.appends.entry(peer_id).or_default();
        appends.in_flight.retain(|_, ends| now < *ends);
        if appends.holds(&payload) {
            return;
        }
        if appends.can_pipeline(&payload) {
            appends.in_flight.insert(payload, now + deadline);
            self.spawn_send(addr, message, payload, deadline);
            return;
        }
        if appends.turned_away || appends.queue.len() >= window {
            appends.turned_away = true;
        } else {
            appends.queue.push_back(QueuedAppend {
                payload,
                addr,
                message,
                deadline,
            });
        }
        self.feed_next_append(peer_id, now);
    }

    /// Send one message to its peer in a task of its own, under `deadline`,
    /// and report the outcome through `report_tx`.
    fn spawn_send(
        &mut self,
        addr: NodeAddress,
        msg: raft::eraftpb::Message,
        payload: Payload,
        deadline: StdDuration,
    ) {
        let target_id = msg.to;
        let protocol = self.driver.raft_message_protocol();
        let guarded_append = self.driver.requires_checked_append()
            && msg.get_msg_type() == raft::eraftpb::MessageType::MsgAppend
            && !msg.entries.is_empty();
        let client_pool = self.client_pool.clone();
        let zone_id = self.zone_id.clone();
        let self_address = self.self_address.clone();
        let report_tx = self.report_tx.clone();

        self.sends.spawn(async move {
            let outcome = match tokio::time::timeout(
                deadline,
                send_raft_message(
                    &client_pool,
                    &addr,
                    msg,
                    zone_id,
                    self_address,
                    protocol,
                    guarded_append,
                ),
            )
            .await
            {
                Ok(outcome) => {
                    // Only a broken channel is re-dialed: a refusal or an
                    // oversized message says nothing about the connection.
                    if matches!(outcome, Err(SendFailure::Connection(_))) {
                        client_pool.remove(target_id).await;
                    }
                    outcome
                }
                // A call that outlasted its deadline shows a slow link, and
                // every call queued behind it on the channel ends the same
                // way; a dial per call would add a handshake to that link
                // each time. A dead connection is found by the HTTP/2
                // keep-alive, which fails the calls on it.
                Err(_elapsed) => Err(SendFailure::Connection(format!(
                    "no answer within {deadline:?}"
                ))),
            };
            // A closed receiver means the loop is shutting down and the
            // driver goes with it; nothing is owed then.
            let _ = report_tx.send(SendReport {
                peer_id: target_id,
                payload,
                outcome: Some(outcome),
            });
        });
    }

    /// Hand raft-rs one send outcome — see [`SendReport`] for the contract —
    /// and record the peer's send health.
    fn apply_send_report(&mut self, report: SendReport, now: Instant) {
        let SendReport {
            peer_id,
            payload,
            outcome,
        } = report;
        let outcome = outcome.map(|result| {
            result.map(|replies| {
                if let Some(replies) = replies {
                    for reply in replies.messages {
                        self.driver
                            .accept_replication_reply(reply, replies.protocol);
                    }
                }
            })
        });
        if payload.msg_type == MessageType::MsgAppend {
            if let Some(appends) = self.appends.get_mut(&peer_id) {
                appends.in_flight.remove(&payload);
                if matches!(outcome, Some(Err(_))) {
                    appends.pipelined &= !payload.carries_entries();
                    appends.queue.clear();
                    appends.turned_away = false;
                }
            }
            self.feed_next_append(peer_id, now);
        }
        let delivered = matches!(outcome, Some(Ok(())));
        if !delivered {
            self.driver.report_unreachable(peer_id);
            // Track the failure episode so a voter that stays unreachable
            // long enough to block quorum surfaces ONE loud, actionable
            // WARN instead of a silent commit stall.
            self.quorum_health.note_failure(peer_id, now);
        }
        if payload.snapshot() {
            let status = if delivered {
                raft::SnapshotStatus::Finish
            } else {
                raft::SnapshotStatus::Failure
            };
            self.driver.report_snapshot(peer_id, status);
        }
        let Some(outcome) = outcome else {
            return;
        };
        let carries_log = payload.carries_log();
        match &outcome {
            // Only a delivered append or snapshot shows the peer accepts what
            // it is fed; a heartbeat arriving says nothing about that.
            Ok(()) if carries_log => {
                self.held_back.remove(&peer_id);
            }
            Ok(()) => {}
            Err(SendFailure::Oversized(_)) => {
                let backoff = match self.held_back.get(&peer_id) {
                    Some(held) if held.payload == payload => {
                        (held.backoff * 2).min(OVERSIZED_RETRY_MAX)
                    }
                    _ => OVERSIZED_RETRY_FIRST,
                };
                self.held_back.insert(
                    peer_id,
                    HeldBack {
                        payload,
                        retry_at: now + backoff,
                        backoff,
                    },
                );
            }
            Err(_) => {}
        }
        let error = outcome
            .as_ref()
            .err()
            .map(|failure| (failure.kind(), failure.to_string()));
        let streak = self.driver.record_send(
            peer_id,
            carries_log,
            error.as_ref().map(|(kind, text)| (*kind, text.as_str())),
            now,
        );
        match (&outcome, streak) {
            // A streak's first failure and every doubling: a peer failing on
            // every heartbeat is named a dozen times an hour, not ten times
            // a second.
            (Err(failure), failures) if failures.is_power_of_two() => tracing::warn!(
                zone = %self.zone_id,
                peer_node_id = peer_id,
                msg_type = ?payload.msg_type,
                consecutive_failures = failures,
                "Raft message send failed: {failure}",
            ),
            (Err(failure), failures) => tracing::debug!(
                zone = %self.zone_id,
                peer_node_id = peer_id,
                consecutive_failures = failures,
                "Raft message send failed: {failure}",
            ),
            (Ok(()), ended) if ended > 0 => tracing::info!(
                zone = %self.zone_id,
                peer_node_id = peer_id,
                failed_sends = ended,
                "Raft sends to peer recovered",
            ),
            (Ok(()), _) => {}
        }
    }

    /// Send Raft messages to peers — fire and forget.
    ///
    /// Each message is spawned as an independent task with its own deadline,
    /// so slow or unreachable peers never block `tick()` or each other. A
    /// `MsgSnapshot` is handed to its peer's snapshot transfer, which
    /// delivers it as many such calls. The outcome raft-rs needs (see
    /// [`SendReport`]) comes back through `report_tx`, or from the transfer;
    /// a message that is not sent — no route, beyond the raft message bound,
    /// or a held-back oversized payload — is reported here, synchronously.
    /// An append is admitted to its peer as [`AppendsToPeer`] describes: sent
    /// now, queued behind the one in flight, or dropped as a copy.
    fn send_messages_fire_and_forget(&mut self, messages: Vec<raft::eraftpb::Message>) {
        let protocol = self.driver.raft_message_protocol();
        let now = Instant::now();
        let mut unsent = Vec::new();
        // One shared lock resolves the whole batch; only the routes the batch
        // uses are cloned out.
        let routed: Vec<(NodeAddress, raft::eraftpb::Message)> = {
            let peers = Arc::clone(&self.peers);
            let peers = peers.read().unwrap();
            messages
                .into_iter()
                .filter_map(|mut msg| match peers.route(msg.to) {
                    Some(address) => {
                        if !self.unrouted.is_empty() {
                            self.unrouted.remove(&msg.to);
                        }
                        Some((address.clone(), msg))
                    }
                    None if self.driver.hold_replication_reply(&mut msg) => None,
                    None => {
                        if self.unrouted.insert(msg.to) {
                            tracing::warn!(
                                zone = %self.zone_id,
                                local_node_id = self.node_id,
                                peer_node_id = msg.to,
                                msg_type = ?msg.get_msg_type(),
                                registered_address = peers.registered.contains_key(&msg.to),
                                observed_address = peers.observed.contains_key(&msg.to),
                                membership_permits_route = peers.membership.as_ref().is_none_or(|view| view.read().permits_route(msg.to)),
                                "no eligible route for outgoing Raft message",
                            );
                        }
                        unsent.push(SendReport {
                            peer_id: msg.to,
                            payload: Payload::of(&msg),
                            outcome: Some(Err(SendFailure::Connection(
                                "no registered or observed address".into(),
                            ))),
                        });
                        None
                    }
                })
                .collect()
        };

        for (addr, msg) in routed {
            let target_id = msg.to;
            let payload = Payload::of(&msg);
            if payload.snapshot() {
                self.snapshot_transfers.start(
                    Route {
                        pool: self.snapshot_pool.clone(),
                        peer: addr,
                        zone_id: self.zone_id.clone(),
                        self_address: self.self_address.clone(),
                        protocol,
                    },
                    msg,
                );
                continue;
            }
            if self
                .held_back
                .get(&target_id)
                .is_some_and(|held| held.payload == payload && now < held.retry_at)
            {
                unsent.push(SendReport {
                    peer_id: target_id,
                    payload,
                    outcome: None,
                });
                continue;
            }
            let bytes = msg.compute_size() as usize;
            if bytes > MAX_RAFT_PAYLOAD_BYTES {
                unsent.push(SendReport {
                    peer_id: target_id,
                    payload,
                    outcome: Some(Err(SendFailure::Oversized(format!(
                        "{bytes}-byte {:?} exceeds the {MAX_RAFT_PAYLOAD_BYTES}-byte raft \
                         message bound",
                        payload.msg_type
                    )))),
                });
                continue;
            }
            let deadline = send_deadline(bytes);
            if payload.msg_type == MessageType::MsgAppend {
                self.admit_append(addr, msg, payload, deadline, now);
            } else {
                self.spawn_send(addr, msg, payload, deadline);
            }
        }
        for report in unsent {
            self.apply_send_report(report, now);
        }
    }

    // =========================================================================
    // EC Phase C: Background replication
    // =========================================================================

    /// Drain unreplicated EC entries and spawn fire-and-forget sends
    /// to eligible peers.
    ///
    /// Architecture mirror of [`Self::send_messages_fire_and_forget`]:
    /// each per-peer send runs as a task of its own in `sends`; the
    /// run loop never awaits the result.  Success / failure is
    /// reported back through [`Self::ec_completion_rx`] and drained
    /// at the top of the next tick (the only site that mutates
    /// `ec_peer_state`).  Raft heartbeats and elections are therefore
    /// never blocked behind a slow EC handshake, even with
    /// `EC_SEND_TIMEOUT` measured in seconds.
    ///
    /// Per-peer exponential backoff (base=100ms, capped at
    /// [`EC_BACKOFF_CAP`]) still rate-limits sends; `in_flight`
    /// suppresses duplicate concurrent sends to the same peer.
    ///
    /// After spawning, computes the voter-majority quorum watermark
    /// and advances the `ReplicationLog`.  The watermark uses the
    /// `acked_seq` state as of the last completion drain (one-tick
    /// lag), which is the correct conservative pin — we only mark
    /// "safe to read" what we know was acked.
    fn spawn_ec_replications(&mut self) {
        let repl_log = match self.driver.replication_log() {
            Some(log) => Arc::clone(log),
            None => return, // No replication log (witness node)
        };

        let peer_snapshot = self.snapshot_replication_peers();
        self.ec_peer_state
            .retain(|id, _| self.driver.is_replication_member(*id));

        // Voter set is the raft-rs SSOT — never derive total_voters from
        // `peer_snapshot.len() + 1`, which over-counts whenever any
        // learner is in the peer-map.  In a 1V+1L topology that
        // over-count required a learner ack for quorum; the learner is
        // not part of consensus so its `acked_seq` stayed 0 in backoff
        // and the watermark could never advance (nexi-lab/nexus-vfs#64).
        let voter_ids = self.driver.voter_ids();
        let total_voters = voter_ids.len();

        // Single-voter cluster: self is the majority — advance watermark
        // unilaterally.  Do NOT return early when learner peers exist:
        // they still need EC replication so they can serve reads of
        // already-watermarked metadata.
        //
        // The peerless return happens BEFORE the WAL drain below, and that
        // ordering is load-bearing, not incidental: `drain_unreplicated` is a
        // redb range scan + a bincode deserialize of every entry still in the
        // WAL, and a single-voter zone with no peers never compacts (nothing
        // pins a floor, so the entries stay).  Draining first meant such a zone
        // re-materialized its whole, monotonically growing WAL on every tick —
        // 100 times a second, to then throw the result away here.  A zone with
        // EC traffic (the A2A mailbox plane writes EC) paid that unboundedly.
        if total_voters <= 1 {
            let max_seq = repl_log.max_seq();
            if max_seq > 1 {
                let _ = repl_log.advance_watermark(max_seq - 1);
            }
            if peer_snapshot.is_empty() {
                return;
            }
        }

        // Drain unreplicated entries — only now that we know some peer could
        // actually receive them.
        let entries = match repl_log.drain_unreplicated() {
            Ok(entries) => entries,
            Err(e) => {
                tracing::error!("Failed to drain unreplicated entries: {}", e);
                return;
            }
        };

        // Compaction lower bound.  Fetched once — compaction runs only at the
        // end of this pass, so `earliest` is stable throughout, and the
        // per-peer loop reuses it instead of re-reading redb per iteration.
        let earliest = repl_log.earliest_seq();

        // Skip the pass only when there is genuinely nothing to do: no fresh
        // entries to replicate AND no peer lagging behind the compacted WAL.
        // A peer whose next-needed seq (`acked_seq + 1`) was compacted away
        // still needs an anti-entropy snapshot even when the zone is otherwise
        // idle — the early return must not starve that path, or a peer that
        // reconnects to an idle zone would never catch up until the next write.
        let any_peer_behind = peer_snapshot.iter().any(|(id, _)| {
            let acked = self.ec_peer_state.get(id).map_or(0, |s| s.acked_seq);
            acked + 1 < earliest
        });
        if entries.is_empty() && !any_peer_behind {
            return;
        }

        let now = Instant::now();

        // Collect work items for eligible peers
        struct EcSendTask {
            peer_id: u64,
            peer_addr: NodeAddress,
            entries: Vec<EcReplicationEntry>,
        }

        let mut tasks: Vec<EcSendTask> = Vec::new();
        // Peers that fell behind the compacted WAL and need a full-state
        // anti-entropy snapshot instead of an incremental batch.
        let mut snapshot_tasks: Vec<(u64, NodeAddress)> = Vec::new();

        for (peer_id, peer_addr) in &peer_snapshot {
            let state = self
                .ec_peer_state
                .entry(*peer_id)
                .or_insert_with(PeerReplicationState::new);

            // Skip if a previous send is still in flight — its
            // completion will land via `ec_completion_rx` and update
            // `acked_seq` / `backoff` before the next tick reaches
            // here.  Without this gate, a peer stuck on a slow
            // handshake would accumulate one send task per tick.
            if state.in_flight {
                continue;
            }

            // Skip if in backoff period
            if now < state.next_attempt {
                continue;
            }

            // Anti-entropy check reuses the `earliest` hoisted above (stable
            // for this pass).

            // Clear needs_snapshot if peer has caught up (e.g., via external
            // snapshot delivery or WAL re-expansion)
            if state.needs_snapshot {
                if state.acked_seq >= earliest {
                    tracing::info!(
                        peer_node_id = peer_id,
                        acked = state.acked_seq,
                        earliest,
                        "Peer caught up — clearing needs_snapshot"
                    );
                    state.needs_snapshot = false;
                } else {
                    // Still behind the compacted region: incremental replay
                    // can't reach this peer, so ship a full-state snapshot.
                    // The `in_flight`/backoff gates above already bound how
                    // often this fires; the actual SM read + send happens in a
                    // fire-and-forget task after the loop.
                    tracing::info!(
                        peer_node_id = peer_id,
                        acked = state.acked_seq,
                        earliest,
                        "Peer needs snapshot — dispatching anti-entropy transfer"
                    );
                    snapshot_tasks.push((*peer_id, peer_addr.clone()));
                    continue;
                }
            }

            // A peer needs a snapshot iff the next entry it needs
            // (`acked_seq + 1`) has already been compacted away
            // (`< earliest`).  The old `acked_seq > 0 && acked_seq < earliest`
            // was wrong twice: it excluded a never-acked peer (`acked_seq==0`),
            // which is exactly the peer most likely to have been left behind by
            // compaction, and it false-flagged a peer sitting exactly at the
            // boundary (`acked_seq == earliest - 1`), whose needed entry
            // (`earliest`) is still present and replicable incrementally.
            if state.acked_seq + 1 < earliest {
                tracing::warn!(
                    peer_node_id = peer_id,
                    acked = state.acked_seq,
                    earliest,
                    "Peer fell behind compacted WAL — needs snapshot"
                );
                state.needs_snapshot = true;
                continue; // Skip — incremental replication impossible
            }

            // Filter entries: only send what this peer hasn't acked yet.
            // Cap at EC_MAX_ENTRIES_PER_BATCH to bound memory and stay
            // within the tonic request timeout on large backlogs.
            let filtered: Vec<EcReplicationEntry> = entries
                .iter()
                .filter(|(seq, _)| *seq > state.acked_seq)
                .take(EC_MAX_ENTRIES_PER_BATCH)
                .map(|(seq, entry)| EcReplicationEntry {
                    seq: *seq,
                    command: entry.command.clone(),
                    timestamp: entry.timestamp,
                    node_id: entry.node_id,
                })
                .collect();

            if filtered.is_empty() {
                continue;
            }

            tasks.push(EcSendTask {
                peer_id: *peer_id,
                peer_addr: peer_addr.clone(),
                entries: filtered,
            });
        }

        // Fire-and-forget per-peer send tasks.  Mark each peer
        // `in_flight = true` BEFORE spawning so the next tick (which
        // may run before the spawn even starts work) skips a duplicate
        // send.  Cleared in the run-loop drain when the completion
        // arrives.
        for task in tasks {
            if let Some(state) = self.ec_peer_state.get_mut(&task.peer_id) {
                state.in_flight = true;
            }

            let client_pool = self.client_pool.clone();
            let zone_id = self.zone_id.clone();
            let node_id = self.node_id;
            let completion_tx = self.ec_completion_tx.clone();

            self.sends.spawn(async move {
                let send = send_ec_entries(
                    &client_pool,
                    &task.peer_addr,
                    zone_id,
                    task.entries,
                    node_id,
                );
                report_ec_completion(
                    task.peer_id,
                    EC_SEND_TIMEOUT,
                    "EC replication",
                    &completion_tx,
                    send,
                )
                .await;
            });
        }

        // Anti-entropy snapshots for peers that fell behind the compacted WAL,
        // run as `snapshot_readers` tasks.  Same `in_flight` discipline as the
        // incremental sends: mark before spawning so the next tick skips a
        // duplicate.  The state
        // read + entry materialization run INSIDE the task because the state
        // machine's `RwLock` read is async; it is a shared read (the apply loop
        // takes the write lock) and never touches the driver's exclusive
        // `RawNode`, so the drain tick stays cheap and lock-free.
        for (peer_id, peer_addr) in snapshot_tasks {
            if let Some(state) = self.ec_peer_state.get_mut(&peer_id) {
                state.in_flight = true;
            }

            let client_pool = self.client_pool.clone();
            let zone_id = self.zone_id.clone();
            let node_id = self.node_id;
            let completion_tx = self.ec_completion_tx.clone();
            let sm_arc = self.driver.state_machine_arc();
            // A lower bound on what the snapshot covers: the SM read below
            // reflects every write applied so far, so the materialized state is
            // >= `covering_seq`.  On ack the peer's `acked_seq` jumps here and
            // incremental replication resumes from `covering_seq + 1` (re-
            // applying entries already folded into the snapshot is idempotent
            // under LWW).
            let covering_seq = repl_log.max_seq().saturating_sub(1);

            self.snapshot_readers.spawn(async move {
                // Materialization and serialization participate in the same
                // completion path as transmission. Failed reads cannot become
                // an acknowledged empty snapshot and advance the peer's floor.
                let send = async {
                    let commands = sm_arc
                        .read()
                        .await
                        .ec_state_snapshot()
                        .map_err(|error| format!("materialize EC snapshot: {error}"))?;
                    let entries = commands
                        .into_iter()
                        .map(|command| {
                            Ok(EcReplicationEntry {
                                seq: covering_seq,
                                command: bincode::serialize(&command)
                                    .map_err(|error| format!("serialize EC snapshot: {error}"))?,
                                timestamp: 0,
                                node_id,
                            })
                        })
                        .collect::<std::result::Result<Vec<_>, String>>()?;
                    send_ec_snapshot(
                        &client_pool,
                        &peer_addr,
                        zone_id,
                        entries,
                        covering_seq,
                        node_id,
                    )
                    .await
                };
                report_ec_completion(
                    peer_id,
                    EC_SNAPSHOT_TIMEOUT,
                    "EC snapshot",
                    &completion_tx,
                    send,
                )
                .await;
            });
        }

        // Compute quorum watermark and advance.  Only voter peers count
        // toward the quorum — learner acks are ignored here even though
        // we still replicate to them above.  The single-voter case is
        // handled in the unilateral fast path earlier in this function,
        // so `compute_ec_watermark` is only meaningful for total_voters >= 2.
        if total_voters >= 2 {
            let new_watermark = compute_ec_watermark(&self.ec_peer_state, &voter_ids, self.node_id);
            if let Some(wm) = new_watermark {
                if let Err(e) = repl_log.advance_watermark(wm) {
                    tracing::error!("Failed to advance EC watermark: {}", e);
                }
            }
        }

        // WAL compaction floor: keep every entry any KNOWN peer still needs
        // (incl. never-acked peers) bounded by `EC_WAL_RETENTION`.  See
        // `ec_compact_floor` for the full rationale.  A peer lagging past the
        // retention window is compacted past and flagged `needs_snapshot` on
        // its next drain pass (per-peer loop above); `compact()` is monotonic
        // and no-ops when `up_to < earliest`.
        let compact_up_to = ec_compact_floor(
            peer_snapshot
                .iter()
                .filter_map(|(id, _)| self.ec_peer_state.get(id).map(|s| s.acked_seq)),
            repl_log.max_seq(),
            self.ec_wal_retention,
        );

        if compact_up_to > 0 {
            if let Err(e) = repl_log.compact(compact_up_to) {
                tracing::error!("WAL compaction failed: {}", e);
            }
        }
    }
}

/// The pooled client an exchange of `protocol` with `addr` goes through.
pub(super) async fn protocol_client(
    client_pool: &RaftClientPool,
    addr: &NodeAddress,
    protocol: RaftMessageProtocol,
) -> std::result::Result<RaftClient, SendFailure> {
    match protocol {
        RaftMessageProtocol::Legacy => client_pool.get(addr).await,
        RaftMessageProtocol::ReplicaControlV1 => client_pool.get_node(addr).await,
    }
    .map_err(|e| SendFailure::Connection(format!("connect to {}: {e}", addr.endpoint)))
}

/// Send a single Raft message other than a snapshot to a peer (used by
/// parallel send tasks).
async fn send_raft_message(
    client_pool: &RaftClientPool,
    addr: &NodeAddress,
    msg: raft::eraftpb::Message,
    zone_id: String,
    self_address: String,
    protocol: RaftMessageProtocol,
    guarded_append: bool,
) -> std::result::Result<Option<ReplicationReplies>, SendFailure> {
    let bytes = msg
        .write_to_bytes()
        .map_err(|e| SendFailure::Refused(format!("serialize: {e}")))?;
    let mut client = protocol_client(client_pool, addr, protocol).await?;
    let replies = match protocol {
        RaftMessageProtocol::Legacy if guarded_append => {
            let answer = client.exchange_step(StepMethod::StorageV1, bytes, zone_id.clone(), self_address.clone()).await;
            // Nodes predating the checked Step method can still receive ordinary
            // traffic during a partial upgrade. Decode only on that compatibility path.
            if matches!(&answer, Err(super::TransportError::Status(status)) if status.code() == tonic::Code::Unimplemented)
                && permits_legacy_append(&msg)
            {
                let bytes = msg.write_to_bytes().map_err(|e| SendFailure::Refused(e.to_string()))?;
                client.exchange_step(StepMethod::Legacy, bytes, zone_id, self_address).await
            } else {
                answer
            }
        }
        RaftMessageProtocol::Legacy => client.exchange_step(StepMethod::Legacy, bytes, zone_id, self_address).await,
        RaftMessageProtocol::ReplicaControlV1 => {
            client
                .exchange_step(StepMethod::ReplicaControlV1, bytes, zone_id, self_address)
                .await
        }
    }
    .map_err(SendFailure::of)?;
    replication_replies::decode(&msg, addr.id, protocol, replies)
}

fn permits_legacy_append(message: &raft::eraftpb::Message) -> bool {
    use crate::raft::Command;
    use raft::eraftpb::EntryType;
    message.entries.iter().all(|entry| {
        entry.get_entry_type() != EntryType::EntryNormal
            || entry.data.is_empty()
            || Command::from_log_data(&entry.data)
                .is_ok_and(|(_, command)| command.storage_protocol().is_none())
    })
}

/// Await an EC send future under `timeout` and report the outcome back on the
/// completion channel.  Shared by the incremental-batch and anti-entropy
/// snapshot sends so the `Acked` / `Failed` / timeout mapping lives in one
/// place.  `send` resolves to the peer's acked-up-to seq on success.
async fn report_ec_completion(
    peer_id: u64,
    timeout: StdDuration,
    what: &str,
    completion_tx: &mpsc::UnboundedSender<EcCompletion>,
    send: impl std::future::Future<Output = std::result::Result<u64, String>>,
) {
    let completion = match tokio::time::timeout(timeout, send).await {
        Ok(Ok(applied_up_to)) => EcCompletion::Acked {
            peer_id,
            applied_up_to,
        },
        Ok(Err(error)) => EcCompletion::Failed { peer_id, error },
        Err(_) => EcCompletion::Failed {
            peer_id,
            error: format!("{what} timed out after {timeout:?}"),
        },
    };
    // Best-effort signal back.  Receiver drop only happens at shutdown, in
    // which case a missed completion is harmless.
    let _ = completion_tx.send(completion);
}

/// Send EC replication entries to a peer (used by parallel EC tasks).
async fn send_ec_entries(
    client_pool: &RaftClientPool,
    peer_addr: &NodeAddress,
    zone_id: String,
    entries: Vec<EcReplicationEntry>,
    sender_node_id: u64,
) -> std::result::Result<u64, String> {
    let mut client = client_pool.get(peer_addr).await.map_err(|e| {
        format!(
            "connect to {} ({}): {}",
            peer_addr.id, peer_addr.endpoint, e
        )
    })?;

    client
        .replicate_entries(zone_id, entries, sender_node_id)
        .await
        .map_err(|e| {
            format!(
                "replicate to {} ({}): {}",
                peer_addr.id, peer_addr.endpoint, e
            )
        })
}

/// Ship a full-state anti-entropy snapshot to a peer that fell behind the
/// compacted WAL (used by the fire-and-forget snapshot tasks).  `covering_seq`
/// is the lower bound the snapshot covers; the peer advances its `acked_seq` to
/// it on success and resumes incremental replay from `covering_seq + 1`.
async fn send_ec_snapshot(
    client_pool: &RaftClientPool,
    peer_addr: &NodeAddress,
    zone_id: String,
    entries: Vec<EcReplicationEntry>,
    covering_seq: u64,
    sender_node_id: u64,
) -> std::result::Result<u64, String> {
    let mut client = client_pool.get(peer_addr).await.map_err(|e| {
        format!(
            "connect to {} ({}): {}",
            peer_addr.id, peer_addr.endpoint, e
        )
    })?;

    client
        .snapshot_ec_state(zone_id, entries, covering_seq, sender_node_id)
        .await
        .map_err(|e| {
            format!(
                "snapshot to {} ({}): {}",
                peer_addr.id, peer_addr.endpoint, e
            )
        })
}

/// Compute the EC replication watermark based on voter acknowledgements.
///
/// `voter_ids` is the full raft voter set including self (raft-rs SSOT).
/// Self always counts as having applied all entries; we need
/// `voter_ids.len() / 2` additional acks from the non-self voters for a
/// majority (integer division).  Learners are NEVER considered here —
/// they are not part of consensus and a learner sitting in backoff
/// would otherwise pin the watermark indefinitely
/// (nexi-lab/nexus-vfs#64).
///
/// Returns `None` if quorum cannot be reached (not enough voter peer
/// acks).  The single-voter case is handled by the caller and is also
/// guarded here by returning `None` when no peer acks are needed.
fn compute_ec_watermark(
    peer_state: &HashMap<u64, PeerReplicationState>,
    voter_ids: &[u64],
    self_id: u64,
) -> Option<u64> {
    let total_voters = voter_ids.len();
    let needed_peer_acks = total_voters / 2; // self already counted
    if needed_peer_acks == 0 {
        return None; // single voter — caller advances watermark unilaterally
    }

    // Collect acked_seq for the non-self VOTER peers.  Learners in
    // `peer_state` are skipped because they are not in `voter_ids`.
    let mut acks: Vec<u64> = voter_ids
        .iter()
        .filter(|id| **id != self_id)
        .filter_map(|id| peer_state.get(id).map(|s| s.acked_seq))
        .collect();

    // Sort descending: highest acks first
    acks.sort_unstable_by(|a, b| b.cmp(a));

    // The (needed_peer_acks - 1)-th element (0-indexed) is the watermark:
    // it's the highest seq that at least `needed_peer_acks` peers have acked.
    acks.get(needed_peer_acks - 1).copied().filter(|&wm| wm > 0)
}

/// Highest WAL seq that is safe to compact up to for EC replication.
///
/// Keeps every entry any KNOWN peer still needs: the min over ALL peers'
/// `acked_seq`, **including a peer that has never acked** (`acked_seq == 0`,
/// which pins the floor at 0 → nothing compacted).  The prior code filtered
/// `acked_seq > 0`, so a never-acked peer did not hold the floor and
/// compaction silently deleted entries it still needed — the peer then hit
/// the compacted region and lost those writes with no way to catch up.
///
/// Bounded by `retention`: a peer that is gone or wedged must not pin the WAL
/// forever, so the floor is raised to at least `max_seq - retention`.  A peer
/// lagging past that window is compacted past (and flagged `needs_snapshot`
/// by the drain) rather than stalling the whole zone's WAL.  With no peers,
/// the WAL is still bounded to `retention` (the entries are already applied
/// locally; the WAL is only the replication buffer).  Returns 0 to mean
/// "compact nothing".
fn ec_compact_floor(
    peer_acked_seqs: impl Iterator<Item = u64>,
    max_seq: u64,
    retention: u64,
) -> u64 {
    let min_peer_acked = peer_acked_seqs.min().unwrap_or(0);
    let retention_floor = max_seq.saturating_sub(retention);
    min_peer_acked.max(retention_floor)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::raft::{
        FullStateMachine, LogWrite, RaftConfig, RaftStorage, ReplicationLog, ZoneConsensus,
    };
    use crate::storage::RedbStore;
    use raft::eraftpb::{ConfChangeType, ConfState};

    pub(super) fn membership_fixture(
        membership: ConfState,
    ) -> (
        tempfile::TempDir,
        ZoneConsensus<FullStateMachine>,
        TransportLoop<FullStateMachine>,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let storage = RaftStorage::open(directory.path()).unwrap();
        storage.write(LogWrite::conf_state(&membership)).unwrap();
        let store = RedbStore::open(directory.path().join("state")).unwrap();
        let config = RaftConfig {
            id: 1,
            skip_bootstrap: true,
            ..Default::default()
        };
        let (handle, driver) = ZoneConsensus::new(
            config,
            storage,
            FullStateMachine::new(&store).unwrap(),
            Some(Arc::new(ReplicationLog::new(&store, 1).unwrap())),
        )
        .unwrap();
        let mut addresses = crate::transport::PeerMap::new(1);
        for id in 1..=5 {
            addresses.observe(
                id,
                NodeAddress::new(id, format!("http://127.0.0.1:{}", 25000 + id)),
            );
        }
        let transport = TransportLoop::new(
            driver,
            Arc::new(std::sync::RwLock::new(addresses)),
            RaftClientPool::new(),
        );
        (directory, handle, transport)
    }

    /// Drive the sender's ordinary dispatcher and require both control RPCs
    /// to complete before allowing any more snapshot bytes onto the wire.
    pub(in crate::transport) async fn send_controls_while_snapshot_is_held(
        zone: &str,
        peer: NodeAddress,
        snapshot: Message,
        controls: [Message; 2],
        held: tokio::sync::oneshot::Receiver<()>,
        resume: tokio::sync::oneshot::Sender<()>,
    ) {
        let (_directory, _handle, mut transport) = membership_fixture(ConfState {
            voters: vec![1],
            learners: vec![peer.id],
            ..Default::default()
        });
        transport.zone_id = zone.to_owned();
        transport.peers.write().unwrap().observe(peer.id, peer);
        transport.send_messages_fire_and_forget(vec![snapshot]);
        let budget = Duration::from_secs(10);
        tokio::time::timeout(budget, held)
            .await
            .expect("snapshot bytes reach the link")
            .unwrap();
        for message in controls {
            let expected = Payload::of(&message);
            transport.send_messages_fire_and_forget(vec![message]);
            let report = tokio::time::timeout(budget, transport.report_rx.recv())
                .await
                .expect("control RPC completed while the snapshot socket was held")
                .expect("transport report");
            assert_eq!(report.payload, expected);
            assert!(
                matches!(report.outcome, Some(Ok(_))),
                "{:?}",
                report.outcome
            );
        }
        assert!(transport.snapshot_transfers.next_outcome().is_none());
        resume.send(()).expect("snapshot connection still held");
        let report =
            crate::transport::snapshot_transfer::tests::outcome(&mut transport.snapshot_transfers)
                .await;
        assert!(
            matches!(report.outcome, Some(Ok(_))),
            "{:?}",
            report.outcome
        );
    }

    fn recipients(transport: &TransportLoop<FullStateMachine>) -> Vec<u64> {
        let mut ids: Vec<_> = transport
            .snapshot_replication_peers()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        ids.sort_unstable();
        ids
    }

    #[test]
    fn ec_recipients_follow_joint_membership_instead_of_learned_addresses() {
        let (_directory, handle, transport) = membership_fixture(ConfState {
            voters: vec![1, 2],
            voters_outgoing: vec![1, 3],
            learners: vec![4],
            learners_next: vec![3],
            ..Default::default()
        });
        assert_eq!(recipients(&transport), vec![2, 3, 4]);
        assert!(transport.peers.read().unwrap().route(5).is_some());
        assert_eq!(transport.driver.voter_ids(), vec![1, 2, 3]);
        for id in 1..=5 {
            assert_eq!(
                handle.is_replication_member(id),
                transport.driver.is_replication_member(id)
            );
        }
    }

    #[tokio::test]
    async fn committed_learner_removal_excludes_its_retained_route() {
        let (_directory, handle, mut transport) = membership_fixture(ConfState {
            voters: vec![1],
            learners: vec![2],
            ..Default::default()
        });
        assert_eq!(recipients(&transport), vec![2]);
        assert!(handle.is_replication_member(2));
        transport.ec_peer_state.insert(2, mk_peer_state(7));
        // The zone's only voter leads from construction. Its opening rounds
        // run here and send nothing.
        assert!(handle.is_leader());
        while transport.driver.has_ready() {
            transport.driver.advance().await.unwrap();
        }
        let caller = handle.clone();
        let change = tokio::spawn(async move {
            caller
                .propose_conf_change(ConfChangeType::RemoveNode, 2, Vec::new())
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !change.is_finished() {
                transport.driver.process_messages();
                transport.driver.advance().await.unwrap();
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("learner removal commits");
        let committed = change.await.unwrap().unwrap();
        assert_eq!(committed.voters, vec![1]);
        assert!(committed.learners.is_empty());
        assert!(
            !handle.is_replication_member(2),
            "committed removal updates admission before returning"
        );
        assert!(transport.peers.read().unwrap().route(2).is_some());
        assert!(recipients(&transport).is_empty());
        // A retired peer's progress cannot pin future compaction or count as
        // an acknowledgement when this zone subsequently changes membership.
        transport.spawn_ec_replications();
        assert!(!transport.ec_peer_state.contains_key(&2));
    }

    /// A member without a route is reported once per loss of its route,
    /// not once per dropped message.
    #[tokio::test]
    async fn an_unrouted_member_is_reported_once_until_it_routes_again() {
        let (_directory, _handle, mut transport) = membership_fixture(ConfState {
            voters: vec![1],
            learners: vec![9],
            ..Default::default()
        });
        let to = |id: u64| {
            let mut message = raft::eraftpb::Message::default();
            message.set_msg_type(MessageType::MsgHeartbeat);
            message.to = id;
            message
        };
        transport.send_messages_fire_and_forget(vec![to(9), to(9)]);
        transport.send_messages_fire_and_forget(vec![to(9)]);
        assert_eq!(
            transport.unrouted.iter().copied().collect::<Vec<_>>(),
            vec![9]
        );

        transport
            .peers
            .write()
            .unwrap()
            .observe(9, NodeAddress::new(9, "http://127.0.0.1:1"));
        transport.send_messages_fire_and_forget(vec![to(9)]);
        assert!(
            transport.unrouted.is_empty(),
            "a routed send re-arms the warning for a later loss"
        );
        transport.send_messages_fire_and_forget(vec![to(7)]);
        assert_eq!(
            transport.unrouted.iter().copied().collect::<Vec<_>>(),
            vec![7]
        );
    }

    type Message = raft::eraftpb::Message;

    /// One loop iteration's raft work: handle what arrived, advance, send.
    async fn drive(transport: &mut TransportLoop<FullStateMachine>) -> Vec<Message> {
        transport.driver.process_messages();
        let messages = transport.driver.advance().await.unwrap();
        transport.refresh_append_progress();
        transport.send_messages_fire_and_forget(messages.clone());
        tokio::task::yield_now().await;
        messages
    }

    const LEARNER: u64 = 9;

    /// A single-voter leader whose learner just answered a heartbeat while
    /// its next entry is compacted away: the next [`drive`] sends it a
    /// snapshot.
    async fn leader_owing_its_learner_a_snapshot() -> (
        tempfile::TempDir,
        ZoneConsensus<FullStateMachine>,
        TransportLoop<FullStateMachine>,
    ) {
        use crate::raft::Command;

        let (directory, handle, mut transport) = membership_fixture(ConfState {
            voters: vec![1],
            learners: vec![LEARNER],
            ..Default::default()
        });
        transport.driver.set_snapshot_threshold(4);
        // The learner never answers: with no window it is given up at once
        // and compacted past.
        transport.driver.set_progress_window(Duration::ZERO);
        assert!(handle.is_leader());
        while transport.driver.has_ready() {
            drive(&mut transport).await;
        }
        for i in 0..12 {
            handle
                .propose_ec(Command::SetMetadata {
                    key: format!("/k/{i}"),
                    value: vec![1],
                })
                .await
                .unwrap();
            drive(&mut transport).await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while handle.applied_index() < 12 {
                drive(&mut transport).await;
            }
        })
        .await
        .expect("entries apply and the log compacts");

        let mut answer = Message::default();
        answer.set_msg_type(MessageType::MsgHeartbeatResponse);
        answer.from = LEARNER;
        answer.to = 1;
        answer.term = handle.term();
        handle.step(answer).await.unwrap();
        (directory, handle, transport)
    }

    fn learner_state(handle: &ZoneConsensus<FullStateMachine>) -> crate::raft::PeerReplication {
        handle
            .replication()
            .peers
            .into_iter()
            .find(|peer| peer.node_id == LEARNER)
            .expect("learner progress")
    }

    fn sends_snapshot(messages: &[Message]) -> bool {
        messages
            .iter()
            .any(|m| m.to == LEARNER && m.get_msg_type() == MessageType::MsgSnapshot)
    }

    /// A snapshot raft-rs generated for a member with no route is reported as
    /// failed, so the member's `Progress` leaves `Snapshot` and the snapshot is
    /// generated again once the member is reachable. Left unreported, the
    /// member would stay in `Snapshot` — heartbeats only — for good.
    #[tokio::test]
    async fn an_undeliverable_snapshot_is_reported_failed() {
        use crate::raft::ReplicationState;

        let (_directory, handle, mut transport) = leader_owing_its_learner_a_snapshot().await;
        let sent = drive(&mut transport).await;
        assert!(
            sends_snapshot(&sent),
            "the compacted log forces a snapshot: {sent:?}"
        );
        drive(&mut transport).await;
        assert_eq!(
            learner_state(&handle).state,
            ReplicationState::Probe,
            "a failed snapshot returns the learner to Probe, to be re-sent"
        );
    }

    fn learner_message(
        handle: &ZoneConsensus<FullStateMachine>,
        msg_type: MessageType,
        index: u64,
    ) -> Message {
        let mut message = Message::default();
        message.set_msg_type(msg_type);
        message.from = LEARNER;
        message.to = 1;
        message.term = handle.term();
        message.index = index;
        message
    }

    /// Route the learner to a peer without `SnapshotChunk`, shorten the
    /// transfers' stall window to `window`, and let raft-rs send the
    /// snapshot it owes; returns that snapshot's index.
    async fn snapshot_to_a_peer_without_the_rpc(
        transport: &mut TransportLoop<FullStateMachine>,
        window: Duration,
    ) -> u64 {
        use crate::transport::snapshot_transfer::tests::receiver_without_snapshot_chunk;

        let old_build = receiver_without_snapshot_chunk().await;
        transport
            .peers
            .write()
            .unwrap()
            .observe(LEARNER, NodeAddress::new(LEARNER, old_build));
        transport.snapshot_transfers = SnapshotTransfers::new(Pacing {
            stall_window: window,
            retry_first: Duration::from_millis(20),
            retry_max: Duration::from_millis(100),
            ..Pacing::default()
        });
        let sent = drive(transport).await;
        sent.iter()
            .find(|m| m.to == LEARNER && m.get_msg_type() == MessageType::MsgSnapshot)
            .map(|m| m.get_snapshot().get_metadata().index)
            .unwrap_or_else(|| panic!("a snapshot is owed: {sent:?}"))
    }

    /// A peer whose build has no `SnapshotChunk` cannot be sent a snapshot,
    /// and refuses at once. While it keeps answering heartbeats raft-rs
    /// generates no further snapshot for it: the transfer holds the peer in
    /// `Snapshot` for the stall window, then reports the failure once, and
    /// the peer's send health names the upgrade it needs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_without_snapshot_chunk_costs_one_snapshot_per_window_and_names_the_upgrade() {
        use crate::raft::ReplicationState;

        let (_directory, handle, mut transport) = leader_owing_its_learner_a_snapshot().await;
        let window = Duration::from_secs(2);
        let index = snapshot_to_a_peer_without_the_rpc(&mut transport, window).await;
        assert!(transport.driver.awaits_snapshot(LEARNER, index));

        // The loop's own order, one iteration at a time, with the learner
        // answering a heartbeat in each, until the transfer's report lands.
        let reported = |handle: &ZoneConsensus<FullStateMachine>| {
            learner_state(handle)
                .last_send_error
                .is_some_and(|error| error.contains("SnapshotChunk"))
        };
        let started = Instant::now();
        let mut iterations = 0;
        loop {
            assert!(
                started.elapsed() < 10 * window,
                "the transfer never reports"
            );
            let answer = learner_message(&handle, MessageType::MsgHeartbeatResponse, 0);
            handle.step(answer).await.unwrap();
            transport.apply_snapshot_reports(Instant::now());
            if reported(&handle) {
                break;
            }
            let generated = drive(&mut transport).await;
            assert!(
                !sends_snapshot(&generated),
                "no snapshot is generated for a peer that is being sent one"
            );
            assert_eq!(learner_state(&handle).state, ReplicationState::Snapshot);
            transport.end_unawaited_snapshot_transfers();
            iterations += 1;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(started.elapsed() >= window, "held for the whole window");
        assert!(iterations > 20, "the learner answered throughout");
        assert!(
            transport.snapshot_transfers.next_outcome().is_none(),
            "one report per snapshot"
        );

        let learner = learner_state(&handle);
        assert_eq!(
            learner.send_failures, 1,
            "one report for the snapshot, however many calls were refused"
        );
        let alarm = learner.last_send_error.expect("the failure is recorded");
        assert!(alarm.contains("SnapshotChunk"), "{alarm}");
        assert!(alarm.contains("must be upgraded"), "{alarm}");
    }

    /// A transfer's report is for the snapshot raft-rs awaited when the
    /// transfer started. If the peer settled that snapshot itself before the
    /// report is drained, the report is dropped: it must not send a peer
    /// that is replicating back to probing, nor count against its health.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_snapshot_report_raft_no_longer_awaits_is_dropped() {
        use crate::raft::ReplicationState;

        let (_directory, handle, mut transport) = leader_owing_its_learner_a_snapshot().await;
        let window = Duration::from_millis(300);
        let index = snapshot_to_a_peer_without_the_rpc(&mut transport, window).await;

        // The learner has the snapshot's state after all, and then the log.
        let installed = learner_message(&handle, MessageType::MsgAppendResponse, index);
        handle.step(installed).await.unwrap();
        drive(&mut transport).await;
        assert!(!transport.driver.awaits_snapshot(LEARNER, index));
        let last = transport.driver.last_log_index();
        let caught_up = learner_message(&handle, MessageType::MsgAppendResponse, last);
        handle.step(caught_up).await.unwrap();
        drive(&mut transport).await;
        assert_eq!(learner_state(&handle).state, ReplicationState::Replicate);

        // The transfer, still refused, runs into its window and reports.
        tokio::time::sleep(3 * window).await;
        transport.apply_snapshot_reports(Instant::now());
        assert!(
            transport.snapshot_transfers.next_outcome().is_none(),
            "the report was taken"
        );
        drive(&mut transport).await;
        let learner = learner_state(&handle);
        assert_eq!(
            learner.state,
            ReplicationState::Replicate,
            "raft-rs was told nothing"
        );
        assert!(
            !learner
                .last_send_error
                .is_some_and(|error| error.contains("SnapshotChunk")),
            "nothing was recorded against the peer"
        );
    }

    #[test]
    fn a_send_deadline_grows_with_the_message() {
        assert_eq!(send_deadline(0), RAFT_SEND_TIMEOUT);
        let production = 18 * 1024 * 1024;
        assert_eq!(
            send_deadline(production),
            RAFT_SEND_TIMEOUT + StdDuration::from_secs(144),
            "18 MiB at the 1 Mbit/s floor"
        );
    }

    /// A size refusal from either end is told apart from a broken channel and
    /// from any other refusal: only a broken channel is re-dialed, and only an
    /// oversized message is held back.
    #[test]
    fn send_failures_are_classified_by_what_retrying_can_change() {
        use crate::transport::TransportError;
        let of = |status: tonic::Status| SendFailure::of(TransportError::Status(status));
        assert!(matches!(
            of(tonic::Status::out_of_range(
                "Error, decoded message length too large: found 5726623 bytes, the limit is: \
                 4194304 bytes"
            )),
            SendFailure::Oversized(_)
        ));
        assert!(matches!(
            of(tonic::Status::resource_exhausted(
                "grpc: received message larger than max"
            )),
            SendFailure::Oversized(_)
        ));
        assert!(matches!(
            of(tonic::Status::unavailable("connection reset")),
            SendFailure::Connection(_)
        ));
        // What the client reports for a connection that broke mid-call, and
        // for a GOAWAY: neither is the receiver's answer, whatever the code.
        let broken = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert!(matches!(
            of(tonic::Status::from_error(Box::new(broken))),
            SendFailure::Connection(_)
        ));
        let mut goaway = tonic::Status::resource_exhausted(
            "h2 protocol error: connection error received: too_many_resets",
        );
        goaway.set_source(Arc::new(std::io::Error::other("GOAWAY")));
        assert!(matches!(of(goaway), SendFailure::Connection(_)));
        assert!(matches!(
            of(tonic::Status::not_found("zone")),
            SendFailure::Refused(_)
        ));
        assert!(matches!(
            SendFailure::of(TransportError::Rpc("step refused".into())),
            SendFailure::Refused(_)
        ));
        assert!(matches!(
            SendFailure::of(TransportError::Connection("refused".into())),
            SendFailure::Connection(_)
        ));
    }

    /// An oversized append is not re-sent each time raft-rs regenerates it:
    /// the same payload is held back with a doubling backoff, while a
    /// different payload is sent and a delivered send releases the hold.
    #[tokio::test]
    async fn an_oversized_payload_is_held_back_and_retried_with_backoff() {
        let (_directory, _handle, mut transport) = membership_fixture(ConfState {
            voters: vec![1, 2],
            ..Default::default()
        });
        let append = |index: u64| {
            let mut message = raft::eraftpb::Message::default();
            message.set_msg_type(MessageType::MsgAppend);
            message.to = 2;
            message.index = index;
            message.set_entries(
                vec![raft::eraftpb::Entry {
                    index: index + 1,
                    ..Default::default()
                }]
                .into(),
            );
            message
        };
        let oversized = |index: u64| SendReport {
            peer_id: 2,
            payload: Payload::of(&append(index)),
            outcome: Some(Err(SendFailure::Oversized("too large".into()))),
        };
        let now = Instant::now();
        transport.apply_send_report(oversized(7), now);
        let held = transport.held_back.get(&2).expect("held back");
        assert_eq!(held.backoff, OVERSIZED_RETRY_FIRST);
        let retry_at = held.retry_at;

        transport.send_messages_fire_and_forget(vec![append(7)]);
        tokio::task::yield_now().await;
        assert!(
            transport.report_rx.try_recv().is_err(),
            "the same payload was not sent again"
        );
        assert_eq!(transport.held_back[&2].retry_at, retry_at);

        transport.apply_send_report(oversized(7), now);
        assert_eq!(transport.held_back[&2].backoff, OVERSIZED_RETRY_FIRST * 2);

        // Another payload is sent (and here fails on the unserved address).
        transport.send_messages_fire_and_forget(vec![append(9)]);
        let report = tokio::time::timeout(Duration::from_secs(10), transport.report_rx.recv())
            .await
            .expect("the other payload was sent")
            .unwrap();
        assert_eq!(report.payload, Payload::of(&append(9)));

        let mut heartbeat = raft::eraftpb::Message::default();
        heartbeat.set_msg_type(MessageType::MsgHeartbeat);
        heartbeat.to = 2;
        transport.apply_send_report(
            SendReport {
                peer_id: 2,
                payload: Payload::of(&heartbeat),
                outcome: Some(Ok(None)),
            },
            now,
        );
        assert!(
            transport.held_back.contains_key(&2),
            "heartbeats arriving do not show the peer accepts the append"
        );

        transport.apply_send_report(
            SendReport {
                peer_id: 2,
                payload: Payload::of(&append(7)),
                outcome: Some(Ok(None)),
            },
            now,
        );
        assert!(
            transport.held_back.is_empty(),
            "a delivered append releases it"
        );
    }

    /// A single-voter leader whose learner, peer 2, accepts connections and
    /// never answers, so every call to it stays in flight until the test
    /// reports for it. The listener is returned to keep the port open.
    async fn leader_with_a_silent_peer() -> (
        tempfile::TempDir,
        ZoneConsensus<FullStateMachine>,
        TransportLoop<FullStateMachine>,
        std::net::TcpListener,
    ) {
        let (directory, handle, mut transport) = membership_fixture(ConfState {
            voters: vec![1],
            learners: vec![2],
            ..Default::default()
        });
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        transport.peers.write().unwrap().observe(
            2,
            NodeAddress::new(2, format!("http://{}", silent.local_addr().unwrap())),
        );
        // The zone's only voter leads from construction. Its opening rounds
        // run here and send nothing: the tests send what they mean to.
        assert!(handle.is_leader());
        while transport.driver.has_ready() {
            transport.driver.advance().await.unwrap();
        }
        assert!(transport.driver.last_log_index() >= 1);
        (directory, handle, transport, silent)
    }

    fn from_peer(msg_type: MessageType, index: u64, term: u64) -> Message {
        let mut message = Message::default();
        message.set_msg_type(msg_type);
        message.from = 2;
        message.to = 1;
        message.term = term;
        message.index = index;
        message
    }

    #[test]
    fn storage_append_fallback_requires_every_command_to_be_ordinary() {
        use crate::raft::{mount_references::Operation, Command};
        use raft::eraftpb::Entry;

        let entry = |command: &Command| {
            let mut bytes = 1u64.to_be_bytes().to_vec();
            bincode::serialize_into(&mut bytes, command).unwrap();
            Entry {
                data: bytes.into(),
                ..Default::default()
            }
        };
        let mut batch = Message::default();
        batch.set_msg_type(MessageType::MsgAppend);
        batch.mut_entries().push(entry(&Command::Noop));
        assert!(permits_legacy_append(&batch));
        batch
            .mut_entries()
            .push(entry(&Command::MountReference(Operation::Found {
                target: [9; 16],
            })));
        assert!(!permits_legacy_append(&batch));
    }

    /// An append to peer 2 after `index`, carrying `entries` entries.
    fn append_after(index: u64, entries: u64) -> Message {
        let mut message = Message::default();
        message.set_msg_type(MessageType::MsgAppend);
        message.to = 2;
        message.index = index;
        message.set_entries(
            (1..=entries)
                .map(|offset| raft::eraftpb::Entry {
                    index: index + offset,
                    ..Default::default()
                })
                .collect::<Vec<_>>()
                .into(),
        );
        message
    }

    /// The payloads in flight to peer 2, in log order.
    fn in_flight(transport: &TransportLoop<FullStateMachine>) -> Vec<Payload> {
        let mut payloads: Vec<_> = transport
            .appends
            .get(&2)
            .map(|appends| appends.in_flight.keys().copied().collect())
            .unwrap_or_default();
        payloads.sort_by_key(|payload| (payload.index, payload.last));
        payloads
    }

    /// The payloads queued for peer 2, in queue order.
    fn queued(transport: &TransportLoop<FullStateMachine>) -> Vec<Payload> {
        transport
            .appends
            .get(&2)
            .map(|appends| appends.queue.iter().map(|queued| queued.payload).collect())
            .unwrap_or_default()
    }

    fn pipelined(transport: &TransportLoop<FullStateMachine>) -> bool {
        transport
            .appends
            .get(&2)
            .is_some_and(|appends| appends.pipelined)
    }

    fn reported(message: &Message, outcome: std::result::Result<(), SendFailure>) -> SendReport {
        SendReport {
            peer_id: message.to,
            payload: Payload::of(message),
            outcome: Some(outcome.map(|()| None)),
        }
    }

    fn timed_out() -> std::result::Result<(), SendFailure> {
        Err(SendFailure::Connection("no answer within 31s".into()))
    }

    /// raft-rs regenerates an unanswered append on every heartbeat
    /// response. While one copy is crossing to the peer the others are not
    /// sent; its report, or the end of its deadline, lets the payload go
    /// again, and another payload is never held up by it.
    #[tokio::test]
    async fn an_append_already_in_flight_is_not_sent_again() {
        let (_directory, _handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        transport.appends.entry(2).or_default().pipelined = true;
        let (first, other) = (append_after(7, 1), append_after(9, 1));
        let ends = |transport: &TransportLoop<FullStateMachine>, message: &Message| {
            transport.appends[&2].in_flight[&Payload::of(message)]
        };

        transport.send_messages_fire_and_forget(vec![first.clone()]);
        let deadline = ends(&transport, &first);
        transport.send_messages_fire_and_forget(vec![first.clone(), first.clone(), other.clone()]);
        assert_eq!(
            ends(&transport, &first),
            deadline,
            "the copies were not sent"
        );
        assert_eq!(in_flight(&transport).len(), 2, "another payload is");
        tokio::task::yield_now().await;
        assert!(
            transport.report_rx.try_recv().is_err(),
            "nothing is reported for a copy that was not sent"
        );

        // The call in flight reports: the payload may be sent again.
        transport.apply_send_report(reported(&first, Ok(())), Instant::now());
        assert_eq!(in_flight(&transport), vec![Payload::of(&other)]);
        transport.send_messages_fire_and_forget(vec![first.clone()]);
        assert_eq!(in_flight(&transport).len(), 2);

        // A call that never reported stops counting when its deadline ends.
        let past = Instant::now() - Duration::from_secs(1);
        transport
            .appends
            .get_mut(&2)
            .unwrap()
            .in_flight
            .insert(Payload::of(&other), past);
        transport.send_messages_fire_and_forget(vec![other.clone()]);
        assert!(ends(&transport, &other) > Instant::now());

        // Heartbeats are never counted.
        let mut heartbeat = Message::default();
        heartbeat.set_msg_type(MessageType::MsgHeartbeat);
        heartbeat.to = 2;
        transport.send_messages_fire_and_forget(vec![heartbeat.clone(), heartbeat]);
        assert_eq!(in_flight(&transport).len(), 2);
        assert!(queued(&transport).is_empty(), "a healthy peer has no queue");
    }

    /// A loop that stopped leaves no send behind. The silent peer keeps a
    /// heartbeat and an EC batch in flight. Each send task holds the channel
    /// its outcome returns on, so a channel with no sender left shows that
    /// no task of the loop is alive once `run` has returned.
    #[tokio::test]
    async fn the_sends_in_flight_end_with_the_loop() {
        let (_directory, _handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        let mut heartbeat = Message::default();
        heartbeat.set_msg_type(MessageType::MsgHeartbeat);
        heartbeat.to = 2;
        transport.send_messages_fire_and_forget(vec![heartbeat]);
        transport
            .driver
            .replication_log()
            .expect("the fixture replicates EC entries")
            .append(b"entry")
            .unwrap();
        // A round first notes a peer and the next one sends to it.
        transport.spawn_ec_replications();
        transport.spawn_ec_replications();
        assert!(transport.ec_peer_state[&2].in_flight, "an EC batch left");
        tokio::task::yield_now().await;
        assert!(
            transport.report_rx.try_recv().is_err()
                && transport.ec_completion_rx.try_recv().is_err(),
            "both calls are in flight"
        );
        let (reports, completions) = (
            transport.report_tx.downgrade(),
            transport.ec_completion_tx.downgrade(),
        );

        let (stop, stopped) = watch::channel(false);
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), transport.run(stopped))
            .await
            .expect("the loop stops");

        assert!(reports.upgrade().is_none(), "a Raft send outlived its loop");
        assert!(
            completions.upgrade().is_none(),
            "an EC send outlived its loop"
        );
    }

    #[tokio::test]
    async fn an_empty_append_waits_for_its_in_flight_predecessor() {
        let (_directory, _handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        transport.appends.entry(2).or_default().pipelined = true;
        let last = transport.driver.last_log_index();
        let data = append_after(last, 2);
        let commit = append_after(last + 2, 0);

        transport.send_messages_fire_and_forget(vec![data.clone(), commit.clone()]);
        assert_eq!(in_flight(&transport), [Payload::of(&data)]);
        assert_eq!(queued(&transport), [Payload::of(&commit)]);

        let earlier = append_after(last, 0);
        transport.send_messages_fire_and_forget(vec![earlier.clone()]);
        assert_eq!(
            in_flight(&transport),
            [Payload::of(&earlier), Payload::of(&data)]
        );
        transport.apply_send_report(reported(&earlier, Ok(())), Instant::now());

        transport.apply_send_report(reported(&data, Ok(())), Instant::now());
        assert_eq!(in_flight(&transport), [Payload::of(&commit)]);
        assert!(queued(&transport).is_empty());
    }

    /// A peer the loop has not yet seen caught up is fed one append at a
    /// time, whatever raft-rs generates for it, and is pipelined from the
    /// first Raft acknowledgement that matches the leader's last log index.
    #[tokio::test]
    async fn a_peer_not_yet_seen_caught_up_is_fed_one_append_at_a_time() {
        let (_directory, handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        let last = transport.driver.last_log_index();
        let backlog = [
            append_after(last - 1, 1),
            append_after(last + 10, 2),
            append_after(last + 12, 2),
        ];
        let payloads: Vec<_> = backlog.iter().map(Payload::of).collect();
        assert!(!transport.appends.contains_key(&2), "never sent anything");

        transport.send_messages_fire_and_forget(backlog[1..].to_vec());
        assert_eq!(
            in_flight(&transport),
            payloads[1..2],
            "one append in flight"
        );
        assert_eq!(queued(&transport), payloads[2..]);
        transport.apply_send_report(reported(&backlog[1], Ok(())), Instant::now());
        transport.apply_send_report(reported(&backlog[2], Ok(())), Instant::now());
        assert!(!pipelined(&transport), "short of the leader's last index");
        assert!(
            transport.appends.contains_key(&2),
            "what is known of a member is kept while nothing is in flight"
        );

        transport.send_messages_fire_and_forget(backlog[..1].to_vec());
        transport.apply_send_report(reported(&backlog[0], Ok(())), Instant::now());
        transport.refresh_append_progress();
        assert!(
            !pipelined(&transport),
            "an RPC can deliver an append that the peer rejects"
        );

        handle
            .step(from_peer(
                MessageType::MsgAppendResponse,
                last,
                handle.term(),
            ))
            .await
            .unwrap();
        for message in drive(&mut transport).await {
            if message.to == 2 && message.get_msg_type() == MessageType::MsgAppend {
                transport.apply_send_report(reported(&message, Ok(())), Instant::now());
            }
        }
        assert!(pipelined(&transport), "Raft observed the matching index");
        transport.send_messages_fire_and_forget(backlog.to_vec());
        assert_eq!(in_flight(&transport).len(), 3, "now pipelined");
        transport.refresh_append_progress();
        assert!(pipelined(&transport), "and stays so while it is a member");
    }

    /// A peer seen caught up is sent appends as fast as raft-rs generates
    /// them. Once an append with entries fails, the peer is fed
    /// one append at a time: the others wait in order, each delivery sends
    /// what waits as one append, a failure empties the queue, and the peer is pipelined
    /// again once Raft acknowledges the log tip with nothing queued.
    #[tokio::test]
    async fn a_peer_that_missed_an_append_is_fed_its_backlog_one_append_at_a_time() {
        let (_directory, handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        let last = transport.driver.last_log_index();
        // Three consecutive slices of a backlog and the append without
        // entries raft-rs sends after them, wherever this log ends.
        let slices = [
            append_after(last + 10, 2),
            append_after(last + 12, 2),
            append_after(last + 14, 2),
        ];
        let commit_only = append_after(last + 16, 0);
        let payloads: Vec<_> = slices.iter().map(Payload::of).collect();
        let now = Instant::now;

        // Seen caught up: the whole burst is in flight at once.
        transport.appends.entry(2).or_default().pipelined = true;
        transport.send_messages_fire_and_forget(slices.to_vec());
        assert_eq!(
            in_flight(&transport),
            payloads,
            "a healthy peer is pipelined"
        );
        assert!(pipelined(&transport));

        // The burst outlasts its deadlines.
        for slice in &slices {
            transport.apply_send_report(reported(slice, timed_out()), now());
        }
        assert!(!pipelined(&transport));
        assert!(in_flight(&transport).is_empty());

        // raft-rs generates the burst again: the first slice goes, the rest
        // wait in order — the append without entries too — and copies of
        // what is in flight or waiting are dropped.
        let mut burst = slices.to_vec();
        burst.push(commit_only.clone());
        transport.send_messages_fire_and_forget(burst.clone());
        transport.send_messages_fire_and_forget(burst);
        assert_eq!(in_flight(&transport), payloads[..1], "one append in flight");
        assert_eq!(
            queued(&transport),
            [payloads[1], payloads[2], Payload::of(&commit_only)]
        );
        tokio::task::yield_now().await;
        assert!(
            transport.report_rx.try_recv().is_err(),
            "nothing is reported for an append that waits"
        );

        // A heartbeat goes at once.
        let mut heartbeat = Message::default();
        heartbeat.set_msg_type(MessageType::MsgHeartbeat);
        heartbeat.to = 2;
        transport.send_messages_fire_and_forget(vec![heartbeat]);
        assert_eq!(queued(&transport).len(), 3);

        // The delivery sends what waits behind it as one append, and copies
        // of what that append carries are dropped.
        transport.apply_send_report(reported(&slices[0], Ok(())), now());
        let joined = append_after(last + 12, 4);
        assert_eq!(in_flight(&transport), [Payload::of(&joined)]);
        assert!(queued(&transport).is_empty());
        transport.send_messages_fire_and_forget(slices[1..].to_vec());
        assert!(queued(&transport).is_empty(), "both are in flight");
        transport.apply_send_report(reported(&joined, Ok(())), now());
        assert!(in_flight(&transport).is_empty());
        assert!(!pipelined(&transport), "short of the leader's last index");

        // A failure empties the queue: raft-rs generates again from what the
        // peer acknowledged.
        transport.send_messages_fire_and_forget(slices.to_vec());
        assert_eq!(queued(&transport).len(), 2);
        transport.apply_send_report(reported(&slices[0], timed_out()), now());
        assert!(in_flight(&transport).is_empty() && queued(&transport).is_empty());
        assert!(!pipelined(&transport));

        // The queue holds raft-rs's in-flight window and no more. What is
        // turned away is generated again once the queue has drained.
        let window = transport.driver.config().max_inflight_msgs as u64;
        let long_backlog: Vec<_> = (0..window + 5)
            .map(|slice| append_after(last + 100 + slice, 1))
            .collect();
        transport.send_messages_fire_and_forget(long_backlog.clone());
        assert_eq!(queued(&transport).len() as u64, window);
        assert!(transport.appends[&2].turned_away);
        for delivered in [&long_backlog[0], &append_after(last + 101, window)] {
            assert_eq!(in_flight(&transport), [Payload::of(delivered)]);
            transport.apply_send_report(reported(delivered, Ok(())), now());
        }
        assert!(in_flight(&transport).is_empty() && queued(&transport).is_empty());
        assert!(!transport.appends[&2].turned_away);
        assert!(!pipelined(&transport));

        // A delivered append that reaches the leader's last index does not
        // end it while another waits behind it...
        let reaches_last = append_after(last - 1, 1);
        assert_eq!(Payload::of(&reaches_last).reaches(), last);
        transport.send_messages_fire_and_forget(vec![reaches_last.clone(), slices[0].clone()]);
        transport.apply_send_report(reported(&reaches_last, Ok(())), now());
        assert!(!pipelined(&transport));
        transport.apply_send_report(reported(&slices[0], Ok(())), now());
        assert!(!pipelined(&transport));

        // ...queued appends go with the leadership they were generated under,
        // and a departed member's state with its membership...
        transport.send_messages_fire_and_forget(slices.to_vec());
        transport.appends.entry(7).or_default();
        transport.refresh_append_progress();
        assert!(transport.appends.contains_key(&2), "still a member");
        assert!(
            queued(&transport).is_empty(),
            "probing supersedes those slices"
        );
        assert!(
            !transport.appends.contains_key(&7),
            "a peer outside the zone has no append state"
        );
        let mut newer_leader = Message::default();
        newer_leader.set_msg_type(MessageType::MsgHeartbeat);
        newer_leader.from = 2;
        newer_leader.to = 1;
        newer_leader.term = handle.term() + 1;
        handle.step(newer_leader).await.unwrap();
        transport.driver.process_messages();
        transport.driver.advance().await.unwrap();
        assert!(!transport.driver.is_leader());
        transport.refresh_append_progress();
        assert!(queued(&transport).is_empty());
        transport.apply_send_report(reported(&slices[0], Ok(())), now());

        assert!(
            !transport.appends.contains_key(&2),
            "a late RPC completion cannot recreate the previous leader's send state"
        );
    }

    /// What is joined says exactly what its parts said: every entry once and
    /// in order after the first part's previous entry, and the newest commit
    /// index. Parts join only while they follow on from one another under one
    /// leadership and fit one call's entries; the rest keep their turn.
    #[test]
    fn queued_appends_join_only_what_follows_on_and_fits() {
        const LIMIT: u64 = 1000;
        let part = |index: u64, log_term: u64, entry_term: u64, bytes: &[usize], commit: u64| {
            let mut message = append_after(index, bytes.len() as u64);
            message.term = 5;
            message.log_term = log_term;
            message.commit = commit;
            for (entry, bytes) in message.mut_entries().iter_mut().zip(bytes) {
                entry.term = entry_term;
                entry.data = vec![7; *bytes].into();
            }
            message
        };
        let join = |parts: &[Message]| {
            let mut appends = AppendsToPeer::default();
            for message in parts {
                appends.queue.push_back(QueuedAppend {
                    payload: Payload::of(message),
                    addr: NodeAddress::new(2, "http://127.0.0.1:1".to_owned()),
                    message: message.clone(),
                    deadline: send_deadline(message.compute_size() as usize),
                });
            }
            let mut calls = Vec::new();
            while let Some(call) = appends.next_queued(LIMIT) {
                assert_eq!(call.payload, Payload::of(&call.message));
                assert_eq!(
                    call.deadline,
                    send_deadline(call.message.compute_size() as usize)
                );
                calls.push(call.message);
            }
            calls
        };

        // Entries of an older term, this term's, and a commit-only append.
        let parts = [
            part(10, 3, 4, &[10, 10], 10),
            part(12, 4, 5, &[10], 12),
            part(13, 5, 5, &[], 13),
        ];
        let calls = join(&parts);
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!((call.index, call.log_term, call.term), (10, 3, 5));
        assert_eq!(call.commit, 13);
        let entries: Vec<_> = parts
            .iter()
            .flat_map(|part| part.get_entries().to_vec())
            .collect();
        assert_eq!(call.get_entries(), entries);

        let separate = |parts: &[Message], why: &str| assert_eq!(join(parts), parts, "{why}");
        separate(
            &[part(10, 5, 5, &[10], 0), part(12, 5, 5, &[10], 0)],
            "a gap between them",
        );
        separate(
            &[part(10, 5, 5, &[10], 0), part(10, 5, 5, &[10], 0)],
            "the second starts over",
        );
        separate(
            &[part(10, 4, 4, &[10], 0), part(11, 5, 5, &[10], 0)],
            "another term at the seam",
        );
        let mut later_leadership = part(11, 5, 5, &[10], 0);
        later_leadership.term = 6;
        separate(
            &[part(10, 5, 5, &[10], 0), later_leadership],
            "generated under another leadership",
        );
        separate(
            &[part(10, 5, 5, &[600], 0), part(11, 5, 5, &[600], 0)],
            "more entries than one call carries",
        );
        let lone = [
            part(10, 5, 5, &[2 * LIMIT as usize], 0),
            part(11, 5, 5, &[], 11),
        ];
        assert_eq!(join(&lone).len(), 1, "a commit index adds no entries");
    }

    /// A rejection rewinds Raft to a probe of the missing predecessor. Appends
    /// generated for the old optimistic position cannot repair that gap.
    #[tokio::test]
    async fn a_probe_supersedes_queued_speculative_appends() {
        let (_directory, handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        let matched = transport.driver.last_log_index();
        handle
            .step(from_peer(
                MessageType::MsgAppendResponse,
                matched,
                handle.term(),
            ))
            .await
            .unwrap();
        drive(&mut transport).await;
        assert_eq!(transport.driver.peer_progress(2).unwrap().matched, matched);

        // Build a real Raft backlog for a peer currently served serially.
        for i in 0..8 {
            handle
                .propose_ec(crate::raft::Command::SetMetadata {
                    key: format!("/rewind/{i}"),
                    value: vec![1; 32 * 1024],
                })
                .await
                .unwrap();
            drive(&mut transport).await;
        }
        let pending = queued(&transport);
        assert!(
            pending.len() >= 2,
            "speculative appends waiting for the wire: {pending:?}"
        );

        let mut rejection = from_peer(
            MessageType::MsgAppendResponse,
            pending.last().unwrap().index,
            handle.term(),
        );
        rejection.reject = true;
        rejection.reject_hint = matched;
        handle.step(rejection).await.unwrap();
        let generated = drive(&mut transport).await;
        assert!(generated
            .iter()
            .any(|message| message.get_msg_type() == MessageType::MsgAppend
                && message.index == matched));
        assert!(
            queued(&transport)
                .iter()
                .all(|payload| payload.index == matched),
            "Raft's replacement probe must precede superseded appends: {:?}",
            queued(&transport)
        );
    }

    /// raft-rs generates a backlog once for a peer fed one append at a time:
    /// the peer stays in `Replicate`, the appends wait in the transport in
    /// log order, and each acknowledgement generates nothing over again.
    #[tokio::test]
    async fn a_backlog_is_generated_once_for_a_peer_fed_one_append_at_a_time() {
        use crate::raft::{Command, ReplicationState};
        const ENTRIES: usize = 60;

        let (_directory, handle, mut transport, _silent) = leader_with_a_silent_peer().await;
        let appends_to_peer = |messages: &[Message]| {
            messages
                .iter()
                .filter(|m| m.to == 2 && m.get_msg_type() == MessageType::MsgAppend)
                .count()
        };
        let peer_state = |handle: &ZoneConsensus<FullStateMachine>| {
            handle
                .replication()
                .peers
                .into_iter()
                .find(|peer| peer.node_id == 2)
                .expect("peer progress")
        };

        // The peer answers a heartbeat, takes the probe and acknowledges the
        // whole log: it is in `Replicate`, caught up.
        let term = handle.term();
        handle
            .step(from_peer(MessageType::MsgHeartbeatResponse, 0, term))
            .await
            .unwrap();
        drive(&mut transport).await;
        let probe = in_flight(&transport);
        assert_eq!(probe.len(), 1, "one probing append");
        transport.apply_send_report(
            SendReport {
                peer_id: 2,
                payload: probe[0],
                outcome: Some(Ok(None)),
            },
            Instant::now(),
        );
        let last = transport.driver.last_log_index();
        handle
            .step(from_peer(MessageType::MsgAppendResponse, last, term))
            .await
            .unwrap();
        drive(&mut transport).await;
        assert_eq!(peer_state(&handle).state, ReplicationState::Replicate);

        // An append to it failed at some point: it is fed one at a time.
        assert!(pipelined(&transport), "seen caught up");
        transport.appends.get_mut(&2).unwrap().pipelined = false;

        // The leader writes a backlog; raft-rs generates its appends.
        let mut generated = 0;
        for i in 0..ENTRIES {
            handle
                .propose_ec(Command::SetMetadata {
                    key: format!("/backlog/{i}"),
                    value: vec![7; 30 * 1024],
                })
                .await
                .unwrap();
            generated += appends_to_peer(&drive(&mut transport).await);
        }
        let slices = in_flight(&transport).len() + queued(&transport).len();
        assert_eq!(in_flight(&transport).len(), 1);
        assert!(slices >= ENTRIES / 2, "the backlog is {slices} appends");

        // The peer takes each append as it arrives and acknowledges it.
        let mut sent = Vec::new();
        while let Some(crossing) = in_flight(&transport).first().copied() {
            assert!(sent.len() < 4 * ENTRIES, "the backlog does not end");
            sent.push(crossing);
            transport.apply_send_report(
                SendReport {
                    peer_id: 2,
                    payload: crossing,
                    outcome: Some(Ok(None)),
                },
                Instant::now(),
            );
            handle
                .step(from_peer(
                    MessageType::MsgAppendResponse,
                    crossing.reaches(),
                    term,
                ))
                .await
                .unwrap();
            generated += appends_to_peer(&drive(&mut transport).await);
            assert_eq!(
                peer_state(&handle).state,
                ReplicationState::Replicate,
                "raft-rs is told nothing about the wait"
            );
        }
        assert!(
            sent.windows(2)
                .all(|pair| pair[0].reaches() <= pair[1].reaches()),
            "appends cross in log order: {sent:?}"
        );
        assert_eq!(
            peer_state(&handle).matched,
            transport.driver.last_log_index()
        );
        assert!(pipelined(&transport), "the peer holds the whole log");
        // Once each, give or take an append without entries, and two to a
        // call: generating the remainder again after every acknowledgement
        // would be hundreds.
        assert!(
            generated <= slices + 4 && sent.len() <= slices / 2 + 4,
            "raft-rs generated {generated} appends and {} were sent for a backlog of {slices}",
            sent.len()
        );
    }

    #[test]
    fn compact_floor_holds_for_never_acked_peer_within_retention() {
        // A peer at acked_seq==0 (never acked) must pin the floor at 0 so its
        // still-needed entries are not compacted away — the silent-loss bug.
        assert_eq!(ec_compact_floor([0u64, 5].into_iter(), 6, 10_000), 0);
        // Even with only a never-acked peer.
        assert_eq!(ec_compact_floor([0u64].into_iter(), 100, 10_000), 0);
    }

    #[test]
    fn compact_floor_advances_to_min_acked_when_all_caught_up() {
        // All peers acked past the retention floor → compact up to the min ack
        // (keep what the laggard among them still needs).
        assert_eq!(
            ec_compact_floor([1000u64, 1005].into_iter(), 1006, 10_000),
            1000
        );
    }

    #[test]
    fn compact_floor_bounds_wal_past_retention_sacrificing_laggard() {
        // A wedged peer (acked 0) past the retention window no longer pins the
        // WAL: the floor rises to max_seq - retention (it will be flagged
        // needs_snapshot by the drain).
        assert_eq!(
            ec_compact_floor([0u64, 14_000].into_iter(), 15_000, 10_000),
            5_000
        );
    }

    #[test]
    fn compact_floor_bounds_wal_with_no_peers() {
        // No peers: still bound the WAL to retention (entries are applied
        // locally; the WAL is only the replication buffer).
        assert_eq!(ec_compact_floor(std::iter::empty(), 500, 10_000), 0);
        assert_eq!(ec_compact_floor(std::iter::empty(), 15_000, 10_000), 5_000);
    }

    fn mk_peer_state(acked_seq: u64) -> PeerReplicationState {
        PeerReplicationState {
            acked_seq,
            backoff: EC_BACKOFF_BASE,
            next_attempt: Instant::now(),
            needs_snapshot: false,
            in_flight: false,
        }
    }

    #[test]
    fn test_compute_ec_watermark_3_voters() {
        // 3 voters: self (1) + voter peers 2, 3. Need 1 peer ack for majority.
        let mut peer_state = HashMap::new();
        peer_state.insert(2, mk_peer_state(5));
        peer_state.insert(3, mk_peer_state(3));

        let voter_ids = vec![1, 2, 3];

        // total_voters = 3, needed_peer_acks = 3/2 = 1
        // sorted acks desc: [5, 3], take index 0 = 5
        let wm = compute_ec_watermark(&peer_state, &voter_ids, 1);
        assert_eq!(wm, Some(5));
    }

    #[test]
    fn test_compute_ec_watermark_5_voters() {
        // 5 voters: self (1) + voter peers 2..5. Need 2 peer acks.
        let mut peer_state = HashMap::new();
        for (id, ack) in [(2, 10), (3, 8), (4, 5), (5, 3)] {
            peer_state.insert(id, mk_peer_state(ack));
        }
        let voter_ids = vec![1, 2, 3, 4, 5];

        // total_voters = 5, needed = 5/2 = 2
        // sorted acks desc: [10, 8, 5, 3], take index 1 = 8
        let wm = compute_ec_watermark(&peer_state, &voter_ids, 1);
        assert_eq!(wm, Some(8));
    }

    #[test]
    fn test_compute_ec_watermark_no_acks() {
        let peer_state = HashMap::new();
        let voter_ids = vec![1, 2, 3];

        // No acks yet — should return None
        let wm = compute_ec_watermark(&peer_state, &voter_ids, 1);
        assert_eq!(wm, None);
    }

    #[test]
    fn test_compute_ec_watermark_single_voter() {
        let peer_state = HashMap::new();
        let voter_ids = vec![1];

        // Single voter: needed = 0, returns None (caller advances unilaterally)
        let wm = compute_ec_watermark(&peer_state, &voter_ids, 1);
        assert_eq!(wm, None);
    }

    #[test]
    fn test_compute_ec_watermark_ignores_learner_acks() {
        // 1V+1L topology — bug nexi-lab/nexus-vfs#64:
        // self (1) is the only voter; peer 2 is a learner sitting at acked=0
        // in backoff. Before the fix, total_voters was derived from
        // peer_snapshot.len()+1=2 and the function required a learner ack
        // for quorum; the watermark could never advance. After the fix,
        // voter_ids contains only [1] so the function returns None and
        // the caller advances the watermark unilaterally.
        let mut peer_state = HashMap::new();
        peer_state.insert(2, mk_peer_state(0)); // learner, never acked
        let voter_ids = vec![1]; // only self

        let wm = compute_ec_watermark(&peer_state, &voter_ids, 1);
        assert_eq!(wm, None);
    }

    #[test]
    fn test_compute_ec_watermark_skips_learner_in_2v1l() {
        // 2V+1L: voters {1=self, 2}, learner {3}. needed_peer_acks = 1.
        // Voter peer 2 has acked seq=5; learner 3 has acked seq=99.
        // The learner's ack must NOT advance the watermark past the
        // voter peer's ack.
        let mut peer_state = HashMap::new();
        peer_state.insert(2, mk_peer_state(5)); // voter
        peer_state.insert(3, mk_peer_state(99)); // learner — must be ignored
        let voter_ids = vec![1, 2];

        let wm = compute_ec_watermark(&peer_state, &voter_ids, 1);
        assert_eq!(wm, Some(5));
    }

    #[test]
    fn test_backoff_cap_is_test_budget_safe() {
        // Regression pin for the original test-timing race that
        // surfaced in PR #61: with EC_BACKOFF_CAP == 60s and a 60s
        // wait-budget on the caller side, a single transient send
        // failure looked like a permanent stall.  10s gives us a
        // comfortable margin under realistic test budgets while still
        // compressing the retry rate for genuinely unreachable peers.
        assert!(
            EC_BACKOFF_CAP <= Duration::from_secs(10),
            "EC_BACKOFF_CAP must stay <= 10s so test budgets clear it; \
             see nexi-lab/nexus-vfs#64"
        );
    }

    #[test]
    fn test_peer_replication_state_backoff() {
        let mut state = PeerReplicationState::new();
        assert_eq!(state.backoff, EC_BACKOFF_BASE);

        state.increase_backoff();
        assert_eq!(state.backoff, EC_BACKOFF_BASE * 2);

        state.increase_backoff();
        assert_eq!(state.backoff, EC_BACKOFF_BASE * 4);

        // Reset
        state.reset_backoff();
        assert_eq!(state.backoff, EC_BACKOFF_BASE);

        // Test cap
        for _ in 0..20 {
            state.increase_backoff();
        }
        assert_eq!(state.backoff, EC_BACKOFF_CAP);
    }

    #[test]
    fn test_peer_send_timeout_constant() {
        // Verify timeout is reasonable
        assert!(RAFT_SEND_TIMEOUT.as_secs() >= 1);
        assert!(RAFT_SEND_TIMEOUT.as_secs() <= 30);
    }
}

#[cfg(test)]
mod quorum_health_tests {
    use super::{QuorumHealth, VOTER_RECOVERED_AFTER, VOTER_UNREACHABLE_WARN_AFTER};
    use std::time::{Duration, Instant};

    /// Drive `QuorumHealth` the way the transport loop does — a dead voter
    /// generates a send failure every second — and count total WARNs emitted
    /// over `secs`. Synthetic `now` values, so no real sleeps.
    fn run(voters: &[u64], failing_peer: u64, is_leader: bool, secs: u64) -> usize {
        let t0 = Instant::now();
        let mut qh = QuorumHealth::default();
        let mut warns = 0;
        for s in 0..=secs {
            let now = t0 + Duration::from_secs(s);
            qh.note_failure(failing_peer, now);
            warns += qh.newly_at_risk(voters, is_leader, now).len();
        }
        warns
    }

    #[test]
    fn warns_once_when_a_dead_voter_blocks_quorum() {
        // 2-voter zone, peer 2 dead → reachable {1} < quorum 2 → exactly ONE
        // WARN once it has been failing past the threshold (not per tick).
        assert_eq!(run(&[1, 2], 2, true, 8), 1);
    }

    #[test]
    fn silent_below_the_threshold() {
        let secs = VOTER_UNREACHABLE_WARN_AFTER.as_secs().saturating_sub(1);
        assert_eq!(run(&[1, 2], 2, true, secs), 0);
    }

    #[test]
    fn silent_when_quorum_still_holds() {
        // 3-voter zone, one dead → reachable {1,2} == quorum 2 → not a deadlock.
        assert_eq!(run(&[1, 2, 3], 3, true, 8), 0);
    }

    #[test]
    fn silent_on_a_follower() {
        assert_eq!(run(&[1, 2], 2, false, 8), 0);
    }

    #[test]
    fn re_arms_after_recovery() {
        let t0 = Instant::now();
        let mut qh = QuorumHealth::default();
        let voters = [1u64, 2u64];
        let mut warns = 0;
        for s in 0..=6 {
            let now = t0 + Duration::from_secs(s);
            qh.note_failure(2, now);
            warns += qh.newly_at_risk(&voters, true, now).len();
        }
        assert_eq!(warns, 1, "episode 1: one WARN");
        // No failures for > RECOVERED_AFTER → episode state GC'd (voter recovered).
        let recovered_at =
            t0 + Duration::from_secs(6) + VOTER_RECOVERED_AFTER + Duration::from_secs(1);
        assert!(qh.newly_at_risk(&voters, true, recovered_at).is_empty());
        // A fresh failure episode re-arms a new WARN.
        let t1 = recovered_at + Duration::from_secs(1);
        let mut warns2 = 0;
        for s in 0..=6 {
            let now = t1 + Duration::from_secs(s);
            qh.note_failure(2, now);
            warns2 += qh.newly_at_risk(&voters, true, now).len();
        }
        assert_eq!(warns2, 1, "a new episode after recovery re-arms the WARN");
    }
}
