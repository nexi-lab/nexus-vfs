//! Error types for Raft consensus module.

use thiserror::Error;

/// Raft-specific errors.
#[derive(Debug, Error)]
pub enum RaftError {
    /// Storage operation failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// Raft protocol error.
    #[error("raft error: {0}")]
    Raft(String),

    /// Node is not the leader.
    ///
    /// `leader_hint` carries the operator-form address (`host:port`) of
    /// the known leader when the local peer map routes to it.  It is
    /// intentionally NOT the raw u64 node_id: operators and peer AIs
    /// reading the resulting Display line commonly mistake a bare
    /// node_id (locally derived from `hostname_to_node_id(hostname)`)
    /// for an authoritative transport-resolved identifier — the two
    /// concepts share zero state.  Callers that already have the
    /// address in hand should pass `Some(addr.to_operator_str())`;
    /// callers where the leader is unknown (no election yet, or
    /// leader address not learned) MUST pass `None`.
    #[error("not leader, leader hint: {leader_hint:?}")]
    NotLeader {
        /// Operator-form (`host:port`) address of the known leader, or
        /// `None` if unknown.  See variant docstring for rationale.
        leader_hint: Option<String>,
    },

    /// Proposal was dropped (e.g., leader changed).
    #[error("proposal dropped")]
    ProposalDropped,

    /// A committed entry in another term proves this proposed entry was overwritten.
    #[error("proposal at index {index} in term {proposed_term} superseded by committed term {committed_term}")]
    ProposalSuperseded {
        index: u64,
        proposed_term: u64,
        committed_term: u64,
    },

    /// The owning actor refused admission before submitting anything to Raft.
    #[error("proposal refused before submission: {0}")]
    ProposalRejected(String),

    /// A remote proposal failed without a definite pre-submission refusal.
    #[error("proposal outcome unknown: {0}")]
    ProposalOutcomeUnknown(String),

    /// A quorum-backed read could not obtain a confirmed view within its deadline.
    #[error("read barrier timed out")]
    ReadBarrierTimeout,

    /// Proposal timed out waiting for consensus.
    #[error("proposal timed out after {0} seconds")]
    Timeout(u64),

    /// Configuration error.
    #[error("config error: {0}")]
    Config(String),

    /// Another process holds the configured listener address.
    #[error("listener address already in use: {0}")]
    ListenerAddressInUse(String),

    /// Serialization/deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Node not initialized.
    #[error("node not initialized")]
    NotInitialized,

    /// Invalid state transition.
    #[error("invalid state: {0}")]
    InvalidState(String),

    /// The selected storage or membership policy cannot provide an operation.
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(&'static str),

    /// The store is in the format the previous release reads, and its node
    /// was not allowed to take it out of that format.
    #[error(
        "storage upgrade not allowed: the previous release could no longer open this store \
         (pass --allow-storage-upgrade to permit it)"
    )]
    StorageUpgradeNotAllowed,

    /// The actor channel was closed (driver dropped).
    #[error("raft actor channel closed")]
    ChannelClosed,

    /// The actor channel is full — backpressure.
    #[error("raft actor channel full (capacity {0}), driver overloaded")]
    ChannelFull(usize),

    /// A request failed after its connection was established. It may have been
    /// delivered, so a proposal that fails this way has an unknown outcome. A
    /// connection that could not be established at all is [`Self::NotSubmitted`].
    #[error("transport error: {0}")]
    Transport(String),

    /// No connection to `endpoint` could be established, so the request never
    /// left this node: nothing was submitted, and nothing can have been applied.
    /// A retry is safe.
    ///
    /// Only a failed explicit connect is this, because an explicit connect sends
    /// no request. A failure on a channel that was already established stays
    /// [`Self::Transport`], even one that looks like an unreachable peer.
    #[error("could not connect to {endpoint}, so nothing was sent: {reason}")]
    NotSubmitted { endpoint: String, reason: String },

    /// The proposal COMMITTED — the leader applied it and answered with
    /// `result` — but this replica had applied only through `applied` when the
    /// deadline passed, so a read here would not observe it yet. `index`
    /// covers the command's entry; `None` when it could not be learned in
    /// time. The write is not undone: re-issuing it applies it twice.
    #[error(
        "committed{}, but this node has applied only through {applied}{}; the write is not \
         yet visible here",
        through_index(.index),
        replica_lag(.index, *.applied)
    )]
    CommittedNotVisible {
        index: Option<u64>,
        applied: u64,
        result: Box<super::CommandResult>,
    },

    /// A read on this replica must observe the writes this node submitted,
    /// which committed through `required`; the replica had applied only
    /// through `applied` within the read's budget.
    #[error(
        "this node's writes committed through index {required}, but it has applied only \
         through {applied} (replica lag {lag}); a read here would be stale",
        lag = .required.saturating_sub(*.applied)
    )]
    ReplicaBehind { required: u64, applied: u64 },

    /// The proposal's log entry would exceed the bound every append must fit
    /// (`message_bound::MAX_ENTRY_BYTES`); nothing was submitted. Data this
    /// large could never be replicated to any peer.
    #[error(
        "proposal of {bytes} bytes exceeds the {limit}-byte raft entry bound; nothing was submitted"
    )]
    EntryTooLarge { bytes: usize, limit: usize },

    /// A zone's on-disk store is held by another process — the payload is the store
    /// path. Mirrors [`crate::transport::TransportError::DataDirLocked`] so the fact
    /// survives the hop into this vocabulary; see that variant for why it is typed.
    #[error("data dir already open by another process: {0}")]
    DataDirLocked(String),
}

fn through_index(index: &Option<u64>) -> String {
    index.map_or_else(String::new, |index| format!(" through index {index}"))
}

fn replica_lag(index: &Option<u64>, applied: u64) -> String {
    index.map_or_else(String::new, |index| {
        format!(" (replica lag {})", index.saturating_sub(applied))
    })
}

impl RaftError {
    /// Report a driver refusal established before the proposal entered the log.
    #[cfg(feature = "consensus")]
    pub(crate) fn before_storage_submission(self) -> Self {
        match self {
            Self::NotLeader { .. } | Self::ProposalRejected(_) => self,
            error => Self::ProposalRejected(error.to_string()),
        }
    }

    /// Preserve storage admission failures across eager, lazy and join opens.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn zone_open(
        error: crate::transport::TransportError,
        context: impl std::fmt::Display,
    ) -> Self {
        match error {
            crate::transport::TransportError::DataDirLocked(path) => Self::DataDirLocked(path),
            other => Self::Raft(format!("{context}: {other}")),
        }
    }

    /// Whether a failed proposal may nonetheless have been committed.
    ///
    /// Raft gives a client three outcomes, not two, and the third is the one that
    /// gets lost: a request that was SENT and whose response never arrived has an
    /// UNKNOWN outcome — the leader may have appended and committed it before the
    /// connection broke or the deadline passed. Treating that as "it did not happen"
    /// is how a retry duplicates a write, and treating it as success is worse.
    ///
    /// `NotLeader` is the opposite and is precise: a node that answers "I am not the
    /// leader" has applied nothing, so a caller may retry elsewhere freely. Conflating
    /// the two is what #342 observed from outside — a write reported as "not leader,
    /// leader hint: None" whose value was readable immediately afterwards, because the
    /// forward had reached the leader and only the reply was lost.
    ///
    /// `NotSubmitted` is precise in the same direction without anyone answering: the
    /// connection was never established, so the request did not leave this node.
    ///
    /// A caller that cannot tolerate a duplicate must READ BACK before retrying when
    /// this is true. One that is idempotent can simply retry.
    #[must_use]
    pub fn proposal_outcome_unknown(&self) -> bool {
        match self {
            // Sent, no answer: the leader may have committed it.
            Self::Transport(_) | Self::Timeout(_) | Self::ProposalOutcomeUnknown(_) => true,
            // raft-rs discards a proposal on a leadership change, and whether the
            // previous leader had already replicated it is not knowable from here.
            Self::ProposalDropped => true,
            // Never sent: no connection was established, so no node received it.
            Self::NotSubmitted { .. } => false,
            // Answered, and the answer was "not me" or an explicit rejection: nothing
            // was applied by anyone on this path.
            Self::NotLeader { .. }
            | Self::ProposalRejected(_)
            | Self::ProposalSuperseded { .. }
            | Self::EntryTooLarge { .. } => false,
            // Answered, and the answer was "committed": the outcome is known.
            Self::CommittedNotVisible { .. } => false,
            // Local faults that never reached consensus.
            Self::Storage(_) | Self::Serialization(_) | Self::Config(_) => false,
            // Everything else is a definite answer from the raft layer.
            _ => false,
        }
    }

    /// Whether the request met a zone without a leader to settle it: a read
    /// no leader confirmed, a member that does not lead, a leader that was
    /// not reached, or one that lost its term before the entry committed.
    /// Nothing was applied, and the same request can succeed under the
    /// zone's next leader.
    #[cfg(all(feature = "grpc", has_protos))]
    #[must_use]
    pub(crate) fn met_no_leader(&self) -> bool {
        matches!(
            self,
            Self::ReadBarrierTimeout
                | Self::NotLeader { .. }
                | Self::NotSubmitted { .. }
                | Self::ProposalSuperseded { .. }
        )
    }
}

impl From<crate::storage::StorageError> for RaftError {
    fn from(e: crate::storage::StorageError) -> Self {
        RaftError::Storage(e.to_string())
    }
}

impl From<bincode::Error> for RaftError {
    fn from(e: bincode::Error) -> Self {
        RaftError::Serialization(e.to_string())
    }
}

/// Result type for Raft operations.
pub type Result<T> = std::result::Result<T, RaftError>;

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    /// Regression pin: RaftError::NotLeader Display must NEVER embed a
    /// bare u64 node_id (the pre-refactor shape was `Some(<u64>)`;
    /// operator/AI diagnostic confusion documented in the peer-identity-
    /// surface audit).  A ~19-digit unbroken integer inside the Display
    /// output is the failure mode; explicit `host:port` addresses (which
    /// contain `:` and non-digit characters) pass.
    #[test]
    fn not_leader_display_never_leaks_bare_node_id() {
        // Case 1 — no hint.  Display should stringify as
        // `"not leader, leader hint: None"`.  No digits at all.
        let none = RaftError::NotLeader { leader_hint: None };
        let s = none.to_string();
        assert!(s.contains("leader hint"));
        assert!(
            !Regex::new(r"\b\d{10,}\b").unwrap().is_match(&s),
            "NotLeader-None Display leaks a long-integer node_id: {s:?}",
        );

        // Case 2 — host:port hint.  Display contains the address but no
        // raw u64.  The port itself is short (<10 digits); reject only
        // 10+-digit bare integers to catch node_id shapes without
        // false-firing on ports or short IPv4 octets.
        let with_addr = RaftError::NotLeader {
            leader_hint: Some("100.64.0.27:2126".to_string()),
        };
        let s = with_addr.to_string();
        assert!(s.contains("100.64.0.27:2126"), "hint addr missing: {s:?}");
        assert!(
            !Regex::new(r"\b\d{10,}\b").unwrap().is_match(&s),
            "NotLeader-Some Display leaks a long-integer node_id: {s:?}",
        );

        // Case 3 — belt & braces: even if a caller ATTEMPTS to jam an
        // integer-looking string in (contract violation), Display still
        // renders it inside quotes — regex above catches it and the
        // test fails, forcing the caller to route through
        // NodeAddress::to_operator_str.
        let violated = RaftError::NotLeader {
            leader_hint: Some("17903436530205787304".to_string()),
        };
        let s = violated.to_string();
        assert!(
            Regex::new(r"\b\d{10,}\b").unwrap().is_match(&s),
            "regex sanity check failed to detect embedded long integer: {s:?}",
        );
    }

    /// Source-tree regression pin: no tracing macro in this crate may
    /// introduce a field with the shape `peer = <var>_id` or
    /// `leader = <var>_id` (or any similar identity-naming field where
    /// the value is a bare u64-shaped identifier).  Under n>2 topology
    /// such fields render as `peer=17903...` in the log line, which
    /// operators and peer AIs invariably mistake for a transport-auto-
    /// resolved remote node_id — the leak class PR #110 + #111 closed.
    ///
    /// Correct shapes are `local_node_id`, `peer_node_id`, or
    /// `leader_node_id` (or a resolved `_addr` field carrying the
    /// operator-form `host:port` from [`crate::transport::NodeAddress::to_operator_str`]).
    ///
    /// The scan walks `src/` from CARGO_MANIFEST_DIR and rejects any
    /// occurrence of the retired patterns.  New patterns matching
    /// `<ambiguous-field> = <var>` where `<var>` ends in `_id` or `id`
    /// must be renamed to the disambiguated form OR added to the
    /// allowlist below with justification (e.g. `request_id` in an RPC
    /// handler is not an identity field for a peer / leader / node).
    #[test]
    fn tracing_bans_ambiguous_peer_leader_identity_fields() {
        use std::fs;
        use std::path::Path;

        // Retired patterns.  Each is a regex against a single source
        // line.  The `\b` word boundary + explicit LHS ambiguous name
        // list (peer|leader|node_id, NOT peer_node_id / local_node_id
        // / leader_node_id) rejects the retired shape while accepting
        // the corrected one.  RHS is any bare identifier ending in
        // `_id`, `.id`, or `.node_id`.  Trailing `[,)]` restricts the
        // match to tracing-macro argument position (not `let X = Y;`
        // variable bindings inside `.rs` source, whose terminator is
        // `;` — those are legitimate).
        let retired = Regex::new(
            r"\b(peer|leader|node_id)\s*=\s*[A-Za-z_][A-Za-z0-9_.]*(_id|\.id|\.node_id)\s*[,)]",
        )
        .unwrap();

        fn walk(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, files);
                } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                    files.push(path);
                }
            }
        }

        let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src_root, &mut files);
        assert!(!files.is_empty(), "no .rs files walked under {src_root:?}");

        // This test itself contains the retired patterns as string
        // literals in `retired[]`.  Skip self-scanning.
        let self_name = "error.rs";

        let mut violations: Vec<(std::path::PathBuf, usize, String)> = Vec::new();
        for f in &files {
            if f.file_name().and_then(|s| s.to_str()) == Some(self_name) {
                continue;
            }
            let Ok(content) = fs::read_to_string(f) else {
                continue;
            };
            for (lineno, line) in content.lines().enumerate() {
                // Skip commented-out lines (the retired shape may
                // survive in explanatory comments — those are not
                // logs).
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") || trimmed.starts_with("///") {
                    continue;
                }
                if let Some(m) = retired.find(line) {
                    violations.push((
                        f.clone(),
                        lineno + 1,
                        format!("[matched `{}`] {}", m.as_str(), line.trim()),
                    ));
                }
            }
        }

        assert!(
            violations.is_empty(),
            "retired ambiguous identity tracing patterns found — rename \
             to local_node_id / peer_node_id / leader_node_id (+ paired \
             _addr field when NodeAddress is in scope) per \
             `feedback_user_observable_field_naming`:\n{}",
            violations
                .iter()
                .map(|(p, n, l)| format!("  {}:{}  {}", p.display(), n, l))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::RaftError;

    #[test]
    fn a_lost_answer_leaves_the_outcome_unknown() {
        // Sent, no reply: the leader may have committed it. This is the case #342
        // observed — reported as a refusal, readable a moment later.
        assert!(RaftError::Transport("connection reset".into()).proposal_outcome_unknown());
        assert!(RaftError::Timeout(5).proposal_outcome_unknown());
        assert!(RaftError::ProposalDropped.proposal_outcome_unknown());
    }

    #[test]
    fn a_refusal_is_a_definite_no() {
        // Someone answered "not me", so nothing was applied on this path and a caller
        // may retry elsewhere without reading back first.
        assert!(!RaftError::NotLeader { leader_hint: None }.proposal_outcome_unknown());
        assert!(
            !RaftError::ProposalRejected("configuration changed".into()).proposal_outcome_unknown()
        );
        assert!(!RaftError::NotLeader {
            leader_hint: Some("10.0.0.2:2126".into())
        }
        .proposal_outcome_unknown());
    }

    #[test]
    fn a_local_fault_never_reached_consensus() {
        assert!(!RaftError::Storage("redb closed".into()).proposal_outcome_unknown());
        assert!(!RaftError::Config("bad peer".into()).proposal_outcome_unknown());
        assert!(!RaftError::Serialization("bincode".into()).proposal_outcome_unknown());
    }

    /// A connection that never came up carried no request: the outcome is known
    /// without anyone answering, and the message says both what failed and that
    /// nothing was sent.
    #[test]
    fn a_connection_that_never_came_up_sent_nothing() {
        let never_sent = RaftError::NotSubmitted {
            endpoint: "https://100.64.0.27:2126".into(),
            reason: "connect to https://100.64.0.27:2126 did not complete within 2s".into(),
        };
        assert!(!never_sent.proposal_outcome_unknown());
        let message = never_sent.to_string();
        assert!(
            message.starts_with("could not connect to https://100.64.0.27:2126"),
            "{message}"
        );
        assert!(message.contains("nothing was sent"), "{message}");
        assert!(message.contains("did not complete within 2s"), "{message}");

        // The same peer failing on an established channel is not this: the
        // request may have been delivered before the failure.
        assert!(RaftError::Transport("status: Unavailable".into()).proposal_outcome_unknown());
    }
}
