//! Zone-mutation operation journal (R8) — the idempotency substrate behind
//! the typed ZoneRuntime surface.
//!
//! A caller whose `ZoneCreate` response was lost must be able to retry or
//! query WITHOUT creating a second zone. Every typed mutation therefore
//! opens with a journal `begin`: a `put_if_absent(PENDING)` on the
//! replicated control store, which is a **log-ordered uniqueness gate** —
//! raft serializes the command, so exactly one proposer of a given
//! `operation_id` wins the insert and becomes the executor; every other
//! attempt (concurrent or a later retry) reads back the winner's record.
//!
//! The record then walks `PENDING → COMPLETED` (or `REJECTED`) via a
//! read-judge-write. `ControlStateStore` has no CAS primitive, so this
//! walk is guarded by a single-executor design plus a takeover grace:
//!
//! * The winner of `begin`'s insert is the executor; a concurrent or
//!   immediate retry replays its record instead of executing.
//! * A PENDING record whose `updated_at_ms` is older than the takeover
//!   grace (see the zone runtime, which owns the constant) may be TAKEN
//!   OVER by a retryer with the same request hash when its execution can
//!   be repeated. A published deletion decision can complete its original
//!   receipt. Unbound namespace and replica removals require reconciliation.
//!   A membership executor re-stamps the pending record on takeover.
//! * A takeover may overlap an earlier executor. Each caller replays an
//!   observed terminal record. When both observe PENDING, their unconditional
//!   proposals can still race at apply.
//!
//! Storage rides the control zone via `Command::PutControlState` — opaque
//! bytes the state machine never parses, zero new raft `Command` variants
//! (D7/D8: zone-level mutations only; journal availability = control-zone
//! availability, accepted). Values are serde-encoded [`JournalRecord`]s;
//! the embedded receipt is the prost-encoded `ZoneReceipt` wire message,
//! opaque to the journal itself.

use contracts::CONTROL_NS_ZONE_OPS;
use serde::{Deserialize, Serialize};

use crate::control_state_store::ControlStateStore;
use crate::raft::{FullStateMachine, ZoneConsensus};

/// Record status — a one-way walk. `PENDING` means the executor is
/// mid-flight or stopped before recording its outcome. Callers can query
/// the original ID with `GetZoneOperation`.
pub(crate) const STATUS_PENDING: &str = "PENDING";
pub(crate) const STATUS_COMPLETED: &str = "COMPLETED";
pub(crate) const STATUS_REJECTED: &str = "REJECTED";

/// Target address and native operation ID selected by the original control journal claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRetirement {
    pub target: [u8; 16],
    pub operation: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceMount {
    pub parent: [u8; 16],
    pub zone: String,
    pub intent: crate::raft::mount_parent::Intent,
}

pub(crate) enum OperationClaim {
    Ordinary,
    Retirement(MountRetirement),
    Namespace(NamespaceMount),
    Rejected(String),
}

/// One journal entry under `zone-ops/{operation_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalRecord {
    pub operation_id: String,
    pub request_hash: u64,
    /// create | join | mount | unmount | remove_replica | deprovision.
    pub kind: String,
    pub zone_id: String,
    /// [`STATUS_PENDING`] | [`STATUS_COMPLETED`] | [`STATUS_REJECTED`].
    pub status: String,
    /// Prost-encoded `ZoneReceipt` — present iff status == COMPLETED.
    pub receipt: Option<Vec<u8>>,
    /// Human-readable refusal reason — present iff status == REJECTED.
    pub error: Option<String>,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_retirement: Option<MountRetirement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_mount: Option<Box<NamespaceMount>>,
}

impl JournalRecord {
    pub(crate) fn matches(&self, id: &str, kind: &str, zone: &str, hash: u64) -> bool {
        self.operation_id == id
            && self.kind == kind
            && self.zone_id == zone
            && self.request_hash == hash
    }
}

#[derive(Copy, Clone)]
pub(crate) enum JournalUpdate<'a> {
    Complete(&'a [u8]),
    Reject(&'a str),
    Refresh,
}

/// What `begin` found for an `operation_id`.
pub enum BeginOutcome {
    /// This caller inserted the initial record.
    Begin,
    /// The operation ID already has a record. `begin` verifies its request
    /// identity. Callers of `claim` must verify it before using the record.
    AlreadyInProgress(Box<JournalRecord>),
}

/// Why [`ZoneOpJournal::begin`] failed. The split matters to the caller:
/// [`Self::Store`] is a transport/replication failure (retryable, surfaces
/// as INTERNAL — the claim's outcome is genuinely unknown), while
/// [`Self::Conflict`] is a semantic refusal (the id is pinned to a different
/// request — surfacing that as INTERNAL would invite blind retries against
/// a hard conflict).
pub enum JournalError {
    Store(String),
    Conflict(String),
}

/// The zone-mutation journal: a namespaced view on the control store.
pub struct ZoneOpJournal {
    store: ControlStateStore,
}

impl ZoneOpJournal {
    /// Bind to the control zone's consensus (or the local root zone on an
    /// auth-off node — D8: both are "the store", availability follows it).
    pub fn new(node: ZoneConsensus<FullStateMachine>, runtime: tokio::runtime::Handle) -> Self {
        Self {
            store: ControlStateStore::new(node, runtime, CONTROL_NS_ZONE_OPS),
        }
    }

    /// Claim `operation_id` for execution, or discover it is already
    /// claimed. Same id + same `request_hash` ⇒ replay (idempotent retry);
    /// same id + DIFFERENT hash ⇒ refusal — a reused operation id must not
    /// silently merge a different request.
    pub fn begin(
        &self,
        operation_id: &str,
        request_hash: u64,
        kind: &str,
        zone_id: &str,
    ) -> Result<BeginOutcome, JournalError> {
        let outcome = self.claim(
            operation_id,
            request_hash,
            kind,
            zone_id,
            OperationClaim::Ordinary,
        )?;
        if let BeginOutcome::AlreadyInProgress(record) = &outcome {
            if !record.matches(operation_id, kind, zone_id, request_hash) {
                return Err(JournalError::Conflict(format!(
                    "operation_id '{operation_id}' already belongs to a different request"
                )));
            }
        }
        Ok(outcome)
    }

    /// Atomically claim a new ID or return the record whose insertion won.
    /// Callers must verify the winning request before using its result.
    pub(crate) fn claim(
        &self,
        operation_id: &str,
        request_hash: u64,
        kind: &str,
        zone_id: &str,
        claim: OperationClaim,
    ) -> Result<BeginOutcome, JournalError> {
        let (retirement, namespace, refusal) = match claim {
            OperationClaim::Ordinary => (None, None, None),
            OperationClaim::Retirement(target) => (Some(target), None, None),
            OperationClaim::Namespace(owner) => (None, Some(Box::new(owner)), None),
            OperationClaim::Rejected(reason) => (None, None, Some(reason)),
        };
        let record = JournalRecord {
            operation_id: operation_id.to_string(),
            request_hash,
            kind: kind.to_string(),
            zone_id: zone_id.to_string(),
            status: if refusal.is_some() {
                STATUS_REJECTED
            } else {
                STATUS_PENDING
            }
            .into(),
            receipt: None,
            error: refusal,
            updated_at_ms: now_ms(),
            mount_retirement: retirement,
            namespace_mount: namespace,
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|e| JournalError::Store(format!("journal encode: {e}")))?;
        if self
            .store
            .put_if_absent(operation_id, &bytes)
            .map_err(JournalError::Store)?
        {
            return Ok(BeginOutcome::Begin);
        }
        let existing = self
            .get(operation_id)
            .map_err(JournalError::Store)?
            .ok_or_else(|| {
                JournalError::Store(format!(
                    "journal record '{operation_id}' vanished mid-begin"
                ))
            })?;
        Ok(BeginOutcome::AlreadyInProgress(Box::new(existing)))
    }

    /// Submit a completion or confirm that the same receipt was already recorded.
    pub fn complete(&self, operation_id: &str, receipt: &[u8]) -> Result<(), String> {
        self.record_terminal(operation_id, JournalUpdate::Complete(receipt))
    }

    /// Submit a refusal or confirm that the same reason was already recorded.
    pub fn reject(&self, operation_id: &str, error: &str) -> Result<(), String> {
        self.record_terminal(operation_id, JournalUpdate::Reject(error))
    }

    fn record_terminal(&self, operation_id: &str, update: JournalUpdate<'_>) -> Result<(), String> {
        let Some(retained) = self.transition(operation_id, update)? else {
            return Ok(());
        };
        match (retained.status.as_str(), update) {
            (STATUS_COMPLETED, JournalUpdate::Complete(bytes))
                if retained.receipt.as_deref() == Some(bytes) =>
            {
                Ok(())
            }
            (STATUS_REJECTED, JournalUpdate::Reject(reason))
                if retained.error.as_deref() == Some(reason) =>
            {
                Ok(())
            }
            _ => Err(format!(
                "operation '{operation_id}' already has a different recorded outcome ({})",
                retained.status
            )),
        }
    }

    /// Renew the takeover window or return a terminal record for replay.
    pub(crate) fn refresh(&self, operation_id: &str) -> Result<Option<JournalRecord>, String> {
        self.transition(operation_id, JournalUpdate::Refresh)
    }

    /// Read local state after this node's own writes are visible.
    pub fn get(&self, operation_id: &str) -> Result<Option<JournalRecord>, String> {
        Self::decode(operation_id, self.store.get(operation_id)?)
    }

    /// Resolve a recovery lookup at a quorum-confirmed read point.
    pub(crate) fn lookup(&self, operation_id: &str) -> Result<Option<JournalRecord>, String> {
        let key = operation_id.to_owned();
        self.store
            .read_linearizable(move |sm| Self::read_record(sm, &key))?
    }

    pub(crate) fn read_record(
        sm: &FullStateMachine,
        id: &str,
    ) -> Result<Option<JournalRecord>, String> {
        let value = sm
            .get_control_state(CONTROL_NS_ZONE_OPS, id)
            .map_err(|e| e.to_string())?;
        Self::decode(id, value)
    }

    fn decode(operation_id: &str, value: Option<Vec<u8>>) -> Result<Option<JournalRecord>, String> {
        value
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|e| format!("journal decode '{operation_id}': {e}"))
            })
            .transpose()
    }

    /// Returns the observed terminal record when the update is skipped.
    /// The two reads do not order concurrent proposals at Raft apply.
    pub(crate) fn transition(
        &self,
        operation_id: &str,
        update: JournalUpdate<'_>,
    ) -> Result<Option<JournalRecord>, String> {
        let load = || {
            self.get(operation_id)?.ok_or_else(|| {
                format!("journal record '{operation_id}' vanished before transition")
            })
        };
        let mut next = load()?;
        if next.status != STATUS_PENDING {
            return Ok(Some(next));
        }
        match update {
            JournalUpdate::Complete(bytes) => {
                next.status = STATUS_COMPLETED.to_owned();
                next.receipt = Some(bytes.to_owned());
                next.error = None;
            }
            JournalUpdate::Reject(error) => {
                next.status = STATUS_REJECTED.to_owned();
                next.error = Some(error.to_owned());
            }
            JournalUpdate::Refresh => {}
        }
        next.updated_at_ms = now_ms();
        let bytes = serde_json::to_vec(&next).map_err(|e| format!("journal encode: {e}"))?;
        let latest = load()?;
        if latest.status != STATUS_PENDING {
            return Ok(Some(latest));
        }
        self.store.put(operation_id, &bytes)?;
        Ok(None)
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
