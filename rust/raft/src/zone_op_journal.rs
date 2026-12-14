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
//! * Two writers can therefore overlap only in the crash-recovery corner
//!   (the original executor alive but stuck past the grace). The
//!   transition's read-judge-write re-reads before its unconditional
//!   `put`, so a late writer abandons rather than overwriting a record
//!   that went terminal mid-write; the residual window is the
//!   microseconds between that re-read and the `put`.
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
}

impl JournalRecord {
    pub(crate) fn matches(&self, id: &str, kind: &str, zone: &str, hash: u64) -> bool {
        self.operation_id == id
            && self.kind == kind
            && self.zone_id == zone
            && self.request_hash == hash
    }
}

/// What `begin` found for an `operation_id`.
pub enum BeginOutcome {
    /// No prior record — this caller is the single executor. A PENDING
    /// record is durably in place; proceed with the mutation.
    Begin,
    /// The operation ID already has a record. `begin` verifies its request
    /// identity. Callers of `claim` must verify it before using the record.
    AlreadyInProgress(JournalRecord),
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
        let outcome = self.claim(operation_id, request_hash, kind, zone_id)?;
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
    ) -> Result<BeginOutcome, JournalError> {
        let pending = JournalRecord {
            operation_id: operation_id.to_string(),
            request_hash,
            kind: kind.to_string(),
            zone_id: zone_id.to_string(),
            status: STATUS_PENDING.to_string(),
            receipt: None,
            error: None,
            updated_at_ms: now_ms(),
        };
        let bytes = serde_json::to_vec(&pending)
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
        Ok(BeginOutcome::AlreadyInProgress(existing))
    }

    /// Mark COMPLETED with the receipt (read-judge-write: only overwrites a
    /// record still PENDING — a stale concurrent writer cannot regress a
    /// finished record).
    pub fn complete(&self, operation_id: &str, receipt: &[u8]) -> Result<(), String> {
        self.transition(operation_id, "complete", |mut rec| {
            rec.status = STATUS_COMPLETED.to_string();
            rec.receipt = Some(receipt.to_vec());
            rec.error = None;
            rec.updated_at_ms = now_ms();
            rec
        })
    }

    /// Mark REJECTED with the refusal reason (same one-way guard).
    pub fn reject(&self, operation_id: &str, error: &str) -> Result<(), String> {
        self.transition(operation_id, "reject", |mut rec| {
            rec.status = STATUS_REJECTED.to_string();
            rec.error = Some(error.to_string());
            rec.updated_at_ms = now_ms();
            rec
        })
    }

    /// Re-stamp a PENDING record's `updated_at_ms` (no other field changes).
    /// Called by a takeover executor: the grace window restarts from the
    /// takeover point, so a later retryer cannot immediately take over the
    /// taker-over. No-op on a record that is terminal or absent.
    pub(crate) fn refresh(&self, operation_id: &str) -> Result<(), String> {
        self.transition(operation_id, "refresh", |mut rec| {
            rec.updated_at_ms = now_ms();
            rec
        })
    }

    /// Take over the records of the journal this node kept before this one,
    /// returning how many records changed here. An operation both journals
    /// hold keeps this journal's record, except that a pending record takes
    /// a completion the earlier journal recorded for the same request.
    ///
    /// A refusal is not taken. The earlier journal may have recorded it for
    /// an attempt that could not see this journal's pending operation, whose
    /// effect may already be in place; this journal settles that operation
    /// from its own evidence.
    pub(crate) fn adopt(&self, earlier: &ZoneOpJournal) -> Result<usize, String> {
        let adoption = self.store.adopt_missing(&earlier.store)?;
        let mut adopted = adoption.copied;
        for record in adoption.divergent {
            let (Ok(theirs), Ok(ours)) = (
                serde_json::from_slice::<JournalRecord>(&record.source),
                serde_json::from_slice::<JournalRecord>(&record.kept),
            ) else {
                tracing::error!(
                    operation_id = %record.key,
                    "a journal record of this operation cannot be decoded; this journal's \
                     record stands"
                );
                continue;
            };
            if !ours.matches(
                &theirs.operation_id,
                &theirs.kind,
                &theirs.zone_id,
                theirs.request_hash,
            ) {
                tracing::error!(
                    operation_id = %record.key,
                    "the earlier journal holds a different request under this operation ID; \
                     this journal's record stands and a retry of the earlier request is refused"
                );
            } else if ours.status == STATUS_PENDING && theirs.status == STATUS_COMPLETED {
                // Pending is a safe state and every start tries again, so a
                // completion that cannot be recorded now does not stop the node.
                match self.transition(&record.key, "adopt", |_| theirs) {
                    Ok(()) => adopted += 1,
                    Err(error) => tracing::warn!(
                        operation_id = %record.key,
                        %error,
                        "the earlier journal's completion was not recorded; the operation \
                         stays pending"
                    ),
                }
            }
        }
        Ok(adopted)
    }

    /// Read local state after this node's own writes are visible.
    pub fn get(&self, operation_id: &str) -> Result<Option<JournalRecord>, String> {
        Self::decode(operation_id, self.store.get(operation_id)?)
    }

    /// Resolve a recovery lookup at a quorum-confirmed read point.
    pub(crate) fn lookup(&self, operation_id: &str) -> Result<Option<JournalRecord>, String> {
        let key = operation_id.to_owned();
        let value = self.store.read_linearizable(move |sm| {
            sm.get_control_state(CONTROL_NS_ZONE_OPS, &key)
                .map_err(|e| e.to_string())
        })??;
        Self::decode(operation_id, value)
    }

    fn decode(operation_id: &str, value: Option<Vec<u8>>) -> Result<Option<JournalRecord>, String> {
        value
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|e| format!("journal decode '{operation_id}': {e}"))
            })
            .transpose()
    }

    /// Shared read-judge-write for the PENDING → terminal transition. A
    /// record already terminal (or absent) is left untouched. This is NOT
    /// a cross-writer CAS — the store's `put` is an unconditional upsert,
    /// so a writer that judged PENDING can still land after a concurrent
    /// terminal write; the pre-put re-read below narrows that overwrite
    /// window to the microseconds between the re-read and the `put` (the
    /// single-executor design plus the takeover grace make a genuine
    /// two-writer overlap a crash-recovery corner — see the module doc).
    fn transition(
        &self,
        operation_id: &str,
        intent: &str,
        f: impl FnOnce(JournalRecord) -> JournalRecord,
    ) -> Result<(), String> {
        let Some(current) = self.get(operation_id)? else {
            return Err(format!(
                "journal record '{operation_id}' vanished before transition"
            ));
        };
        if current.status != STATUS_PENDING {
            // Lost the race to a terminal state (or replayed an old call) —
            // the durable record already says something at least as final.
            tracing::warn!(
                operation_id,
                status = %current.status,
                "journal transition '{intent}' skipped: record already terminal"
            );
            return Ok(());
        }
        let next = f(current);
        // Pre-put re-read: write only while the record is STILL pending, so
        // a writer that judged PENDING earlier cannot overwrite a terminal
        // state that landed mid-write (nor can a takeover `refresh` revert
        // one).
        let Some(reread) = self.get(operation_id)? else {
            return Err(format!(
                "journal record '{operation_id}' vanished before transition"
            ));
        };
        if reread.status != STATUS_PENDING {
            tracing::warn!(
                operation_id,
                status = %reread.status,
                "journal transition '{intent}' abandoned: record went terminal mid-write"
            );
            return Ok(());
        }
        let bytes = serde_json::to_vec(&next).map_err(|e| format!("journal encode: {e}"))?;
        self.store.put(operation_id, &bytes)
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
