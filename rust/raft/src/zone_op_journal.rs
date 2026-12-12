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
//! After admission, Raft applies each transition to the original control row
//! and returns the winning decision. A takeover must still observe the pending
//! timestamp that made it eligible. A retained receipt carries the original
//! prost-encoded response through replay, restart and snapshot recovery.

use contracts::CONTROL_NS_ZONE_OPS;

use crate::control_state_store::ControlStateStore;
use crate::raft::{FullStateMachine, ZoneConsensus};

pub use crate::raft::zone_operation::{JournalRecord, MountRetirement, NamespaceMount};
pub(crate) use crate::raft::zone_operation::{STATUS_COMPLETED, STATUS_PENDING, STATUS_REJECTED};

pub(crate) enum OperationClaim {
    Ordinary,
    Retirement(MountRetirement),
    Namespace(NamespaceMount),
    Rejected(String),
}

impl JournalRecord {
    pub(crate) fn matches(&self, id: &str, kind: &str, zone: &str, hash: u64) -> bool {
        self.operation_id == id
            && self.kind == kind
            && self.zone_id == zone
            && self.request_hash == hash
    }
}

pub(crate) use crate::raft::ZoneOperationChange as JournalUpdate;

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
        if !self.store.zone_operation_reader_selected() {
            // Historical terminal decisions can be replayed from the original
            // store. Only a new claim or an unfinished operation needs a writer.
            let existing = self.lookup(operation_id).map_err(JournalError::Store)?;
            if let Some(record) = existing
                .filter(|row| matches!(row.status.as_str(), STATUS_COMPLETED | STATUS_REJECTED))
            {
                return Ok(BeginOutcome::AlreadyInProgress(Box::new(record)));
            }
            self.store
                .ensure_zone_operation_reader()
                .map_err(JournalError::Store)?;
        }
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
        self.record_terminal(operation_id, JournalUpdate::Complete(receipt.to_vec()))
    }

    /// Submit a refusal or confirm that the same reason was already recorded.
    pub fn reject(&self, operation_id: &str, error: &str) -> Result<(), String> {
        self.record_terminal(operation_id, JournalUpdate::Reject(error.to_owned()))
    }

    fn record_terminal(&self, operation_id: &str, update: JournalUpdate) -> Result<(), String> {
        let Some(retained) = self.transition(operation_id, update.clone())? else {
            return Ok(());
        };
        match (retained.status.as_str(), update) {
            (STATUS_COMPLETED, JournalUpdate::Complete(bytes))
                if retained.receipt.as_deref() == Some(bytes.as_slice()) =>
            {
                Ok(())
            }
            (STATUS_REJECTED, JournalUpdate::Reject(reason))
                if retained.error.as_deref() == Some(reason.as_str()) =>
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
    pub(crate) fn refresh(&self, record: &JournalRecord) -> Result<Option<JournalRecord>, String> {
        self.transition(
            &record.operation_id,
            JournalUpdate::Refresh {
                observed_ms: record.updated_at_ms,
            },
        )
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

    /// A skipped update returns the exact record at its position in the committed log.
    pub(crate) fn transition(
        &self,
        operation_id: &str,
        change: JournalUpdate,
    ) -> Result<Option<JournalRecord>, String> {
        self.store.ensure_zone_operation_reader()?;
        match self
            .store
            .propose(crate::raft::Command::UpdateZoneOperation {
                id: operation_id.to_owned(),
                at_ms: now_ms(),
                change,
            })? {
            crate::raft::CommandResult::Success => Ok(None),
            crate::raft::CommandResult::Value(row) => Self::decode(operation_id, Some(row)),
            crate::raft::CommandResult::Error(reason) => Err(reason),
            _ => Err("unexpected zone journal transition result".into()),
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
