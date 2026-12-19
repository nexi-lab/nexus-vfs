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
//! The leader evaluates completion, refusal and takeover at a quorum read.
//! Its observed applied prefix must cover the inherited log and every earlier
//! admitted journal replacement. Each replica persists the row and its applied index.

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

/// The physical member chosen before a create or join can change local storage.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct PendingMembership {
    pub member: u64,
    request_hash: u64,
}

impl PendingMembership {
    fn addressed_hash(self) -> u64 {
        request_hash(
            b"member-operation",
            &[&self.member.to_string(), &self.request_hash.to_string()],
        )
    }
}

pub(crate) enum OperationClaim {
    Ordinary,
    Membership(u64),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_membership: Option<PendingMembership>,
}

impl JournalRecord {
    pub(crate) fn require_membership_executor(
        &self,
        caller: Option<u64>,
    ) -> crate::raft::Result<()> {
        if let Some(target) = self.pending_membership {
            if self.status != STATUS_PENDING
                || !matches!(self.kind.as_str(), "create" | "join")
                || target.member == 0
                || self.request_hash != target.addressed_hash()
                || caller.is_some_and(|member| member != target.member)
            {
                return Err(crate::raft::RaftError::ProposalRejected(
                    "invalid executor for the pending membership operation".into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn payload_hash(&self) -> u64 {
        self.pending_membership
            .map_or(self.request_hash, |target| target.request_hash)
    }

    pub(crate) fn matches(&self, id: &str, kind: &str, zone: &str, hash: u64) -> bool {
        self.operation_id == id
            && self.kind == kind
            && self.zone_id == zone
            && self.payload_hash() == hash
    }

    pub(crate) fn confirm_terminal(&self, update: JournalUpdate<'_>) -> Result<(), String> {
        match (self.status.as_str(), update) {
            (STATUS_COMPLETED, JournalUpdate::Complete(bytes))
                if self.receipt.as_deref() == Some(bytes) =>
            {
                Ok(())
            }
            (STATUS_REJECTED, JournalUpdate::Reject(reason))
                if self.error.as_deref() == Some(reason) =>
            {
                Ok(())
            }
            _ => Err(format!(
                "operation '{}' already has a different recorded outcome ({})",
                self.operation_id, self.status
            )),
        }
    }

    pub(crate) fn apply_decision(
        &mut self,
        change: JournalUpdate<'_>,
    ) -> crate::raft::Result<bool> {
        match self.status.as_str() {
            STATUS_COMPLETED | STATUS_REJECTED => return Ok(false),
            STATUS_PENDING => {}
            other => {
                return Err(crate::raft::RaftError::InvalidState(format!(
                    "unknown zone operation status '{other}'"
                )))
            }
        }
        let mut at = now_ms().max(self.updated_at_ms);
        match change {
            JournalUpdate::Claim(_) => {
                return Err(crate::raft::RaftError::InvalidState(
                    "existing operation cannot be claimed twice".into(),
                ))
            }
            JournalUpdate::Complete(receipt) => {
                self.receipt = Some(receipt.to_vec());
                self.status = STATUS_COMPLETED.into();
            }
            JournalUpdate::Reject(reason) => {
                self.error = Some(reason.into());
                self.status = STATUS_REJECTED.into();
            }
            JournalUpdate::Refresh(observed) => {
                if observed != self.updated_at_ms {
                    return Ok(false);
                }
                at = at.max(observed.checked_add(1).ok_or_else(|| {
                    crate::raft::RaftError::InvalidState(
                        "zone operation timestamp exhausted".into(),
                    )
                })?);
            }
        }
        if self.status != STATUS_PENDING {
            if let Some(target) = self.pending_membership.take() {
                self.request_hash = target.request_hash;
            }
        }
        self.updated_at_ms = at;
        Ok(true)
    }
}

#[derive(Copy, Clone)]
pub(crate) enum JournalUpdate<'a> {
    Claim(&'a [u8]),
    Complete(&'a [u8]),
    Reject(&'a str),
    Refresh(i64),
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
        let (retirement, namespace, pending_membership, refusal) = match claim {
            OperationClaim::Ordinary => (None, None, None, None),
            OperationClaim::Membership(member) => (
                None,
                None,
                Some(PendingMembership {
                    member,
                    request_hash,
                }),
                None,
            ),
            OperationClaim::Retirement(target) => (Some(target), None, None, None),
            OperationClaim::Namespace(owner) => (None, Some(Box::new(owner)), None, None),
            OperationClaim::Rejected(reason) => (None, None, None, Some(reason)),
        };
        let record = JournalRecord {
            operation_id: operation_id.to_string(),
            // Earlier executors compare this field before taking over an expired request.
            // Keep the member in the fingerprint until the physical operation is settled.
            request_hash: pending_membership
                .map_or(request_hash, PendingMembership::addressed_hash),
            pending_membership,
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
        match self
            .store
            .decide_zone_operation(operation_id, JournalUpdate::Claim(&bytes))
            .map_err(JournalError::Store)?
        {
            crate::raft::CommandResult::Success => Ok(BeginOutcome::Begin),
            crate::raft::CommandResult::Value(bytes) => {
                let record = serde_json::from_slice(&bytes).map_err(|e| {
                    JournalError::Store(format!("journal decode '{operation_id}': {e}"))
                })?;
                Ok(BeginOutcome::AlreadyInProgress(record))
            }
            crate::raft::CommandResult::Error(reason) => Err(JournalError::Store(reason)),
            _ => Err(JournalError::Store(
                "unexpected zone operation claim result".into(),
            )),
        }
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
        retained.confirm_terminal(update)
    }

    /// Renew the takeover window or return a terminal record for replay.
    pub(crate) fn refresh(&self, record: &JournalRecord) -> Result<Option<JournalRecord>, String> {
        self.transition(
            &record.operation_id,
            JournalUpdate::Refresh(record.updated_at_ms),
        )
    }

    /// Take over the records of the journal this node kept before this one,
    /// returning how many records changed here. An operation both journals
    /// hold keeps this journal's record, except that a pending record this
    /// node may settle takes a completion the earlier journal recorded for
    /// the same request.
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
                theirs.payload_hash(),
            ) {
                tracing::error!(
                    operation_id = %record.key,
                    "the earlier journal holds a different request under this operation ID; \
                     this journal's record stands and a retry of the earlier request is refused"
                );
                continue;
            }
            let (STATUS_PENDING, STATUS_COMPLETED, Some(receipt)) = (
                ours.status.as_str(),
                theirs.status.as_str(),
                &theirs.receipt,
            ) else {
                continue;
            };
            // A pending create or join is settled by the member it names. One
            // that names another member, or none, stays for that member.
            let membership = matches!(ours.kind.as_str(), "create" | "join");
            if membership
                && ours.pending_membership.map(|target| target.member) != Some(self.store.member())
            {
                continue;
            }
            // Pending is a safe state and every start tries again, so a
            // completion that cannot be recorded now does not stop the node.
            match self.transition(&record.key, JournalUpdate::Complete(receipt)) {
                Ok(None) => adopted += 1,
                Ok(Some(_)) => {}
                Err(error) => tracing::warn!(
                    operation_id = %record.key,
                    %error,
                    "the earlier journal's completion was not recorded; the operation \
                     stays pending"
                ),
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

    /// A competing decision returns the row confirmed by the leader.
    pub(crate) fn transition(
        &self,
        operation_id: &str,
        change: JournalUpdate<'_>,
    ) -> Result<Option<JournalRecord>, String> {
        match self.store.decide_zone_operation(operation_id, change)? {
            crate::raft::CommandResult::Success => Ok(None),
            crate::raft::CommandResult::Value(bytes) => Self::decode(operation_id, Some(bytes)),
            crate::raft::CommandResult::Error(reason) => Err(reason),
            _ => Err("unexpected zone operation response".into()),
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Canonical request hash (blake3, low 64 bits) over the business fields
/// of a mutation — everything EXCEPT `auth_token` and the header itself.
/// Recomputed server-side; a replayed operation id whose hash disagrees
/// with the journal is refused.
pub(crate) fn request_hash(kind: &[u8], fields: &[&str]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(kind);
    for f in fields {
        hasher.update(&f.len().to_le_bytes());
        hasher.update(f.as_bytes());
    }
    u64::from_le_bytes(
        hasher.finalize().as_bytes()[..8]
            .try_into()
            .expect("8 bytes"),
    )
}
