//! Typed Zone runtime backend (R7–R10) — the `ZoneRuntimeOps` implementor
//! behind the gRPC `ZoneRuntimeService`.
//!
//! Wraps the existing [`ZoneManager`] (create/join/mount/unmount/remove are
//! NOT re-implemented — the typed surface is an admission + receipt +
//! idempotency layer over them) plus the [`ZoneOpJournal`]. Every mutation:
//! admission-validates the zone id per use (`TenantZoneIdCreate` for create,
//! `RemoteLearned` for join), claims its `operation_id` in the journal
//! (single executor, replay-aware), executes via `ZoneManager`, then
//! READS BACK the physical facts (raft term/commit/voters, DT_MOUNT entry,
//! i_links) into a `ZoneReceipt` — no phantom success. Deprovision grows
//! its deletion-epoch leg in the zone-deletion phase; the journal +
//! remove + receipt skeleton lands here.

use std::sync::Arc;
use std::time::Duration;

use contracts::{validate_zone_id_for, ZoneIdUse};
use kernel::kernel::vfs_proto::{
    ClusterFacts, DeletionInfo, GetZoneOperationRequest, MountFacts, ZoneCreateRequest,
    ZoneDeprovisionRequest, ZoneJoinRequest, ZoneMountRequest, ZoneOperationRecord, ZoneReceipt,
    ZoneRemoveReplicaRequest, ZoneStatusRequest, ZoneStatusResponse, ZoneUnmountRequest,
};
use prost::Message;

use crate::raft::{wait_until_caught_up, RaftError};
use crate::zone_deletion_registry::ZoneDeletionRegistry;
use crate::zone_manager::{
    decode_file_metadata, mount_points_to, ZoneManager, ZonePresence, DT_MOUNT,
};
use crate::zone_op_journal::{
    BeginOutcome, JournalError, JournalRecord, JournalUpdate, ZoneOpJournal,
};

#[cfg(test)]
#[path = "zone_runtime/local_root_tests.rs"]
mod local_root_tests;

/// prost flattens the nested `ZoneStatusResponse.Presence` enum into a
/// sibling module — re-exported here so the ladder reads as one type.
use kernel::kernel::vfs_proto::zone_status_response::Presence;
use kernel::kernel::vfs_proto::{
    peer_replication::State as PeerState, PeerReplication as PeerReplicationFact,
};

/// Refusal taxonomy for the typed surface. The transport layer maps each
/// variant onto a tonic `Status` code; the journal stores the message.
#[derive(Debug)]
pub enum ZoneRuntimeError {
    /// Caller is not allowed to do this (admin gate, permission gate).
    PermissionDenied(String),
    /// Malformed request (bad zone id for the use, missing header).
    Invalid(String),
    /// The request conflicts with durable state (hash mismatch on a
    /// replayed operation id, different membership, reserved zone,
    /// deleted zone).
    Conflict(String),
    /// Another executor may still finish this operation.
    InFlight(String),
    /// The journal has an unresolved intent whose execution contract changed.
    RecoveryRequired(String),
    /// Journal lookup miss.
    NotFound(String),
    /// The cluster could not be reached to carry the mutation out (no leader
    /// admitted a join). Retryable: the intent stays PENDING.
    Unavailable(String),
    /// Execution failure underneath (raft, IO).
    Internal(String),
}

impl std::fmt::Display for ZoneRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZoneRuntimeError::PermissionDenied(m)
            | ZoneRuntimeError::Invalid(m)
            | ZoneRuntimeError::Conflict(m)
            | ZoneRuntimeError::InFlight(m)
            | ZoneRuntimeError::RecoveryRequired(m)
            | ZoneRuntimeError::NotFound(m)
            | ZoneRuntimeError::Unavailable(m)
            | ZoneRuntimeError::Internal(m) => f.write_str(m),
        }
    }
}

/// Receipt outcome strings (proto uses `string`, not enum, so the journal
/// stays opaque; these are the closed set the surface emits).
pub(crate) const OUTCOME_CREATED: &str = "CREATED";
pub(crate) const OUTCOME_ALREADY_PRESENT: &str = "ALREADY_PRESENT";
pub(crate) const OUTCOME_JOINED: &str = "JOINED";
pub(crate) const OUTCOME_MOUNTED: &str = "MOUNTED";
pub(crate) const OUTCOME_UNMOUNTED: &str = "UNMOUNTED";
pub(crate) const OUTCOME_REPLICA_REMOVED: &str = "REPLICA_REMOVED";
pub(crate) const OUTCOME_DEPROVISIONED: &str = "DEPROVISIONED";
/// How long a receipt read-back waits for the zone's apply loop to catch
/// up with its own log before snapshotting facts (same budget as the
/// coordinator's federation replay).
const CATCHUP_BUDGET: Duration = Duration::from_secs(10);

/// Membership requests can resume through their existing configuration checks.
fn can_resume_execution(kind: &str) -> bool {
    matches!(kind, "create" | "join")
}

/// Time before a pending operation can be considered for recovery by another
/// executor. Recovery of a namespace or removal operation requires evidence of its original effect.
const PENDING_TAKEOVER_GRACE_MS: i64 = 120_000;

pub struct ZoneRuntimeBackend {
    zm: Arc<ZoneManager>,
    journal: ZoneOpJournal,
    deletions: Option<Arc<ZoneDeletionRegistry>>,
    /// Operations whose execution on this node stopped without a terminal
    /// outcome, with when it stopped. Memory only: it records that no
    /// executor on this node runs them, so a same-operation retry drives one
    /// again at once instead of waiting out the takeover grace.
    stopped: parking_lot::Mutex<std::collections::HashMap<String, i64>>,
}

impl ZoneRuntimeBackend {
    pub fn new(
        zm: Arc<ZoneManager>,
        journal: ZoneOpJournal,
        deletions: Arc<ZoneDeletionRegistry>,
    ) -> Self {
        Self {
            zm,
            journal,
            deletions: Some(deletions),
            stopped: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Bind owner-local operations to the existing private root journal.
    /// Remote Node authority still controls initial data-zone admission.
    pub fn for_local_root(zm: Arc<ZoneManager>) -> Result<Self, ZoneRuntimeError> {
        if !zm.registry().owns_local_root() {
            return Err(ZoneRuntimeError::PermissionDenied(
                "owner-local operations require a private local root".into(),
            ));
        }
        let root = zm.get_zone(contracts::ROOT_ZONE_ID).ok_or_else(|| {
            ZoneRuntimeError::Unavailable("local root journal is not open".into())
        })?;
        Ok(Self {
            journal: ZoneOpJournal::new(root.consensus_node(), root.runtime_handle()),
            zm,
            deletions: None,
            stopped: parking_lot::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Whether operations are confined to this process's private root.
    pub fn is_local_root(&self) -> bool {
        self.deletions.is_none()
    }

    fn deletion_authority(&self) -> Result<&ZoneDeletionRegistry, ZoneRuntimeError> {
        self.deletions.as_deref().ok_or_else(|| {
            ZoneRuntimeError::PermissionDenied(
                "global zone lifecycle requires the control plane".into(),
            )
        })
    }

    fn local_execution(&self) -> Result<Option<parking_lot::MutexGuard<'_, ()>>, ZoneRuntimeError> {
        if self.deletions.is_some() {
            return Ok(None);
        }
        // Share ownership across backend instances for this local root,
        // including old PENDING retries. A slow worker retains ownership
        // until its actual execution returns.
        self.zm.try_local_zone_operation().map(Some).ok_or_else(|| {
            ZoneRuntimeError::Unavailable(
                "another local zone operation is executing; retain the original operation ID"
                    .into(),
            )
        })
    }

    fn check_mount_parent(&self, parent: &str) -> Result<(), ZoneRuntimeError> {
        if self.deletions.is_none() && parent != contracts::ROOT_ZONE_ID {
            return Err(ZoneRuntimeError::PermissionDenied(
                "owner-local mounts belong to the private root".into(),
            ));
        }
        Ok(())
    }

    /// R12: a deprovisioned zone stays gone — a create for a recorded-
    /// deleted zone id is refused (recreate is a later explicit work
    /// item, not a silent side effect of a stale retry).
    fn refuse_if_deleted(&self, zone_id: &str) -> Result<(), ZoneRuntimeError> {
        // Checked variant — store errors propagate, not degrade to "not
        // deleted": by the time an RPC is answered the control zone is
        // resident, so a store fault is a real failure the caller must see.
        match self.deletion_authority()?.deletion_epoch_checked(zone_id) {
            Ok(Some(epoch)) => Err(ZoneRuntimeError::Conflict(format!(
                "zone '{zone_id}' was deprovisioned (deletion epoch {epoch}); re-creating it \
                 requires an operator-supervised recovery (founder boot with --force / \
                 NEXUS_FORCE_DELETED_ZONE_RECREATE)"
            ))),
            Ok(None) => Ok(()),
            Err(e) => Err(ZoneRuntimeError::Internal(format!(
                "deletion registry unreadable for '{zone_id}': {e}"
            ))),
        }
    }

    /// Create a zone — tenant-create admission (full 3–63/charset/edge/
    /// reserved rules), single executor per operation id, physical
    /// read-back. `ZoneManager::create_zone` is itself idempotent, so an
    /// operation retried under a NEW operation id after a crash mid-flight
    /// yields ALREADY_PRESENT, not a second zone.
    pub fn zone_create(&self, req: &ZoneCreateRequest) -> Result<ZoneReceipt, ZoneRuntimeError> {
        self.deletion_authority()?;
        let header = require_header(req.mutation.as_ref())?;
        validate_zone_id_for(ZoneIdUse::TenantCreate, &req.zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("zone_id: {e}")))?;
        #[allow(deprecated)]
        let peers = &req.peers;
        if let Some(replay) =
            self.begin_membership(&header.operation_id, &req.zone_id, None, peers)?
        {
            return Ok(replay);
        }
        // Durable-deletion state changes over time (unlike the shape checks
        // above), so it is checked only AFTER the journal replay: a retried
        // operation id must answer with its original receipt even when the
        // zone has since been deprovisioned.
        // fail(), not `?`: the claim is already pinned, so the refusal must
        // write the REJECTED terminal state like every other post-claim
        // rejection — a bare Err would strand the record PENDING forever
        // (still-in-flight retries, endless takeover).
        if let Err(e) = self.refuse_if_deleted(&req.zone_id) {
            return self.fail(&header.operation_id, e, "create", &req.zone_id);
        }

        // Advisory pre-read on THIS node, taken before the create: on a
        // multi-node cluster (or under a concurrent create) the
        // CREATED/ALREADY_PRESENT wording may differ from what a peer would
        // report — the cluster-facts read-back below is the physical truth.
        let existed = self.zm.get_zone(&req.zone_id).is_some();
        if let Err(e) = self.zm.create_zone(&req.zone_id) {
            return self.fail(
                &header.operation_id,
                map_raft_err(e),
                "create",
                &req.zone_id,
            );
        }
        let outcome = if existed {
            OUTCOME_ALREADY_PRESENT
        } else {
            OUTCOME_CREATED
        };
        let mut facts = self.cluster_facts_caught_up(&req.zone_id);
        facts.has_store = facts.has_store && self.zm.hosts_zone(&req.zone_id);
        // A joiner opens its stores before the leader admits it. Only a
        // formed group can substantiate a terminal create receipt.
        if !facts.has_store
            || facts.commit_index == 0
            || (facts.voter_count == 0 && facts.witness_count == 0)
        {
            return self.fail(
                &header.operation_id,
                ZoneRuntimeError::Unavailable(format!(
                    "committed Raft membership for zone '{}' is not yet visible here",
                    req.zone_id
                )),
                "create",
                &req.zone_id,
            );
        }
        let mut receipt = base_receipt(&header.operation_id, &req.zone_id, "create", outcome);
        receipt.cluster = Some(facts);
        receipt.evidence = vec![
            "zone_id passed TenantZoneIdCreate admission".to_string(),
            format!(
                "hosts_zone={} voters={} commit_index={}",
                self.zm.hosts_zone(&req.zone_id),
                receipt.cluster.as_ref().map_or(0, |c| c.voter_count),
                receipt.cluster.as_ref().map_or(0, |c| c.commit_index),
            ),
        ];
        self.complete(&header.operation_id, &req.zone_id, receipt)
    }

    /// Join an existing zone (R9/D2): host its replica and request membership
    /// through JoinZone against the operator seeds — the same join loop as
    /// boot and the offline `join` CLI
    /// ([`crate::distributed_coordinator::join_zone_via_peers`]). JOINED means
    /// this node's applied ConfState names it as the requested learner or
    /// voter. There is NO founder fallback: a join no leader admits is
    /// UNAVAILABLE, leaves no replica no leader reached, stays PENDING, and a
    /// retry of the same operation id drives it again.
    pub fn zone_join(&self, req: &ZoneJoinRequest) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let _execution = self.local_execution()?;
        if self.deletions.is_none() && !req.learner {
            return Err(ZoneRuntimeError::PermissionDenied(
                "owner replicas join as learners".into(),
            ));
        }
        let header = require_header(req.mutation.as_ref())?;
        validate_zone_id_for(ZoneIdUse::RemoteLearned, &req.zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("zone_id: {e}")))?;
        // The RemoteLearned projection admits reserved ids (a remote peer
        // legitimately reports `root`/`__control__` existing) — but THIS
        // surface is an operator RPC, and joining a reserved zone through
        // it is never valid (boot joins them internally, not via RPC).
        if contracts::RESERVED_ZONE_IDS.contains(&req.zone_id.as_str()) {
            return Err(ZoneRuntimeError::Conflict(format!(
                "zone '{}' is reserved and cannot be joined via the zone runtime surface",
                req.zone_id
            )));
        }
        #[allow(deprecated)]
        let peers = &req.peers;
        if let Some(replay) =
            self.begin_membership(&header.operation_id, &req.zone_id, Some(req.learner), peers)?
        {
            return Ok(replay);
        }

        let advertise = self.zm.registry().self_address();
        if advertise.is_empty() {
            let refusal = ZoneRuntimeError::Conflict(
                "this node advertises no address, so a leader could not reach it as a member"
                    .to_string(),
            );
            return self.fail(&header.operation_id, refusal, "join", &req.zone_id);
        }
        let seeds =
            crate::distributed_coordinator::peers_excluding_self(&self.zm.seed_peers(), &advertise);
        if seeds.is_empty() {
            let refusal = ZoneRuntimeError::Conflict(format!(
                "no seed address to request membership of '{}' through; a join never founds \
                 the zone",
                req.zone_id
            ));
            return self.fail(&header.operation_id, refusal, "join", &req.zone_id);
        }
        let node_id = self.zm.node_id();
        if let Err(e) = crate::distributed_coordinator::join_zone_via_peers(
            &self.zm,
            &req.zone_id,
            node_id,
            &advertise,
            &seeds,
            Some(crate::distributed_coordinator::BOUNDED_JOIN_ATTEMPTS),
            req.learner,
        ) {
            let refusal = match e {
                crate::distributed_coordinator::JoinZoneError::Local(e) => map_raft_err(e),
                crate::distributed_coordinator::JoinZoneError::NotAdmitted(reason) => {
                    ZoneRuntimeError::Unavailable(reason)
                }
            };
            return self.fail(&header.operation_id, refusal, "join", &req.zone_id);
        }
        let mut facts = self.cluster_facts_caught_up(&req.zone_id);
        facts.has_store = facts.has_store && self.zm.hosts_zone(&req.zone_id);
        let role = match self.zm.get_zone(&req.zone_id) {
            Some(zone) if zone.consensus_node().voters().contains(&node_id) => "voter",
            _ => "learner",
        };
        let mut receipt = base_receipt(&header.operation_id, &req.zone_id, "join", OUTCOME_JOINED);
        receipt.cluster = Some(facts);
        receipt.evidence = vec![
            format!(
                "admitted through JoinZone; the applied ConfState names node {node_id} as a \
                 {role} (requested learner={})",
                req.learner
            ),
            format!(
                "hosts_zone={} applied_index={}",
                self.zm.hosts_zone(&req.zone_id),
                receipt.cluster.as_ref().map_or(0, |c| c.applied_index),
            ),
        ];
        self.complete(&header.operation_id, &req.zone_id, receipt)
    }

    /// Presence ladder + raft facts (R10). Reading facts never materializes
    /// a cold zone — a `HOSTED_NOT_RESIDENT` answer must not drag the zone
    /// into residency just by being asked about it.
    pub fn zone_status(
        &self,
        req: &ZoneStatusRequest,
    ) -> Result<ZoneStatusResponse, ZoneRuntimeError> {
        validate_zone_id_for(ZoneIdUse::ExistingRef, &req.zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("zone_id: {e}")))?;
        let mut resp = ZoneStatusResponse {
            zone_id: req.zone_id.clone(),
            ..Default::default()
        };
        // Deleted (R12) outranks the local ladder: a recorded replicated
        // deletion answers DELETED regardless of what local disk holds
        // (a stale replica that missed the fan-out still hosts the dir).
        // Checked variant — a store fault fails the RPC rather than
        // degrading to "not deleted" (the control zone is resident by the
        // time an RPC is answered).
        if let Some(info) = self
            .deletions
            .as_ref()
            .map(|deletions| deletions.deletion_info_checked(&req.zone_id))
            .transpose()
            .map_err(ZoneRuntimeError::Internal)?
            .flatten()
        {
            resp.presence = Presence::Deleted.into();
            resp.deletion = Some(DeletionInfo {
                deletion_epoch: info.deletion_epoch,
                deleted_at_ms: info.deleted_at_ms as i64,
            });
            return Ok(resp);
        }
        match self.zm.zone_presence(&req.zone_id) {
            ZonePresence::LocalNotFound => {
                resp.presence = Presence::LocalNotFound.into();
            }
            ZonePresence::HostedNotResident => {
                resp.presence = Presence::HostedNotResident.into();
            }
            ZonePresence::Resident => {
                resp.presence = Presence::Resident.into();
                // Only a resident runtime has live facts; a cold zone keeps
                // its facts empty rather than being materialized for them.
                resp.cluster = Some(self.cluster_facts_caught_up(&req.zone_id));
            }
        }
        Ok(resp)
    }

    /// Mount target under parent (R11 zone-level layer) + DT_MOUNT
    /// read-back into MountFacts.
    pub fn zone_mount(&self, req: &ZoneMountRequest) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let _execution = self.local_execution()?;
        self.check_mount_parent(&req.parent_zone_id)?;
        if self.deletions.is_none()
            && contracts::RESERVED_ZONE_IDS.contains(&req.target_zone_id.as_str())
        {
            return Err(ZoneRuntimeError::PermissionDenied(
                "owner-local mounts require a data zone".into(),
            ));
        }
        let header = require_header(req.mutation.as_ref())?;
        for (label, id) in [
            ("parent_zone_id", &req.parent_zone_id),
            ("target_zone_id", &req.target_zone_id),
        ] {
            validate_zone_id_for(ZoneIdUse::ExistingRef, id)
                .map_err(|e| ZoneRuntimeError::Invalid(format!("{label}: {e}")))?;
        }
        // The zone-path contract is the API-boundary admission for the one
        // path input this surface takes (the contract module's stated
        // purpose). Ahead of the journal claim and execution: a bad path is
        // refused before it can pin an operation id or reach a metastore.
        contracts::validate_zone_wire_path(&req.mount_path)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("mount_path: {e}")))?;
        let hash = request_hash(
            b"mount",
            &[&req.parent_zone_id, &req.mount_path, &req.target_zone_id],
        );

        if let Some(replay) =
            self.begin_or_replay(&header.operation_id, hash, "mount", &req.target_zone_id)?
        {
            return Ok(replay);
        }
        // Same ordering rule as zone_create: replay first, then the
        // time-varying deletion check — a mount onto a deprovisioned
        // target would outlive it and leave a dangling DT_MOUNT. The
        // judgment is the epoch comparison (`deleted_newer_than_disk`), NOT
        // `refuse_if_deleted`'s "a record exists": a `--force` re-found
        // zone keeps its deletion RECORD forever (recorded-epoch
        // semantics) while its bumped creation epoch outranks it, and
        // mounting the re-found zone is exactly the supported recovery.
        if self.zm.deleted_newer_than_disk(&req.target_zone_id) {
            // fail(), not `?`: the claim is already pinned, so the refusal
            // must write the REJECTED terminal state like every other
            // post-claim rejection — a bare Err would strand the record
            // PENDING forever (still-in-flight retries, endless takeover).
            let err = ZoneRuntimeError::Conflict(format!(
                "zone '{}' was deprovisioned (the recorded deletion outranks its \
                 replica); mounting it is refused — re-founding requires the \
                 operator-supervised recovery (founder boot with --force)",
                req.target_zone_id
            ));
            return self.fail(&header.operation_id, err, "mount", &req.target_zone_id);
        }

        if let Err(e) = self.zm.mount(
            &req.parent_zone_id,
            &req.mount_path,
            &req.target_zone_id,
            true,
        ) {
            return self.fail(
                &header.operation_id,
                map_raft_err(e),
                "mount",
                &req.target_zone_id,
            );
        }
        // Physical read-back: the parent's state machine must now hold a
        // DT_MOUNT at mount_path pointing at the target. `zm.mount` returned
        // only after THIS replica applied both of its writes (the parent's
        // DT_MOUNT and the target's i_links counter), so one read observes
        // them; a write still lagging here failed the mount above instead.
        let parent = self
            .zm
            .get_zone(&req.parent_zone_id)
            .ok_or_else(|| ZoneRuntimeError::Internal("parent zone vanished after mount".into()))?;
        let mounted_entry = parent
            .get_metadata(&req.mount_path)
            .ok()
            .flatten()
            .and_then(|bytes| decode_file_metadata(&bytes).ok())
            .filter(|meta| {
                mount_points_to(
                    meta,
                    &req.parent_zone_id,
                    &req.target_zone_id,
                    contracts::VFS_ROOT,
                )
            });
        if mounted_entry.is_none() {
            // A concurrent unmount may have replaced the committed entry.
            // Keep the original operation pending for reconciliation.
            let e = ZoneRuntimeError::Internal(format!(
                "mount read-back: no DT_MOUNT → {} at '{}' in '{}' after the mount \
                 committed; query GetZoneOperation and inspect the current declaration",
                req.target_zone_id, req.mount_path, req.parent_zone_id
            ));
            tracing::error!(zone = %req.target_zone_id, "zone runtime mount read-back: {e}");
            return Err(e);
        }
        let links = self.zm.get_links_count(&req.target_zone_id).unwrap_or(None);
        let mut receipt = base_receipt(
            &header.operation_id,
            &req.target_zone_id,
            "mount",
            OUTCOME_MOUNTED,
        );
        receipt.mount = Some(MountFacts {
            mount_path: req.mount_path.clone(),
            target_zone_id: req.target_zone_id.clone(),
            i_links_count: links.unwrap_or(0),
        });
        receipt.evidence = vec![format!(
            "DT_MOUNT entry re-read from parent '{}' at '{}' → '{}'",
            req.parent_zone_id, req.mount_path, req.target_zone_id
        )];
        self.complete(&header.operation_id, &req.target_zone_id, receipt)
    }

    /// Unmount, restoring DT_DIR; MountFacts carries the post-unmount
    /// link count of the former target.
    pub fn zone_unmount(&self, req: &ZoneUnmountRequest) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let _execution = self.local_execution()?;
        self.check_mount_parent(&req.parent_zone_id)?;
        let header = require_header(req.mutation.as_ref())?;
        validate_zone_id_for(ZoneIdUse::ExistingRef, &req.parent_zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("parent_zone_id: {e}")))?;
        // Same API-boundary admission as mount (see `zone_mount`).
        contracts::validate_zone_wire_path(&req.mount_path)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("mount_path: {e}")))?;
        let hash = request_hash(b"unmount", &[&req.parent_zone_id, &req.mount_path]);

        if let Some(replay) =
            self.begin_or_replay(&header.operation_id, hash, "unmount", &req.parent_zone_id)?
        {
            return Ok(replay);
        }

        let former_target = match self.zm.unmount(&req.parent_zone_id, &req.mount_path) {
            Ok(t) => t,
            Err(e) => {
                return self.fail(
                    &header.operation_id,
                    map_raft_err(e),
                    "unmount",
                    &req.parent_zone_id,
                )
            }
        };
        // Physical read-back (see `zone_mount`): the mount point is no longer
        // a DT_MOUNT in the parent, and the target's i_links has moved —
        // both applied here before `zm.unmount` returned.
        if former_target.is_some() {
            let parent = self.zm.get_zone(&req.parent_zone_id);
            let gone = parent.is_some_and(|parent| {
                !parent
                    .get_metadata(&req.mount_path)
                    .ok()
                    .flatten()
                    .and_then(|bytes| decode_file_metadata(&bytes).ok())
                    .is_some_and(|meta| meta.entry_type == DT_MOUNT)
            });
            if !gone {
                // A concurrent mount may have replaced the entry after this
                // unmount committed: not a refusal — no REJECTED, the record
                // stays PENDING (mirrors the mount read-back semantics).
                let e = ZoneRuntimeError::Internal(format!(
                    "unmount read-back: '{}' in '{}' is a DT_MOUNT again after the unmount \
                     committed; query GetZoneOperation and inspect the current declaration",
                    req.mount_path, req.parent_zone_id
                ));
                tracing::error!(zone = %req.parent_zone_id, "zone runtime unmount read-back: {e}");
                return Err(e);
            }
        }
        let links = former_target
            .as_deref()
            .and_then(|t| self.zm.get_links_count(t).unwrap_or(None));
        let mut receipt = base_receipt(
            &header.operation_id,
            &req.parent_zone_id,
            "unmount",
            OUTCOME_UNMOUNTED,
        );
        receipt.mount = Some(MountFacts {
            mount_path: req.mount_path.clone(),
            target_zone_id: former_target.clone().unwrap_or_default(),
            i_links_count: links.unwrap_or(0),
        });
        receipt.evidence = vec![format!(
            "mount point '{}' in '{}' restored to DT_DIR (former target: '{}')",
            req.mount_path,
            req.parent_zone_id,
            former_target.as_deref().unwrap_or("<none>")
        )];
        self.complete(&header.operation_id, &req.parent_zone_id, receipt)
    }

    /// Destroy this node's replica, preserving other members and the shared
    /// deletion state. References require an explicit forced removal.
    pub fn zone_remove_replica(
        &self,
        req: &ZoneRemoveReplicaRequest,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let _execution = self.local_execution()?;
        let header = require_header(req.mutation.as_ref())?;
        validate_zone_id_for(ZoneIdUse::ExistingRef, &req.zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("zone_id: {e}")))?;
        let hash = request_hash(
            b"remove_replica",
            &[&req.zone_id, &format!("force={}", req.force)],
        );

        if let Some(replay) =
            self.begin_or_replay(&header.operation_id, hash, "remove_replica", &req.zone_id)?
        {
            return Ok(replay);
        }

        if let Err(e) = self.zm.remove_local_replica(&req.zone_id, req.force) {
            return self.fail(
                &header.operation_id,
                map_raft_err(e),
                "remove_replica",
                &req.zone_id,
            );
        }
        let mut receipt = base_receipt(
            &header.operation_id,
            &req.zone_id,
            "remove_replica",
            OUTCOME_REPLICA_REMOVED,
        );
        receipt.evidence = vec![format!(
            "local replica destroyed (hosts_zone={} after removal)",
            self.zm.hosts_zone(&req.zone_id)
        )];
        self.complete(&header.operation_id, &req.zone_id, receipt)
    }

    /// Deprovision — the ONE entry point that writes global Deleted state
    /// (R12): journal idempotency → `mark_deleted` (epoch) → the existing
    /// `remove_zone` peer fan-out + reserved-guarded local teardown →
    /// receipt with the epoch as evidence. Replicas that miss the fan-out
    /// are suppressed at boot by the epoch-vs-creation check.
    pub fn zone_deprovision(
        &self,
        req: &ZoneDeprovisionRequest,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let deletions = self.deletion_authority()?;
        let header = require_header(req.mutation.as_ref())?;
        validate_zone_id_for(ZoneIdUse::ExistingRef, &req.zone_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("zone_id: {e}")))?;
        if contracts::RESERVED_ZONE_IDS.contains(&req.zone_id.as_str()) {
            return Err(ZoneRuntimeError::Conflict(format!(
                "zone '{}' is reserved and cannot be deprovisioned",
                req.zone_id
            )));
        }
        let hash = request_hash(b"deprovision", &[&req.zone_id]);

        if let Some(replay) =
            self.begin_or_replay(&header.operation_id, hash, "deprovision", &req.zone_id)?
        {
            return Ok(replay);
        }

        // This node must actually host the zone. The zone registry is
        // node-local, so on a non-hosting node the link-count guard below
        // would silently pass, the deletion epoch would still be written
        // globally, the fan-out would reach zero peers (get_peers reads the
        // same local registry) and the local teardown would fail — the
        // caller would get a REJECTED receipt for a deletion that in fact
        // took effect cluster-wide. Refusing here keeps the receipt and the
        // physical world consistent, and stops a deprovision of a
        // never-existed id from permanently banning it via the epoch.
        if !self.zm.hosts_zone(&req.zone_id) {
            return self.fail(
                &header.operation_id,
                ZoneRuntimeError::NotFound(format!(
                    "zone '{}' is not hosted on this node; route the deprovision to one \
                     of the zone's hosting nodes",
                    req.zone_id
                )),
                "deprovision",
                &req.zone_id,
            );
        }

        // The POSIX i_links guard remove_replica enforces (minus its force
        // escape): deprovisioning a zone that is still MOUNTED would leave
        // every parent holding a dangling DT_MOUNT. A read error fails
        // CLOSED — never destroy on an unreadable link count. The
        // LINEARIZABLE twin: this node may be a follower host whose local
        // apply lags a just-committed mount — a plain local read could miss
        // it and let the deprovision through.
        match self.zm.get_links_count_linearizable(&req.zone_id) {
            Ok(Some(count)) => {
                if count > 0 {
                    return self.fail(
                        &header.operation_id,
                        ZoneRuntimeError::Conflict(format!(
                            "zone '{}' still has {} reference(s) (i_links_count > 0); \
                             unmount all references first",
                            req.zone_id, count
                        )),
                        "deprovision",
                        &req.zone_id,
                    );
                }
            }
            Err(e) => {
                return self.fail(
                    &header.operation_id,
                    ZoneRuntimeError::Internal(format!(
                        "cannot read i_links_count for '{}': {e}; refusing to deprovision",
                        req.zone_id
                    )),
                    "deprovision",
                    &req.zone_id,
                );
            }
            // Ok(None) — the zone vanished from the local registry between
            // the hosting check above and this read (e.g. a concurrent
            // deprovision tore it down). Fail closed like an unreadable
            // count: never destroy on an unanswerable link count.
            Ok(None) => {
                return self.fail(
                    &header.operation_id,
                    ZoneRuntimeError::Internal(format!(
                        "cannot read i_links_count for '{}' (zone not registered locally \
                         anymore); refusing to deprovision",
                        req.zone_id
                    )),
                    "deprovision",
                    &req.zone_id,
                );
            }
        }

        // Record the deletion FIRST: the epoch must exist in the replicated
        // registry before any replica tears down, so a crash mid-fan-out
        // still leaves the anti-resurrection authority in place.
        let decision = match deletions.publish_deletion(&req.zone_id, Some(&header.operation_id)) {
            Ok(decision) => decision,
            Err(e) => {
                return self.fail(
                    &header.operation_id,
                    ZoneRuntimeError::Internal(format!("mark_deleted: {e}")),
                    "deprovision",
                    &req.zone_id,
                )
            }
        };
        // Fast path: tell live peers to destroy their replicas now. A peer
        // that is DOWN is expected, not an error — the epoch is the
        // authority and its stale replica self-cleans at next boot.
        self.zm.fan_out_delete_best_effort(&req.zone_id, false);
        // The registry has committed the decision. Its epoch also drives
        // teardown on replicas that missed this notification.
        if let Err(error) = self.zm.remove_local_zone(&req.zone_id) {
            tracing::warn!(zone = %req.zone_id, epoch = decision.deletion_epoch, %error,
                "zone deprovision: local teardown pending");
        }
        self.complete(
            &header.operation_id,
            &req.zone_id,
            deprovision_receipt(&header.operation_id, &req.zone_id, &decision),
        )
    }

    /// Journal lookup for a lost response (R8).
    pub fn get_zone_operation(
        &self,
        req: &GetZoneOperationRequest,
    ) -> Result<ZoneOperationRecord, ZoneRuntimeError> {
        // The read face takes the SAME shape bound the mutation face
        // enforces (require_header): the id is a control-store key, and a
        // raw arbitrary string must not reach the store from here either.
        contracts::validate_operation_id(&req.operation_id)
            .map_err(|e| ZoneRuntimeError::Invalid(format!("operation_id: {e}")))?;
        let rec = self
            .journal
            .lookup(&req.operation_id)
            .map_err(ZoneRuntimeError::Unavailable)?
            .ok_or_else(|| {
                ZoneRuntimeError::NotFound(format!(
                    "no journal record for operation_id '{}'",
                    req.operation_id
                ))
            })?;
        record_from_journal(rec)
    }

    // ── internals ─────────────────────────────────────────────────────

    /// Empty address books use the current membership contract. An explicit
    /// address book can only identify an existing request on its original terms.
    fn begin_membership(
        &self,
        operation_id: &str,
        zone_id: &str,
        learner: Option<bool>,
        peers: &[String],
    ) -> Result<Option<ZoneReceipt>, ZoneRuntimeError> {
        let kind = if learner.is_some() { "join" } else { "create" };
        let role = learner.map(|value| if value { "true" } else { "false" });
        let hash = match role {
            Some(role) => request_hash(b"join", &[zone_id, role]),
            None => request_hash(b"create", &[zone_id]),
        };
        let record = if peers.is_empty() {
            match self
                .journal
                .claim(operation_id, hash, kind, zone_id)
                .map_err(journal_error)?
            {
                BeginOutcome::Begin => return Ok(None),
                BeginOutcome::AlreadyInProgress(record)
                    if record.matches(operation_id, kind, zone_id, hash) =>
                {
                    return self.resume_operation(operation_id, zone_id, record);
                }
                BeginOutcome::AlreadyInProgress(record) => record,
            }
        } else {
            if peers
                .iter()
                .any(|peer| peer.is_empty() || peer.contains('\u{1}'))
            {
                return Err(ZoneRuntimeError::Invalid(
                    "the supplied peers cannot identify a unique historical address book".into(),
                ));
            }
            self.journal
                .lookup(operation_id)
                .map_err(ZoneRuntimeError::Unavailable)?
                .ok_or_else(|| ZoneRuntimeError::Invalid(
                    "new zone operations use node configuration; omit the request peer addresses".into(),
                ))?
        };
        let mut ordered: Vec<_> = peers.iter().map(String::as_str).collect();
        ordered.sort_unstable();
        let addresses = ordered.join("\u{1}");
        let previous_hash = match role {
            Some(role) => request_hash(b"join", &[zone_id, &addresses, role]),
            None => request_hash(b"create", &[zone_id, &addresses]),
        };
        if !record.matches(operation_id, kind, zone_id, previous_hash) {
            if !peers.is_empty() && record.matches(operation_id, kind, zone_id, hash) {
                return Err(ZoneRuntimeError::RecoveryRequired(format!(
                    "operation_id '{operation_id}' was recorded without peer addresses; query GetZoneOperation to inspect its recorded intent"
                )));
            }
            return Err(ZoneRuntimeError::Conflict(format!(
                "operation_id '{operation_id}' already recorded with a different request"
            )));
        }
        match terminal_receipt(&record)? {
            Some(receipt) => Ok(Some(receipt)),
            None => Err(ZoneRuntimeError::RecoveryRequired(format!(
                "operation_id '{operation_id}' is pending under its original membership configuration; query GetZoneOperation and reconcile with that configuration"
            ))),
        }
    }

    /// Journal `begin`, mapping the outcome: `Ok(None)` = we are the
    /// executor; `Ok(Some(receipt))` = replay answer for the caller.
    fn begin_or_replay(
        &self,
        operation_id: &str,
        hash: u64,
        kind: &str,
        zone_id: &str,
    ) -> Result<Option<ZoneReceipt>, ZoneRuntimeError> {
        match self
            .journal
            .begin(operation_id, hash, kind, zone_id)
            .map_err(journal_error)?
        {
            BeginOutcome::Begin => Ok(None),
            BeginOutcome::AlreadyInProgress(record) => {
                self.resume_operation(operation_id, zone_id, record)
            }
        }
    }

    fn resume_operation(
        &self,
        operation_id: &str,
        zone_id: &str,
        rec: JournalRecord,
    ) -> Result<Option<ZoneReceipt>, ZoneRuntimeError> {
        if let Some(receipt) = terminal_receipt(&rec)? {
            return Ok(Some(receipt));
        }
        if rec.kind == "deprovision" {
            let decision = self
                .deletion_authority()?
                .deletion_for_operation(zone_id, operation_id)
                .map_err(ZoneRuntimeError::Unavailable)?;
            if let Some(decision) = decision {
                let mut receipt = self.complete(
                    operation_id,
                    zone_id,
                    deprovision_receipt(operation_id, zone_id, &decision),
                )?;
                receipt.replayed = true;
                return Ok(Some(receipt));
            }
        }
        let now = wall_now_ms();
        let resumable = can_resume_execution(&rec.kind);
        let stopped_here = resumable && self.take_stopped(&rec);
        if !stopped_here && !pending_takeover_allowed(&rec, now) {
            return Err(ZoneRuntimeError::InFlight(format!(
                "operation_id '{operation_id}' is still in flight (PENDING for \
                 {} ms); query GetZoneOperation or retry this operation after {PENDING_TAKEOVER_GRACE_MS} ms",
                now - rec.updated_at_ms
            )));
        }
        if !resumable {
            return Err(ZoneRuntimeError::RecoveryRequired(format!(
                "operation_id '{operation_id}' has an unresolved {}; query GetZoneOperation and reconcile the original target before changing it", rec.kind
            )));
        }
        tracing::info!(
            operation_id,
            zone_id,
            stopped_here,
            "resuming a pending zone operation"
        );
        // Restart the grace window: this execution is protected
        // like any other.
        match self
            .journal
            .refresh(&rec)
            .map_err(|e| ZoneRuntimeError::Internal(format!("journal refresh for takeover: {e}")))?
        {
            Some(record) if record.status == crate::zone_op_journal::STATUS_PENDING => {
                Err(ZoneRuntimeError::InFlight(format!(
                    "operation_id '{operation_id}' was resumed by another executor"
                )))
            }
            Some(record) => replay_decision(&record).map(Some),
            None => Ok(None),
        }
    }

    /// Persist a COMPLETED record and hand back the receipt.
    fn complete(
        &self,
        operation_id: &str,
        zone_id: &str,
        receipt: ZoneReceipt,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let mut bytes = Vec::new();
        receipt
            .encode(&mut bytes)
            .map_err(|e| ZoneRuntimeError::Internal(format!("receipt encode: {e}")))?;
        match self
            .journal
            .transition(operation_id, JournalUpdate::Complete(&bytes))
            .map_err(|e| {
                ZoneRuntimeError::Internal(format!("journal complete for '{zone_id}': {e}"))
            })? {
            Some(record) => replay_decision(&record),
            None => Ok(receipt),
        }
    }

    /// Claim a PENDING operation whose execution on this node stopped without
    /// an outcome, when no executor has re-stamped its record since. The
    /// removal is the claim: of two concurrent retries, one drives it.
    fn take_stopped(&self, rec: &JournalRecord) -> bool {
        let mut stopped = self.stopped.lock();
        match stopped.get(&rec.operation_id) {
            Some(&stopped_at) if rec.updated_at_ms <= stopped_at => {
                stopped.remove(&rec.operation_id);
                true
            }
            _ => false,
        }
    }

    /// Persist definitive refusals; unknown outcomes remain recoverable and,
    /// on this node, drivable again by a retry at once.
    fn fail(
        &self,
        operation_id: &str,
        err: ZoneRuntimeError,
        kind: &str,
        zone_id: &str,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        if matches!(
            err,
            ZoneRuntimeError::Internal(_) | ZoneRuntimeError::Unavailable(_)
        ) {
            // Storage, consensus and reachability failures do not establish a
            // business refusal. Keep the original intent PENDING so polling and
            // recovery can use its original identity after the grace period.
            tracing::error!(zone = %zone_id, kind = %kind, "zone runtime mutation outcome unknown: {err}");
            if can_resume_execution(kind) {
                self.stopped
                    .lock()
                    .insert(operation_id.to_string(), wall_now_ms());
            }
            return Err(err);
        }
        let retained = self
            .journal
            .transition(operation_id, JournalUpdate::Reject(&err.to_string()))
            .map_err(|e| {
                ZoneRuntimeError::Internal(format!("journal reject for '{zone_id}': {e}"))
            })?;
        if let Some(record) = retained {
            return replay_decision(&record);
        }
        tracing::error!(zone = %zone_id, kind = %kind, "zone runtime mutation refused: {err}");
        Err(err)
    }

    /// Raft facts after waiting for the zone's apply loop to catch up with
    /// its own log (the same guarantee the coordinator demands before
    /// reading a resumed zone).
    fn cluster_facts_caught_up(&self, zone_id: &str) -> ClusterFacts {
        if let Some(handle) = self.zm.get_zone(zone_id) {
            let node = handle.consensus_node();
            wait_until_caught_up(&node, zone_id, CATCHUP_BUDGET);
        }
        let status = self.zm.cluster_status(zone_id);
        let replication = status.replication;
        ClusterFacts {
            has_store: status.has_store,
            term: status.term,
            commit_index: status.commit_index,
            applied_index: status.applied_index,
            leader_id: status.leader_id,
            voter_count: status.voter_count as u32,
            witness_count: status.witness_count as u32,
            leader_contact_age_ms: status.leader_contact_age_ms,
            peers: replication
                .peers
                .iter()
                .map(peer_replication_fact)
                .collect(),
            leader_commit_index: replication.leader_commit.map(|commit| commit.index),
            leader_commit_age_ms: replication
                .leader_commit
                .map(|commit| millis(commit.observed_ago)),
            stalled_ms: millis(replication.stalled_for),
            replica_behind_total: status.has_store.then_some(replication.replica_behind_total),
            committed_not_visible_total: status
                .has_store
                .then_some(replication.committed_not_visible_total),
        }
    }
}

/// The mutation header is required on every mutation request; this is the
/// one shape check done backend-side (authz lives in the transport layer).
fn require_header(
    header: Option<&kernel::kernel::vfs_proto::ZoneMutationHeader>,
) -> Result<&kernel::kernel::vfs_proto::ZoneMutationHeader, ZoneRuntimeError> {
    let header =
        header.ok_or_else(|| ZoneRuntimeError::Invalid("missing ZoneMutationHeader".into()))?;
    // The id becomes a control-store key that rides the raft log — bound
    // its shape (length + charset) before it can reach the store, the same
    // way zone_id and mount_path are bounded.
    contracts::validate_operation_id(&header.operation_id)
        .map_err(|e| ZoneRuntimeError::Invalid(format!("operation_id: {e}")))?;
    Ok(header)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn peer_replication_fact(peer: &crate::raft::PeerReplication) -> PeerReplicationFact {
    use crate::raft::ReplicationState;
    PeerReplicationFact {
        node_id: peer.node_id,
        learner: peer.learner,
        state: match peer.state {
            ReplicationState::Probe => PeerState::Probe,
            ReplicationState::Replicate => PeerState::Replicate,
            ReplicationState::Snapshot => PeerState::Snapshot,
        }
        .into(),
        matched: peer.matched,
        next_index: peer.next_index,
        state_age_ms: millis(peer.in_state_for),
        stalled_ms: millis(peer.stalled_for),
        send_failures: peer.send_failures,
        send_failing_ms: millis(peer.send_failing_for),
        last_send_error: peer.last_send_error.clone().unwrap_or_default(),
    }
}

fn base_receipt(operation_id: &str, zone_id: &str, kind: &str, outcome: &str) -> ZoneReceipt {
    ZoneReceipt {
        operation_id: operation_id.to_string(),
        zone_id: zone_id.to_string(),
        kind: kind.to_string(),
        outcome: outcome.to_string(),
        cluster: None,
        mount: None,
        evidence: Vec::new(),
        completed_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
        replayed: false,
    }
}

fn deprovision_receipt(
    operation_id: &str,
    zone_id: &str,
    decision: &crate::zone_deletion_registry::DeletedZoneInfo,
) -> ZoneReceipt {
    let mut receipt = base_receipt(operation_id, zone_id, "deprovision", OUTCOME_DEPROVISIONED);
    receipt.completed_at_ms = decision.deleted_at_ms as i64;
    receipt.evidence.push(format!(
        "deletion epoch {} recorded in the replicated registry",
        decision.deletion_epoch
    ));
    receipt
}

fn journal_error(error: JournalError) -> ZoneRuntimeError {
    match error {
        JournalError::Store(message) => ZoneRuntimeError::Internal(message),
        JournalError::Conflict(message) => ZoneRuntimeError::Conflict(message),
    }
}

fn terminal_receipt(record: &JournalRecord) -> Result<Option<ZoneReceipt>, ZoneRuntimeError> {
    if record.status == crate::zone_op_journal::STATUS_PENDING {
        return Ok(None);
    }
    replay_decision(record).map(Some)
}

fn replay_decision(record: &JournalRecord) -> Result<ZoneReceipt, ZoneRuntimeError> {
    match record.status.as_str() {
        crate::zone_op_journal::STATUS_COMPLETED => {
            let mut receipt = decode_receipt(record)?;
            receipt.replayed = true;
            Ok(receipt)
        }
        crate::zone_op_journal::STATUS_REJECTED => Err(ZoneRuntimeError::Conflict(format!(
            "operation_id '{}' was previously REJECTED: {}",
            record.operation_id,
            record.error.as_deref().unwrap_or("<no reason recorded>")
        ))),
        status => Err(ZoneRuntimeError::Internal(format!(
            "unexpected journal status '{status}' for operation '{}'",
            record.operation_id
        ))),
    }
}

fn decode_receipt(record: &JournalRecord) -> Result<ZoneReceipt, ZoneRuntimeError> {
    record.receipt.as_deref().and_then(|bytes| ZoneReceipt::decode(bytes).ok())
        .filter(|receipt| receipt.operation_id == record.operation_id
            && receipt.kind == record.kind
            && receipt.zone_id == record.zone_id
            && !receipt.outcome.is_empty())
        .ok_or_else(|| ZoneRuntimeError::RecoveryRequired(format!(
            "operation_id '{}' is COMPLETED but its recorded receipt is missing, invalid or inconsistent",
            record.operation_id
        )))
}

fn record_from_journal(rec: JournalRecord) -> Result<ZoneOperationRecord, ZoneRuntimeError> {
    let receipt = if rec.status == crate::zone_op_journal::STATUS_COMPLETED {
        Some(decode_receipt(&rec)?)
    } else {
        None
    };
    Ok(ZoneOperationRecord {
        operation_id: rec.operation_id,
        kind: rec.kind,
        zone_id: rec.zone_id,
        request_hash: rec.request_hash,
        status: rec.status,
        receipt,
        error: rec.error.unwrap_or_default(),
    })
}

fn map_raft_err(e: RaftError) -> ZoneRuntimeError {
    match e {
        RaftError::InvalidState(m) => ZoneRuntimeError::Conflict(m),
        other => ZoneRuntimeError::Internal(format!("{other:?}")),
    }
}

/// Canonical request hash (blake3, low 64 bits) over the business fields
/// of a mutation — everything EXCEPT `auth_token` and the header itself.
/// Recomputed server-side; a replayed operation id whose hash disagrees
/// with the journal is refused.
fn request_hash(kind: &[u8], fields: &[&str]) -> u64 {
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

fn wall_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Whether a PENDING journal record is old enough to be taken over by a
/// same-hash retry — see [`PENDING_TAKEOVER_GRACE_MS`].
fn pending_takeover_allowed(rec: &JournalRecord, now_ms: i64) -> bool {
    now_ms - rec.updated_at_ms >= PENDING_TAKEOVER_GRACE_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    mod upgrade;

    fn record_stamped(updated_at_ms: i64) -> JournalRecord {
        JournalRecord {
            operation_id: "op-takeover-test".to_string(),
            request_hash: 42,
            kind: "mount".to_string(),
            zone_id: "tenant-a".to_string(),
            status: crate::zone_op_journal::STATUS_PENDING.to_string(),
            receipt: None,
            error: None,
            updated_at_ms,
        }
    }

    #[test]
    fn deprovision_preserves_a_zone_with_invalid_reference_evidence() {
        use crate::zone_handle::Consistency;
        use crate::zone_manager::I_LINKS_COUNT_KEY;
        use kernel::kernel::vfs_proto::ZoneMutationHeader;

        let (backend, _journal, _dir) = make_backend();
        let zone = "accounted-target";
        let handle = backend.zm.create_zone(zone).unwrap();
        assert!(handle.wait_for_leader(Duration::from_secs(10)));
        let deprovision = |id: &str| {
            backend.zone_deprovision(&ZoneDeprovisionRequest {
                zone_id: zone.into(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: id.into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        assert_eq!(
            backend.zm.get_links_count_linearizable(zone).unwrap(),
            Some(0)
        );
        for (id, value) in [
            ("short-count", vec![1]),
            ("negative-count", (-1_i64).to_be_bytes().to_vec()),
        ] {
            handle
                .set_metadata(I_LINKS_COUNT_KEY, value.clone(), Consistency::Sc)
                .unwrap();
            let refused =
                deprovision(id).expect_err("unreadable reference count must protect the target");
            assert!(
                matches!(refused, ZoneRuntimeError::Internal(_)),
                "{refused:?}"
            );
            assert!(backend.zm.get_links_count(zone).is_err());
            assert!(backend.zm.remove_local_replica(zone, false).is_err());
            assert!(backend
                .deletion_authority()
                .unwrap()
                .deletion_info_checked(zone)
                .unwrap()
                .is_none());
            assert_eq!(handle.get_metadata(I_LINKS_COUNT_KEY).unwrap(), Some(value));
        }
        handle
            .set_metadata(
                I_LINKS_COUNT_KEY,
                0_i64.to_be_bytes().to_vec(),
                Consistency::Sc,
            )
            .unwrap();
        assert_eq!(
            deprovision("confirmed-empty").unwrap().outcome,
            OUTCOME_DEPROVISIONED
        );
    }

    #[test]
    fn takeover_requires_the_grace_age() {
        let now = 1_000_000;
        let rec = record_stamped(now - PENDING_TAKEOVER_GRACE_MS);
        assert!(
            pending_takeover_allowed(&rec, now),
            "a record exactly at the grace age is takeover-eligible"
        );
        let rec = record_stamped(now - PENDING_TAKEOVER_GRACE_MS + 1);
        assert!(
            !pending_takeover_allowed(&rec, now),
            "a record one millisecond short of the grace stays protected"
        );
        let rec = record_stamped(now);
        assert!(
            !pending_takeover_allowed(&rec, now),
            "a freshly begun record is never takeover-eligible"
        );
    }

    #[test]
    fn clock_regression_keeps_the_record_protected() {
        let now = 1_000_000;
        let rec = record_stamped(now + PENDING_TAKEOVER_GRACE_MS);
        assert!(
            !pending_takeover_allowed(&rec, now),
            "a negative age (local clock behind the record's stamp) must not allow a takeover"
        );
    }

    /// Live-consensus fixture for the takeover path: a solo control zone
    /// carrying both the journal and the deletion registry, plus a second
    /// journal handle sharing the same store for assertions.
    fn make_backend() -> (ZoneRuntimeBackend, ZoneOpJournal, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let (backend, probe) = open_backend(dir.path());
        (backend, probe, dir)
    }

    fn open_backend(dir: &std::path::Path) -> (ZoneRuntimeBackend, ZoneOpJournal) {
        let zm = ZoneManager::with_node_id(
            "takeover-test",
            1,
            dir.to_str().expect("utf-8"),
            vec![],
            "127.0.0.1:0",
            None,
            None,
            None,
        )
        .expect("ZoneManager");
        let zone = zm
            .create_zone(contracts::CONTROL_ZONE_ID)
            .expect("control zone");
        let node = zone.consensus_node();
        let handle = zone.runtime_handle();
        let journal = ZoneOpJournal::new(node.clone(), handle.clone());
        let probe = ZoneOpJournal::new(node.clone(), handle.clone());
        let deletions = Arc::new(ZoneDeletionRegistry::new(node, handle, 1));
        let backend = ZoneRuntimeBackend::new(zm, journal, deletions);
        (backend, probe)
    }

    fn store_put_record(backend: &ZoneRuntimeBackend, operation_id: &str, rec: &JournalRecord) {
        // A second ControlStateStore view on the same namespace the journal
        // uses — the test-only way to plant a record with a chosen stamp.
        let zone = backend
            .zm
            .get_zone(contracts::CONTROL_ZONE_ID)
            .expect("control zone lives");
        let store = crate::control_state_store::ControlStateStore::new(
            zone.consensus_node(),
            zone.runtime_handle(),
            contracts::CONTROL_NS_ZONE_OPS,
        );
        let bytes = serde_json::to_vec(rec).expect("record encode");
        assert!(store
            .put_if_absent(operation_id, &bytes)
            .expect("plant record"));
    }

    #[test]
    fn an_unadmitted_replica_cannot_complete_a_create_receipt() {
        use kernel::kernel::vfs_proto::ZoneMutationHeader;

        let (backend, journal, _dir) = make_backend();
        let zone = "awaiting-admission";
        let joining = backend.zm.join_zone(zone, true).unwrap();
        assert!(joining.consensus_node().voters().is_empty());
        let id = "op-create-unadmitted";
        let result = backend.zone_create(&ZoneCreateRequest {
            zone_id: zone.into(),
            mutation: Some(ZoneMutationHeader {
                operation_id: id.into(),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(
            matches!(result, Err(ZoneRuntimeError::Unavailable(_))),
            "{result:?}"
        );
        assert_eq!(journal.get(id).unwrap().unwrap().status, "PENDING");
        assert!(joining.consensus_node().voters().is_empty());
    }

    #[test]
    fn an_aged_pending_record_is_taken_over_and_restamped() {
        let (backend, probe, _dir) = make_backend();
        let hash = request_hash(b"create", &["tenant-a"]);
        let old = wall_now_ms() - (PENDING_TAKEOVER_GRACE_MS + 5_000);
        let rec = JournalRecord {
            operation_id: "op-takeover-aged".to_string(),
            request_hash: hash,
            kind: "create".to_string(),
            zone_id: "tenant-a".to_string(),
            status: crate::zone_op_journal::STATUS_PENDING.to_string(),
            receipt: None,
            error: None,
            updated_at_ms: old,
        };
        store_put_record(&backend, "op-takeover-aged", &rec);

        let outcome = backend.begin_or_replay("op-takeover-aged", hash, "create", "tenant-a");
        assert!(
            outcome.is_ok(),
            "an over-grace PENDING record with the same hash must be taken over: {:?}",
            outcome.err()
        );
        assert!(
            outcome.unwrap().is_none(),
            "takeover means the caller becomes the executor (no replay receipt)"
        );
        let after = probe
            .get("op-takeover-aged")
            .expect("record")
            .expect("present");
        assert_eq!(after.status, crate::zone_op_journal::STATUS_PENDING);
        assert!(
            after.updated_at_ms > old,
            "the takeover must re-stamp the record so its own execution window is \
             grace-protected (stamp {} did not advance past {})",
            after.updated_at_ms,
            old
        );
    }

    #[test]
    fn a_fresh_pending_record_is_not_taken_over() {
        let (backend, _probe, _dir) = make_backend();
        let hash = request_hash(b"mount", &["root", "/agents", "tenant-a"]);
        let rec = JournalRecord {
            operation_id: "op-takeover-fresh".to_string(),
            request_hash: hash,
            kind: "mount".to_string(),
            zone_id: "tenant-a".to_string(),
            status: crate::zone_op_journal::STATUS_PENDING.to_string(),
            receipt: None,
            error: None,
            updated_at_ms: wall_now_ms(),
        };
        store_put_record(&backend, "op-takeover-fresh", &rec);

        let err = backend
            .begin_or_replay("op-takeover-fresh", hash, "mount", "tenant-a")
            .expect_err("a record inside the grace window must not be taken over");
        match err {
            ZoneRuntimeError::InFlight(msg) => {
                assert!(msg.contains("still in flight"), "message: {msg}");
            }
            other => panic!("expected InFlight, got {other:?}"),
        }
    }

    #[test]
    fn internal_failure_keeps_the_original_intent_recoverable() {
        let (backend, probe, _dir) = make_backend();
        let operation_id = "op-internal-recovery";
        let hash = request_hash(b"create", &["tenant-a"]);
        let pending = JournalRecord {
            operation_id: operation_id.into(),
            request_hash: hash,
            kind: "create".into(),
            zone_id: "tenant-a".into(),
            status: crate::zone_op_journal::STATUS_PENDING.into(),
            receipt: None,
            error: None,
            updated_at_ms: wall_now_ms() - PENDING_TAKEOVER_GRACE_MS - 1,
        };
        store_put_record(&backend, operation_id, &pending);
        let before = probe.get(operation_id).unwrap().unwrap();
        let result = backend.fail(
            operation_id,
            ZoneRuntimeError::Internal("store unavailable".into()),
            "create",
            "tenant-a",
        );
        assert!(matches!(result, Err(ZoneRuntimeError::Internal(_))));
        let after = probe.get(operation_id).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&before).unwrap(),
            serde_json::to_value(&after).unwrap()
        );
        assert_eq!(after.status, crate::zone_op_journal::STATUS_PENDING);

        assert!(backend
            .begin_or_replay(operation_id, hash, "create", "tenant-a")
            .unwrap()
            .is_none());
        let receipt = base_receipt(operation_id, "tenant-a", "create", OUTCOME_CREATED);
        backend.complete(operation_id, "tenant-a", receipt).unwrap();
        let durable = probe.get(operation_id).unwrap().unwrap();
        assert_eq!(durable.status, crate::zone_op_journal::STATUS_COMPLETED);
        assert_eq!(durable.request_hash, hash);
        assert!(
            backend
                .begin_or_replay(operation_id, hash, "create", "tenant-a")
                .unwrap()
                .unwrap()
                .replayed
        );
    }

    #[test]
    fn late_executors_return_the_retained_zone_receipt() {
        let (backend, probe, _dir) = make_backend();
        let (id, zone, kind) = ("op-completed", "library", "create");
        let hash = request_hash(b"create", &[zone]);
        assert!(backend
            .begin_or_replay(id, hash, kind, zone)
            .unwrap()
            .is_none());
        let mut pending = probe.get(id).unwrap().unwrap();
        pending.updated_at_ms = 0;
        let mut receipt = base_receipt(id, zone, kind, OUTCOME_CREATED);
        receipt.completed_at_ms = 1;
        assert_eq!(
            backend.complete(id, zone, receipt.clone()).unwrap(),
            receipt
        );
        probe.complete(id, &receipt.encode_to_vec()).unwrap();
        assert!(probe.reject(id, "late refusal").is_err());

        let mut second = receipt.clone();
        second.completed_at_ms = 2;
        assert!(probe.complete(id, &second.encode_to_vec()).is_err());
        receipt.replayed = true;
        assert_eq!(backend.complete(id, zone, second).unwrap(), receipt);
        let refusal = ZoneRuntimeError::Conflict("late refusal".into());
        assert_eq!(backend.fail(id, refusal, kind, zone).unwrap(), receipt);
        assert_eq!(
            backend.resume_operation(id, zone, pending).unwrap(),
            Some(receipt)
        );
    }

    #[test]
    fn late_executors_return_the_retained_zone_refusal() {
        let (backend, probe, _dir) = make_backend();
        let (id, zone, kind) = ("op-rejected", "library", "create");
        let hash = request_hash(b"create", &[zone]);
        assert!(backend
            .begin_or_replay(id, hash, kind, zone)
            .unwrap()
            .is_none());
        let reason = ZoneRuntimeError::Conflict("original refusal".into());
        let recorded = reason.to_string();
        backend.fail(id, reason, kind, zone).unwrap_err();
        probe.reject(id, &recorded).unwrap();
        assert!(probe.reject(id, "late refusal").is_err());

        let receipt = base_receipt(id, zone, kind, OUTCOME_CREATED);
        let second = ZoneRuntimeError::Conflict("late refusal".into());
        for result in [
            backend.complete(id, zone, receipt),
            backend.fail(id, second, kind, zone),
        ] {
            assert!(
                matches!(result, Err(ZoneRuntimeError::Conflict(ref reason)) if reason.contains("original refusal"))
            );
        }
    }

    #[test]
    fn an_unrecorded_refusal_does_not_claim_a_terminal_outcome() {
        let (backend, _, _dir) = make_backend();
        let err = ZoneRuntimeError::Conflict("late refusal".into());
        let result = backend.fail("absent", err, "create", "library");
        assert!(matches!(result, Err(ZoneRuntimeError::Internal(_))));
    }

    #[test]
    fn definitive_refusals_remain_rejected() {
        let (backend, probe, _dir) = make_backend();
        for (index, error) in [
            ZoneRuntimeError::PermissionDenied("denied".into()),
            ZoneRuntimeError::Invalid("invalid".into()),
            ZoneRuntimeError::Conflict("conflict".into()),
            ZoneRuntimeError::NotFound("missing".into()),
        ]
        .into_iter()
        .enumerate()
        {
            let operation_id = format!("op-definitive-{index}");
            let hash = request_hash(b"create", &["tenant-a"]);
            assert!(backend
                .begin_or_replay(&operation_id, hash, "create", "tenant-a")
                .unwrap()
                .is_none());
            let reason = error.to_string();
            assert!(backend
                .fail(&operation_id, error, "create", "tenant-a")
                .is_err());
            let durable = probe.get(&operation_id).unwrap().unwrap();
            assert_eq!(durable.status, crate::zone_op_journal::STATUS_REJECTED);
            assert_eq!(durable.error.as_deref(), Some(reason.as_str()));
        }
    }
}
