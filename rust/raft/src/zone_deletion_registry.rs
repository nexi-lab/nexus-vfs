//! Replicated zone-deletion registry (R12) — deletion epochs on the
//! control store, the authority "zone X is deleted cluster-wide, at
//! epoch E".
//!
//! The tombstone-on-disk is a LOCAL fact (this replica tore the zone
//! down); the epoch HERE is the replicated fact (the zone was
//! deprovisioned). A replica that missed the peer fan-out holds a dir
//! with no tombstone, so local state alone cannot stop it from
//! resurrecting the zone at boot — it must ask this registry. The
//! registry's answer travels via [`DeletionEpochSource`], the seam the
//! `ZoneRaftRegistry` consults without depending on the control store's
//! implementation (high cohesion: the registry knows epochs, not stores).
//!
//! The decision for an enrolled mount target carries the committed target
//! incarnation and retirement operation. The decision for a zone whose stores
//! are in the format of the previous release is that release's record, which
//! identifies a replica by its local creation epoch. A replica that was
//! founded or joined in the ordinary way carries epoch 0, so every such
//! record outranks it on every node. A re-found dates its replica by the
//! clock of the node it runs on, and for that replica the comparison depends
//! on synchronized host clocks. The record's epoch is selected from the
//! previous quorum read and the current clock, so concurrent writers cannot
//! use it as a globally ordered sequence.

use contracts::CONTROL_NS_ZONE_REGISTRY;

use crate::control_state_store::ControlStateStore;
use crate::raft::{FullStateMachine, ZoneConsensus};
use crate::zone_op_journal::MountRetirement;

/// What `ZoneRaftRegistry` needs from the deletion world: "is this zone
/// deleted, and at what epoch?" Implemented by [`ZoneDeletionRegistry`];
/// injected at boot (`set_deletion_epoch_source`, the `set_identity_dir`
/// pattern). `None` = no deletion recorded (or the store is not wired —
/// auth-off single node), which degrades to the pre-existing
/// tombstone + 60s-window behavior.
pub trait DeletionEpochSource: Send + Sync {
    fn deletion_epoch(&self, zone_id: &str) -> Option<u64>;

    fn replica_deletion(&self, zone_id: &str) -> Option<ReplicaDeletion> {
        self.deletion_epoch(zone_id)
            .map(ReplicaDeletion::CreatedBefore)
    }
}

/// What a replica must match before applying a published deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaDeletion {
    CreatedBefore(u64),
    MountTarget([u8; 16]),
}

/// One deletion-record payload under `zone-registry/deleted/{zone_id}`.
#[derive(serde::Serialize, serde::Deserialize)]
struct DeletedRecord {
    deletion_epoch: u64,
    deleted_at_ms: u64,
    initiated_by_node: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mount_retirement: Option<MountRetirement>,
}

/// What status callers ask about a deleted zone: the epoch (the
/// anti-resurrection authority) and when the deletion was recorded.
pub struct DeletedZoneInfo {
    pub deletion_epoch: u64,
    pub deleted_at_ms: u64,
    pub(crate) mount_retirement: Option<MountRetirement>,
}

pub struct ZoneDeletionRegistry {
    store: ControlStateStore,
    node_id: u64,
}

impl ZoneDeletionRegistry {
    /// Bind to the control zone's consensus (or local root under
    /// `--no-tls` — same availability contract as the operation journal).
    pub fn new(
        node: ZoneConsensus<FullStateMachine>,
        runtime: tokio::runtime::Handle,
        node_id: u64,
    ) -> Self {
        Self {
            store: ControlStateStore::new(node, runtime, CONTROL_NS_ZONE_REGISTRY),
            node_id,
        }
    }

    /// Publish the deletion of `zone_id` for this exact operation. With an
    /// accepted `retirement` the record covers that mount target alone.
    /// Without one it is the record the previous release writes, which
    /// covers every replica created before its epoch.
    pub(crate) fn publish_deletion(
        &self,
        zone_id: &str,
        operation_id: &str,
        retirement: Option<MountRetirement>,
    ) -> Result<DeletedZoneInfo, String> {
        let previous = self
            .committed_record(zone_id)?
            .map(|record| record.deletion_epoch);
        let now = now_ms();
        let epoch = previous.map_or(now, |prev| (prev + 1).max(now));
        let record = DeletedRecord {
            deletion_epoch: epoch,
            deleted_at_ms: now,
            initiated_by_node: self.node_id,
            operation_id: Some(operation_id.to_owned()),
            mount_retirement: retirement,
        };
        let bytes =
            serde_json::to_vec(&record).map_err(|e| format!("deletion record encode: {e}"))?;
        self.store
            .put(&Self::key(zone_id), &bytes)
            .map_err(|e| format!("publish deletion of {zone_id}: {e}"))?;
        Ok(record.info())
    }

    /// Wait until this node's replica holds every deletion recorded before
    /// the call, through one Raft ReadIndex.
    pub fn catch_up(&self) -> Result<(), String> {
        self.store.read_barrier()
    }

    /// Take over the deletions of the registry this node kept before this
    /// one, returning how many were copied. A zone both registries record
    /// keeps this registry's record.
    pub(crate) fn adopt(&self, earlier: &ZoneDeletionRegistry) -> Result<usize, String> {
        Ok(self.store.adopt_missing(&earlier.store)?.copied)
    }

    /// Recover the committed decision for an exact operation at one quorum read point.
    pub(crate) fn deletion_for_operation(
        &self,
        zone_id: &str,
        operation_id: &str,
        mount_retirement: Option<MountRetirement>,
    ) -> Result<Option<DeletedZoneInfo>, String> {
        Ok(self
            .committed_record(zone_id)?
            .filter(|record| {
                record.operation_id.as_deref() == Some(operation_id)
                    && record.mount_retirement == mount_retirement
            })
            .map(|record| record.info()))
    }

    fn committed_record(&self, zone_id: &str) -> Result<Option<DeletedRecord>, String> {
        let key = Self::key(zone_id);
        let bytes = self
            .store
            .read_linearizable(move |sm| sm.get_control_state(CONTROL_NS_ZONE_REGISTRY, &key))?
            .map_err(|e| e.to_string())?;
        decode_record(zone_id, bytes)
    }

    /// Read the replica identity covered by the committed deletion, if any.
    pub fn confirmed_replica_deletion(
        &self,
        zone_id: &str,
    ) -> Result<Option<ReplicaDeletion>, String> {
        Ok(self
            .committed_record(zone_id)?
            .map(|record| record.info().replica_deletion()))
    }

    /// The recorded deletion (epoch + timestamp), if the zone was
    /// deprovisioned. Store-unreachable degrades to `None` like
    /// [`Self::deletion_epoch`].
    pub fn deletion_info(&self, zone_id: &str) -> Result<Option<DeletedZoneInfo>, String> {
        Ok(self.record(zone_id, false)?.map(|r| r.info()))
    }

    /// The recorded deletion info, with store errors PROPAGATED (no
    /// best-effort degradation). For the RPC-facing paths (typed zone
    /// runtime): by the time an RPC is answered the control zone is resident
    /// and serving, so a store error is a real fault the caller must see,
    /// not a "no record" answer — the fail-closed intent the best-effort
    /// variants below cannot express.
    pub fn deletion_info_checked(&self, zone_id: &str) -> Result<Option<DeletedZoneInfo>, String> {
        Ok(self.record(zone_id, true)?.map(|r| r.info()))
    }

    /// The recorded deletion epoch, if the zone was deprovisioned.
    pub fn deletion_epoch(&self, zone_id: &str) -> Result<Option<u64>, String> {
        Ok(self.record(zone_id, false)?.map(|r| r.deletion_epoch))
    }

    pub fn deletion_epoch_checked(&self, zone_id: &str) -> Result<Option<u64>, String> {
        Ok(self.record(zone_id, true)?.map(|r| r.deletion_epoch))
    }

    fn record(&self, zone_id: &str, checked: bool) -> Result<Option<DeletedRecord>, String> {
        match self.store.get(&Self::key(zone_id)) {
            Ok(bytes) => decode_record(zone_id, bytes),
            Err(e) if checked => Err(format!("deletion registry read for '{zone_id}': {e}")),
            Err(e) => {
                tracing::warn!(zone = %zone_id, error = %e, "deletion registry read failed");
                Ok(None)
            }
        }
    }

    fn key(zone_id: &str) -> String {
        format!("deleted/{zone_id}")
    }
}

impl DeletedZoneInfo {
    pub(crate) fn replica_deletion(&self) -> ReplicaDeletion {
        match self.mount_retirement {
            Some(binding) => ReplicaDeletion::MountTarget(binding.target),
            None => ReplicaDeletion::CreatedBefore(self.deletion_epoch),
        }
    }
}

impl DeletedRecord {
    fn info(&self) -> DeletedZoneInfo {
        DeletedZoneInfo {
            deletion_epoch: self.deletion_epoch,
            deleted_at_ms: self.deleted_at_ms,
            mount_retirement: self.mount_retirement,
        }
    }
}

fn decode_record(zone_id: &str, bytes: Option<Vec<u8>>) -> Result<Option<DeletedRecord>, String> {
    bytes
        .map(|value| {
            serde_json::from_slice(&value)
                .map_err(|e| format!("deletion record decode for '{zone_id}': {e}"))
        })
        .transpose()
}

impl DeletionEpochSource for ZoneDeletionRegistry {
    fn replica_deletion(&self, zone_id: &str) -> Option<ReplicaDeletion> {
        self.record(zone_id, false)
            .ok()
            .flatten()
            .map(|row| row.info().replica_deletion())
    }

    fn deletion_epoch(&self, zone_id: &str) -> Option<u64> {
        // The trait is the registry's best-effort query face: a store error
        // is "unknown", which the boot check handles as no-record (the
        // tombstone/60s-window paths still apply).
        ZoneDeletionRegistry::deletion_epoch(self, zone_id)
            .ok()
            .flatten()
    }
}

/// The wall clock in milliseconds: the unit of a deletion epoch and of the
/// creation epoch a re-found gives its replica.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
