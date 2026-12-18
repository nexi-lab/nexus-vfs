//! gRPC transport layer for Raft consensus.
//!
//! This module provides the network transport for Raft messages using gRPC.
//! It is built on [tonic](https://github.com/hyperium/tonic), a pure Rust
//! gRPC implementation.
//!
//! # Why gRPC?
//!
//! - **Streaming**: Native support for bidirectional streams (ideal for heartbeats)
//! - **Efficiency**: HTTP/2 multiplexing, long-lived connections
//! - **Code generation**: Less boilerplate than manual HTTP
//! - **Compatibility**: Works with tikv/raft-rs message patterns
//!
//! # Architecture
//!
//! All raft-rs message types (~15 types including votes, heartbeats, appends)
//! are multiplexed through a single `StepMessage` RPC as opaque protobuf v2
//! bytes (etcd/tikv pattern). A snapshot's data crosses in slices through
//! `SnapshotChunk`, and its `MsgSnapshot` is stepped once they are all
//! there. EC replication uses a separate `ReplicateEntries` RPC for async
//! peer sync.
//!
//! # Example
//!
//! ```text
//! use nexus_raft::transport::{RaftClient, ClientConfig};
//!
//! // Create a client to talk to another node
//! let mut client = RaftClient::connect("http://10.0.0.2:2026", ClientConfig::default()).await?;
//!
//! // Send a raw raft-rs message via step_message
//! client.step_message(message_bytes, "my-zone".to_string()).await?;
//! ```
//!
//! # Feature Flag
//!
//! This module requires the `grpc` feature:
//!
//! ```toml
//! [dependencies]
//! nexus_raft = { version = "0.1", features = ["grpc"] }
//! ```

/// Bound a generated tonic server or client by the raft message bound
/// ([`crate::raft::message_bound::MAX_RAFT_MESSAGE_BYTES`]) in both
/// directions. Every endpoint applies the same bound, so whatever one peer
/// may send, every other accepts. Defined ahead of the submodules, which see
/// it in textual scope.
macro_rules! bounded {
    ($endpoint:expr) => {
        $endpoint
            .max_decoding_message_size(crate::raft::message_bound::MAX_RAFT_MESSAGE_BYTES)
            .max_encoding_message_size(crate::raft::message_bound::MAX_RAFT_MESSAGE_BYTES)
    };
}

mod node_authority;
pub use lib::transport_primitives::{
    current_local_node_certificate, local_node_identity, LocalNodeCertificate,
};
pub(crate) use node_authority::{local_mount_replica, prepared_local_replication_id};

#[cfg(all(feature = "grpc", has_protos))]
pub(crate) mod certgen;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use certgen::verified_csr_key;
pub use certgen::{
    append_join_token_hash, bootstrap_tls, generate_agent_cert, generate_join_token,
    generate_node_cert, generate_node_key_request, generate_session_agent_cert,
    generate_user_replica_cert, generate_user_runtime_cert, generate_zone_ca, join_token_hash_path,
    node_identity_uri, parse_node_identity_uri, persist_node_identity, prepare_agent_csr_intent,
    prepare_replica_csr_intent, read_join_token_hashes, sign_agent_csr,
    sign_committed_agent_intent, sign_committed_replica_intent, sign_node_csr,
    verify_replica_csr_intent, BootstrapTls,
};
/// Re-exported so a caller that already depends on this crate can name a
/// session subject without taking a direct dependency on `lib` — the cluster
/// profile keeps `lib` dev-only on purpose, to hold the shipped binary to the
/// deps `transport` already pulls. The definition stays the one in
/// `lib::agent_identity`; this is a pass-through, not a second copy.
#[cfg(all(feature = "grpc", has_protos))]
pub use lib::agent_identity::session_agent_name;
#[cfg(all(feature = "grpc", has_protos))]
pub use lib::transport_primitives::{user_runtime_server_name, USER_RUNTIME_MAX_VALIDITY_SECS};
/// Re-exported for the same reason as [`session_agent_name`]: the mint that writes
/// an agent bundle and the clients that read one both need the credential layout,
/// and it has one definition in `lib::transport_primitives::agent_credential`.
#[cfg(all(feature = "grpc", has_protos))]
pub use lib::transport_primitives::{AgentCredential, LoadedCredential, CREDENTIAL_MANIFEST};
#[cfg(all(feature = "grpc", has_protos))]
mod replica_renewal;
#[cfg(all(feature = "grpc", has_protos))]
mod session_renewal;
#[cfg(all(feature = "grpc", has_protos))]
pub use replica_renewal::{replica_renewal_message, verify_replica_renewal, ReplicaRenewalProof};
#[cfg(all(feature = "grpc", has_protos))]
pub use session_renewal::{
    session_renewal_message, verify_session_renewal, VerifiedSessionRenewal,
};
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) mod crl;
#[cfg(all(feature = "grpc", has_protos))]
pub use crl::{
    add_revoked_serial, add_revoked_serial_with_expiry, crl_revoked_serials, generate_crl,
    prune_expired_serials, read_revoked_entries, read_revoked_serials,
    read_revoked_serials_checked, revoked_serials_path, serial_from_cert_pem,
    with_unrevoked_serial, with_unrevoked_serials, RevokedEntry,
};
#[cfg(all(feature = "grpc", has_protos))]
mod client;
#[cfg(all(feature = "grpc", has_protos))]
mod server;
pub(crate) use server::PreparedRaftListener;
#[cfg(all(feature = "grpc", has_protos))]
mod mount_authority;
#[cfg(all(feature = "grpc", has_protos))]
mod remote_mount;
#[cfg(all(feature = "grpc", has_protos))]
mod replication_replies;
#[cfg(all(feature = "grpc", has_protos))]
mod snapshot_transfer;
#[cfg(all(feature = "grpc", has_protos))]
pub use mount_authority::{MountAuthority, PublishedMountSource};
#[cfg(all(feature = "grpc", has_protos))]
mod transport_loop;

#[cfg(all(feature = "grpc", has_protos))]
pub use client::{
    call_allow_session_minter_rpc, call_delete_zone, call_deny_session_minter_rpc,
    call_discover_zones_rpc, call_get_crl, call_join_cluster, call_join_zone_rpc,
    call_list_foreign_cas_rpc, call_list_keys_rpc, call_list_session_minters_rpc,
    call_mint_agent_rpc, call_mint_key_rpc, call_mint_session_agent_rpc,
    call_register_foreign_ca_rpc, call_remove_voter_rpc, call_renew_local_node_certificate_rpc,
    call_renew_node_certificate_rpc, call_renew_session_agent_rpc, call_revoke_agent_cert_rpc,
    call_revoke_key_rpc, call_unregister_foreign_ca_rpc, call_zone_status_rpc, join_zone_round,
    zone_api_client, ClientConfig, ClusterInfoResult, DiscoveredZone, JoinClusterResult, JoinRound,
    JoinZoneResult, MintAgentChannel, MintAgentResult, MintKeyArgs, MintSessionAgentResult,
    ProposeResult, QueryResult, RaftApiClient, RaftClient, RaftClientPool, RemoveVoterResult,
};
#[cfg(all(feature = "grpc", has_protos))]
pub use server::{
    serve_node_enrollment, RaftGrpcServer, RaftWitnessServer, ServerConfig, WitnessZoneRegistry,
};
#[cfg(all(feature = "grpc", has_protos))]
pub use transport_loop::TransportLoop;

#[cfg(all(feature = "grpc", has_protos))]
mod proposal_client;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use proposal_client::{forward_propose, forward_zone_operation, ForwardClient};

/// Submit `command` to the node at `endpoint` as an original request
/// (`forwarded=false`): that node admits it as coming from this node and may
/// forward it to its own leader. One connection per call — for rare control
/// writes such as a member's self-registration. A failed dial is
/// [`crate::raft::RaftError::NotSubmitted`]; a failed call is an unknown
/// outcome.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) async fn propose_to(
    config: &ClientConfig,
    endpoint: &str,
    command: &crate::raft::Command,
    zone_id: &str,
    deadline: tokio::time::Instant,
) -> crate::raft::Result<crate::raft::proposal::Committed> {
    let request = propose_request(command, zone_id, false, deadline)?;
    let mut client = connect_api_client(config, endpoint).await?;
    let response = client
        .inner_mut()
        .map_err(|e| crate::raft::RaftError::NotSubmitted {
            endpoint: endpoint.to_owned(),
            reason: e.to_string(),
        })?
        .propose(request)
        .await
        .map_err(|e| crate::raft::RaftError::Transport(e.to_string()))?;
    decode_propose_response(response.into_inner())
}

/// A Propose RPC carrying `command` as `raw_command`, bounded by `deadline`.
#[cfg(all(feature = "grpc", has_protos))]
fn propose_request(
    command: &crate::raft::Command,
    zone_id: &str,
    forwarded: bool,
    deadline: tokio::time::Instant,
) -> crate::raft::Result<tonic::Request<proto::nexus::raft::ProposeRequest>> {
    let raw_command = bincode::serialize(command)
        .map_err(|e| crate::raft::RaftError::Serialization(e.to_string()))?;
    let mut request = tonic::Request::new(proto::nexus::raft::ProposeRequest {
        command: None,
        request_id: String::new(),
        zone_id: zone_id.to_string(),
        raw_command,
        forwarded,
        zone_operation: None,
    });
    request.set_timeout(deadline.saturating_duration_since(tokio::time::Instant::now()));
    Ok(request)
}

/// The member-address records the node at `endpoint` has applied for
/// `zone_id`, as its `GetClusterInfo` reports them: `(node id, bare
/// host:port)` for each voter and learner with a record. One connection per
/// call — for a member whose own state machine keeps no records (a witness)
/// checking its registration.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) async fn member_addresses_at(
    config: &ClientConfig,
    endpoint: &str,
    zone_id: &str,
) -> crate::raft::Result<Vec<(u64, String)>> {
    let info = connect_api_client(config, endpoint)
        .await?
        .with_zone_id(zone_id.to_string())
        .get_cluster_info()
        .await
        .map_err(|e| crate::raft::RaftError::Transport(e.to_string()))?;
    let Some(members) = info.config else {
        return Ok(Vec::new());
    };
    Ok(members
        .voters
        .iter()
        .chain(&members.learners)
        .filter_map(|member| {
            crate::raft::member_address::canonical(&member.address)
                .map(|address| (member.id, address))
        })
        .collect())
}

/// Whether the replica of `zone_id` at `endpoint` has its mount reader
/// prepared, as that node's `GetClusterInfo` reports its own store. A node on
/// the previous release reports no readers and has none, and a node that
/// holds no replica of the zone has none either.
///
/// A node that could not be connected to fails with
/// [`crate::raft::RaftError::NotSubmitted`]; any other failure is an answer
/// that says nothing about the store.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) async fn mount_reader_prepared_at(
    config: &ClientConfig,
    endpoint: &str,
    zone_id: &str,
) -> crate::raft::Result<bool> {
    let answer = connect_api_client(config, endpoint)
        .await?
        .with_zone_id(zone_id.to_string())
        .get_cluster_info()
        .await;
    let info = match answer {
        Ok(info) => info,
        Err(TransportError::Status(status)) if status.code() == tonic::Code::NotFound => {
            return Ok(false)
        }
        Err(error) => return Err(crate::raft::RaftError::Transport(error.to_string())),
    };
    let mount_reader =
        proto::StorageReader::from(crate::raft::MemberReader::MountReferences) as i32;
    Ok(info
        .storage_readers
        .is_some_and(|readers| readers.prepared.contains(&mount_reader)))
}

/// Connect an API client with short timeouts — fail fast on an unreachable
/// node.
///
/// The connect is explicit: it completes the TCP, TLS and HTTP/2 handshakes
/// before returning and writes no request. Every way it fails — an unusable
/// address, a refused or silent peer, a failed handshake — therefore leaves the
/// request unsent, and is reported as [`crate::raft::RaftError::NotSubmitted`].
#[cfg(all(feature = "grpc", has_protos))]
async fn connect_api_client(
    config: &ClientConfig,
    endpoint: &str,
) -> crate::raft::Result<RaftApiClient> {
    let mut config = config.clone();
    config.connect_timeout = std::time::Duration::from_secs(2);
    config.request_timeout = std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS);
    RaftApiClient::connect(endpoint, config).await.map_err(|e| {
        crate::raft::RaftError::NotSubmitted {
            endpoint: endpoint.to_string(),
            reason: e.to_string(),
        }
    })
}

#[cfg(all(feature = "grpc", has_protos))]
pub(super) const NOT_LEADER_ERROR: &str = "Not the leader";

/// The refusal of a request in which the receiver found no command.
#[cfg(all(feature = "grpc", has_protos))]
pub(super) const NO_COMMAND_ERROR: &str = "No command provided";

#[cfg(all(feature = "grpc", has_protos))]
fn proposal_refusal(reason: String) -> proto::nexus::raft::ProposeResponse {
    proto::nexus::raft::ProposeResponse {
        error: Some(reason),
        rejected_before_submission: true,
        ..Default::default()
    }
}

#[cfg(all(feature = "grpc", has_protos))]
fn decode_propose_response(
    response: proto::nexus::raft::ProposeResponse,
) -> crate::raft::Result<crate::raft::proposal::Committed> {
    use crate::raft::RaftError;

    if response.rejected_before_submission {
        if !response.success
            && response.result.is_none()
            && response.applied_index.is_none()
            && response.leader_address.is_none()
        {
            if let Some(reason) = response.error.filter(|text| !text.is_empty()) {
                return Err(RaftError::ProposalRejected(reason));
            }
        }
        return Err(RaftError::ProposalOutcomeUnknown(
            "inconsistent proposal refusal".into(),
        ));
    }
    if response.success {
        return Ok(crate::raft::proposal::Committed {
            result: proto_result_to_command_result(response.result),
            index: response.applied_index,
        });
    }
    match response.error {
        Some(error)
            if error == NOT_LEADER_ERROR
                && response.result.is_none()
                && response.applied_index.is_none() =>
        {
            Err(RaftError::NotLeader {
                leader_hint: response.leader_address,
            })
        }
        Some(error) => Err(RaftError::ProposalOutcomeUnknown(error)),
        None => Err(RaftError::ProposalOutcomeUnknown(
            "remote proposal returned no result or refusal reason".into(),
        )),
    }
}

/// Decode a proto `RaftResponse` back into an internal `CommandResult`.
///
/// The server encodes a leader-computed refusal (`CommandResult::Error`) as
/// the inner `success: false` + `error` pair (the outer `ProposeResponse`
/// stays `success: true` for any applied command), so a follower replaying a
/// forwarded propose through this decoder must surface that pair as `Error`
/// — collapsing it to `Success` would report a CAS rejection as an insert
/// win (the zone-op journal's single-executor guarantee rides on this).
/// `LockResult` / `ValueResult` round-trip through `result`; commands with
/// no typed result collapse to `Success`, matching the old single-node path.
#[cfg(all(feature = "grpc", has_protos))]
fn proto_result_to_command_result(
    result: Option<proto::nexus::raft::RaftResponse>,
) -> crate::raft::CommandResult {
    use crate::raft::{CommandResult, HolderInfo, LockAcquireResult};
    use proto::nexus::raft::raft_response::Result as ProtoVariant;

    let Some(resp) = result else {
        return CommandResult::Success;
    };
    match resp.result {
        Some(ProtoVariant::CasVersion(current_version)) => CommandResult::CasResult {
            success: resp.success,
            current_version,
        },
        _ if !resp.success => CommandResult::Error(
            resp.error
                .unwrap_or_else(|| "raft command refused".to_string()),
        ),
        Some(ProtoVariant::LockResult(lr)) => {
            let holders = if lr.acquired {
                vec![HolderInfo {
                    lock_id: String::new(),
                    holder_info: lr.current_holder.clone().unwrap_or_default(),
                    acquired_at: 0,
                    expires_at: (lr.expires_at_ms / 1000) as u64,
                }]
            } else {
                Vec::new()
            };
            CommandResult::LockResult(LockAcquireResult {
                acquired: lr.acquired,
                current_holders: holders.len() as u32,
                max_holders: 0,
                holders,
            })
        }
        Some(ProtoVariant::ValueResult(bytes)) => CommandResult::Value(bytes),
        Some(ProtoVariant::MetadataResult(_)) | None => CommandResult::Success,
    }
}

// ---------------------------------------------------------------------------
// Re-export shared transport types from transport.
// These were previously defined locally but are now canonical in transport.
// The entire `transport` module is behind `#[cfg(feature = "grpc")]` in lib.rs,
// so `transport` is always available here.
// ---------------------------------------------------------------------------
#[cfg(feature = "grpc")]
pub use lib::transport_primitives::{
    hostname_to_node_id, ForeignCaAnchor, NodeAddress, PeerAddress, TlsConfig, TransportError,
};
#[cfg(feature = "grpc")]
pub type Result<T> = lib::transport_primitives::Result<T>;

#[cfg(all(feature = "grpc", has_protos))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplicaOpen {
    Existing,
    CreateIfVacant,
}

/// Where a new consensus history is completed before it takes the name `raft`.
#[cfg(all(feature = "grpc", has_protos))]
const HISTORY_STAGING: &str = ".raft-staged";

/// Open the consensus history before the state machine on both full replicas and
/// witnesses. An allocated replica must resume its original consensus history.
/// A vacant directory receives a new one, which `found` completes before it is
/// installed, so the name `raft` always holds a founded history.
/// `upgrade` says whether the history may leave the format the previous
/// release reads.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn open_zone_stores(
    zone_dir: &std::path::Path,
    mode: ReplicaOpen,
    upgrade: crate::raft::StorageUpgrade,
    found: impl FnOnce(&crate::raft::RaftStorage) -> Result<()>,
) -> Result<(crate::raft::RaftStorage, crate::storage::RedbStore)> {
    use crate::{raft::RaftStorage, storage::RedbStore};
    let raft_dir = zone_dir.join("raft");
    let history = RaftStorage::database_path(&raft_dir);
    let sm_path = zone_dir.join("sm");
    let inspect_error = |error| {
        TransportError::Connection(format!(
            "cannot inspect replica {}: {error}",
            zone_dir.display()
        ))
    };
    let existing = mode == ReplicaOpen::Existing
        || crate::raft::ZonePersistence::has_replica_record(zone_dir).map_err(inspect_error)?
        || sm_path.try_exists().map_err(inspect_error)?;
    if !existing {
        install_history(zone_dir, &raft_dir, &upgrade, found)?;
    }
    let raft = open_history(&history, RedbStore::open_existing(&history))?;
    let machine = RedbStore::open(&sm_path).map_err(|error| open_error(&sm_path, error))?;
    Ok((raft.governed_by(upgrade), machine))
}

/// Complete a new history in a private directory of the zone and install that
/// directory as `raft_dir`. A creation stopped at any point leaves no `raft_dir`.
#[cfg(all(feature = "grpc", has_protos))]
fn install_history(
    zone_dir: &std::path::Path,
    raft_dir: &std::path::Path,
    upgrade: &crate::raft::StorageUpgrade,
    found: impl FnOnce(&crate::raft::RaftStorage) -> Result<()>,
) -> Result<()> {
    use crate::{raft::RaftStorage, storage::RedbStore};
    let staging = zone_dir.join(HISTORY_STAGING);
    let staging_error = |error: std::io::Error| {
        TransportError::Connection(format!("cannot stage {}: {error}", raft_dir.display()))
    };
    // Only a creation that stopped before its installation leaves this directory.
    match std::fs::remove_dir_all(&staging) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(staging_error(error))
        }
        _ => {}
    }
    std::fs::create_dir_all(zone_dir).map_err(staging_error)?;
    std::fs::create_dir(&staging).map_err(staging_error)?;
    let staged = RaftStorage::database_path(&staging);
    let installed = open_history(&staged, RedbStore::open(&staged))
        // The history is closed when `found` returns, ahead of the rename.
        .and_then(|history| found(&history.governed_by(upgrade.clone())))
        .and_then(|()| {
            #[cfg(unix)]
            lib::file_durability::sync_directory(&staging).map_err(staging_error)?;
            lib::file_durability::install_new_directory(&staging, raft_dir).map_err(|error| {
                TransportError::Connection(format!(
                    "cannot install {}: {error}",
                    raft_dir.display()
                ))
            })?;
            #[cfg(unix)]
            lib::file_durability::sync_directory(zone_dir).map_err(staging_error)?;
            Ok(())
        });
    if installed.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    installed
}

#[cfg(all(feature = "grpc", has_protos))]
fn open_history(
    path: &std::path::Path,
    database: std::result::Result<crate::storage::RedbStore, crate::storage::StorageError>,
) -> Result<crate::raft::RaftStorage> {
    crate::raft::RaftStorage::new(database.map_err(|error| open_error(path, error))?)
        .map_err(|error| TransportError::Connection(format!("cannot open Raft history: {error}")))
}

#[cfg(all(feature = "grpc", has_protos))]
fn open_error(path: &std::path::Path, error: crate::storage::StorageError) -> TransportError {
    if error.is_data_dir_locked() {
        TransportError::DataDirLocked(path.display().to_string())
    } else {
        TransportError::Connection(format!("cannot open {}: {error}", path.display()))
    }
}

/// A started zone: its route book and the tasks that run it.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) struct StartedZone {
    pub(crate) peers: SharedPeerMap,
    pub(crate) tasks: ZoneTasks,
}

/// The tasks that run one zone on this node: the transport loop, which owns
/// the zone's driver and with it the raft storage and state machine, and —
/// when the member registers — its member-address registration.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) struct ZoneTasks {
    lifetime: tokio::sync::watch::Sender<bool>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    transport: tokio::task::JoinHandle<()>,
    registration: Option<tokio::task::JoinHandle<()>>,
    completion: tokio::sync::watch::Receiver<bool>,
}

#[cfg(all(feature = "grpc", has_protos))]
impl ZoneTasks {
    /// Register work that must release its database handles before zone removal.
    pub(crate) fn spawn<F: std::future::Future<Output = ()> + Send + 'static>(
        &self,
        runtime: &tokio::runtime::Handle,
        run: impl FnOnce(tokio::sync::watch::Receiver<bool>) -> F,
    ) -> tokio::task::JoinHandle<()> {
        let lifetime = self.lifetime.clone();
        let work = run(self.shutdown_tx.subscribe());
        runtime.spawn(async move {
            let _lifetime = lifetime;
            work.await;
        })
    }

    /// Observe task lifetimes before extracting a zone for removal.
    pub(crate) fn completion(&self) -> tokio::sync::watch::Receiver<bool> {
        self.completion.clone()
    }

    /// Signal shutdown; completion remains observable if a waiter is cancelled.
    pub(crate) fn stop(self) -> ZonesStopped {
        let _ = self.shutdown_tx.send(true);
        let Self {
            transport,
            registration,
            completion,
            ..
        } = self;
        // Dropping JoinHandles detaches the signalled tasks. Their captured
        // completion senders close only after they release their resources.
        drop((transport, registration));
        ZonesStopped::from_completions(vec![completion])
    }
}

/// Zones told to stop. Each waiter observes the same task lifetimes, so a
/// cancelled waiter cannot make another report that live storage is released.
#[cfg(all(feature = "grpc", has_protos))]
#[must_use = "await `released()` before reopening the zones' data directories"]
pub struct ZonesStopped {
    completions: Vec<tokio::sync::watch::Receiver<bool>>,
}

#[cfg(all(feature = "grpc", has_protos))]
impl ZonesStopped {
    pub(crate) fn from_completions(completions: Vec<tokio::sync::watch::Receiver<bool>>) -> Self {
        Self { completions }
    }

    /// Wait until all originally captured tasks and removals have finished.
    pub async fn released(self) {
        for mut completion in self.completions {
            while completion.changed().await.is_ok() {}
        }
    }
}

#[cfg(all(feature = "grpc", has_protos))]
impl FromIterator<ZonesStopped> for ZonesStopped {
    fn from_iter<I: IntoIterator<Item = ZonesStopped>>(stopped: I) -> Self {
        Self::from_completions(
            stopped
                .into_iter()
                .flat_map(|zone| zone.completions)
                .collect(),
        )
    }
}

/// Run a zone's consensus on this node. Every zone start — data node and
/// witness alike — goes through here, so every member gets the same parts: a
/// route book shared by `driver`, the transport loop and the leader
/// forwarding of `handle`; a transport loop that advertises `advertise`; and,
/// in a managed zone whose member advertises an address, the member-address
/// registration (`docs/member-address.md`) with `seeds` as its fallback
/// `Propose` targets.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn start_zone<S: crate::raft::StateMachine + 'static>(
    handle: &mut crate::raft::ZoneConsensus<S>,
    mut driver: crate::raft::ZoneConsensusDriver<S>,
    zone_id: &str,
    tls: &lib::transport_primitives::SharedTlsConfig,
    advertise: String,
    seeds: Vec<NodeAddress>,
    runtime_handle: &tokio::runtime::Handle,
) -> StartedZone {
    let peers: SharedPeerMap =
        std::sync::Arc::new(std::sync::RwLock::new(PeerMap::new(handle.id())));
    driver.set_peer_map(peers.clone(), tls.snapshot().uses_tls());
    let client_config = ClientConfig {
        tls: tls.clone(),
        ..Default::default()
    };
    handle.set_forward_ctx(
        RaftClientPool::with_config(client_config),
        peers.clone(),
        zone_id.to_string(),
    );
    let transport_loop = TransportLoop::new(
        driver,
        peers.clone(),
        RaftClientPool::with_config(transport_loop::client_config(tls.clone())),
    )
    .with_zone_id(zone_id.to_string())
    .with_self_address(advertise.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (task_lifetime, task_completion) = tokio::sync::watch::channel(false);
    // The fixed local root has no network members.
    let registration = (handle.config().membership_policy
        == crate::raft::MembershipPolicy::Managed
        && !advertise.is_empty())
    .then(|| {
        let registration = handle.clone().register_member_address(
            crate::raft::MemberRegistration { advertise, seeds },
            shutdown_rx.clone(),
        );
        let lifetime = task_lifetime.clone();
        runtime_handle.spawn(async move {
            let _lifetime = lifetime;
            registration.await;
        })
    });
    let transport_lifetime = task_lifetime.clone();
    let transport_handle = runtime_handle.spawn(async move {
        let _lifetime = transport_lifetime;
        transport_loop.run(shutdown_rx).await;
    });
    StartedZone {
        peers,
        tasks: ZoneTasks {
            lifetime: task_lifetime,
            shutdown_tx,
            transport: transport_handle,
            registration,
            completion: task_completion,
        },
    }
}

/// Record `address`, the advertise address `peer_id` stated on an
/// authenticated inbound message or registration, in `peers`' observed
/// layer. A bare `host:port` is schemed by this node's own TLS posture
/// (`use_tls`): under mTLS a plaintext dial cannot complete the handshake.
/// Returns `true` if the route changed; an empty address or id changes
/// nothing.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn observe_sender(
    peers: &SharedPeerMap,
    peer_id: u64,
    address: &str,
    use_tls: bool,
) -> bool {
    if address.is_empty() || peer_id == 0 {
        return false;
    }
    let Ok(mut route) = NodeAddress::parse(address, use_tls) else {
        return false;
    };
    route.id = peer_id;
    peers.write().unwrap().observe(peer_id, route)
}

/// The transport route book for one zone — how this node dials each OTHER
/// member. A cache derived from two sources (`docs/member-address.md`):
///
/// * **registered** — the zone's applied member-address records, replaced
///   wholesale by the zone's consensus driver from its state machine
///   ([`Self::set_registered`]); nothing else writes this layer;
/// * **observed** — the `sender_address` of authenticated inbound Raft
///   messages ([`Self::observe`]), held in memory only. An id's observation is
///   cleared when its registered record changes.
///
/// [`Self::route`] prefers the observation, then the record. Self is never a
/// peer: this type owns `self_id` and both writers drop a self-entry.
/// A bound driver supplies its existing applied membership view. Observations
/// remain routing hints and cannot make a removed member routable again.
#[derive(Debug)]
pub struct PeerMap {
    self_id: u64,
    registered: std::collections::HashMap<u64, NodeAddress>,
    observed: std::collections::HashMap<u64, NodeAddress>,
    #[cfg(all(feature = "grpc", has_protos))]
    membership: Option<std::sync::Arc<parking_lot::RwLock<crate::raft::MembershipSnapshot>>>,
}

impl PeerMap {
    /// Empty book for the node identified by `self_id`.
    pub fn new(self_id: u64) -> Self {
        Self {
            self_id,
            registered: std::collections::HashMap::new(),
            observed: std::collections::HashMap::new(),
            #[cfg(all(feature = "grpc", has_protos))]
            membership: None,
        }
    }

    /// The dial address for `id`: its observation, else its record.
    #[inline]
    pub fn route(&self, id: u64) -> Option<&NodeAddress> {
        #[cfg(all(feature = "grpc", has_protos))]
        if self
            .membership
            .as_ref()
            .is_some_and(|view| !view.read().permits_route(id))
        {
            return None;
        }
        self.cached_route(id)
    }

    /// The selected member supplies the TLS identity; the route supplies its endpoint.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn member_address(&self, member: u64) -> Option<NodeAddress> {
        self.route(member)
            .map(|route| NodeAddress::new(member, route.endpoint.clone()))
    }

    fn cached_route(&self, id: u64) -> Option<&NodeAddress> {
        self.observed.get(&id).or_else(|| self.registered.get(&id))
    }

    /// Every routed peer once, as `(id, route)`.
    pub fn routes(&self) -> impl Iterator<Item = (u64, &NodeAddress)> {
        let routes = self
            .observed
            .iter()
            .map(|(id, address)| (*id, address))
            .chain(
                self.registered
                    .iter()
                    .filter(|(id, _)| !self.observed.contains_key(id))
                    .map(|(id, address)| (*id, address)),
            );
        #[cfg(all(feature = "grpc", has_protos))]
        let routes = {
            let membership = self.membership.as_ref().map(|view| view.read());
            routes.filter(move |(id, _)| {
                membership
                    .as_ref()
                    .is_none_or(|view| view.permits_route(*id))
            })
        };
        routes
    }

    /// Whether no peer is routed.
    pub fn is_empty(&self) -> bool {
        self.routes().next().is_none()
    }

    /// Number of routed peers.
    pub fn len(&self) -> usize {
        self.routes().count()
    }

    /// Clone out the routes (self excluded by the invariant).
    pub fn snapshot(&self) -> std::collections::HashMap<u64, NodeAddress> {
        self.routes()
            .map(|(id, address)| (id, address.clone()))
            .collect()
    }

    /// Bind the driver's existing read view; do not copy membership into routes.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn set_membership_view(
        &mut self,
        membership: std::sync::Arc<parking_lot::RwLock<crate::raft::MembershipSnapshot>>,
    ) {
        self.membership = Some(membership);
    }

    /// Replace the registered layer with `records` — the zone driver's only
    /// write, made from the applied member-address records. A self-entry is
    /// dropped, and every id whose record changed loses its observation.
    pub(crate) fn set_registered(
        &mut self,
        mut records: std::collections::HashMap<u64, NodeAddress>,
    ) {
        records.remove(&self.self_id);
        let observed = &mut self.observed;
        for (id, address) in &records {
            if self.registered.get(id) != Some(address) {
                observed.remove(id);
            }
        }
        for id in self.registered.keys() {
            if !records.contains_key(id) {
                observed.remove(id);
            }
        }
        self.registered = records;
    }

    /// Record `address` observed for `id` on an authenticated inbound
    /// message. Returns `true` if the route changed; a self-entry, or an
    /// address the route already has, changes nothing.
    pub fn observe(&mut self, id: u64, address: NodeAddress) -> bool {
        if id == self.self_id
            || self
                .cached_route(id)
                .is_some_and(|route| route.endpoint == address.endpoint)
        {
            return false;
        }
        self.observed.insert(id, address);
        true
    }
}

/// Shared route book: written by its zone's driver (registered layer) and by
/// inbound authentication (observed layer), read by every send path.
///
/// Uses `std::sync::RwLock` (not tokio) because:
/// - Read/write operations are very fast (HashMap insert/lookup)
/// - Accessed from both sync (DashMap guard) and async (transport loop) contexts
/// - Write-rarely, read-often pattern — no contention in practice
pub type SharedPeerMap = std::sync::Arc<std::sync::RwLock<PeerMap>>;

// Re-export generated types when grpc feature is enabled and protos were compiled
#[cfg(all(feature = "grpc", has_protos))]
pub mod proto {
    //! Generated protobuf types and gRPC services.
    //!
    //! This module contains the Rust types generated from proto files.
    //! Structure mirrors the proto package hierarchy:
    //!   - nexus::core - FileMetadata, PaginatedResult
    //!   - nexus::raft - ZoneTransportService, ZoneApiService, commands, transport messages

    include!("proto_binding.rs");

    /// Core types (FileMetadata, etc.)
    pub mod nexus {
        pub mod core {
            include!(concat!(env!("OUT_DIR"), "/nexus.core.rs"));
        }
        #[allow(
            clippy::large_enum_variant,
            reason = "generated proto code; will configure prost boxing when variants are stabilized"
        )]
        pub mod raft {
            include!(concat!(env!("OUT_DIR"), "/nexus.raft.rs"));
        }
    }

    // Re-export for convenience
    pub use nexus::core::*;
    pub use nexus::raft::*;

    impl From<crate::raft::MemberReader> for StorageReader {
        fn from(reader: crate::raft::MemberReader) -> Self {
            use crate::raft::MemberReader;
            match reader {
                MemberReader::Files => Self::FileBodiesV7,
                MemberReader::MountReferences => Self::ManagedMountTargetV1,
                MemberReader::ParentMounts => Self::ManagedMountParentV1,
                MemberReader::MountReceipts => Self::MountReceipts,
                MemberReader::MountDeclarations => Self::MountDeclarations,
                MemberReader::MountWithdrawals => Self::MountWithdrawals,
                MemberReader::PrivateMounts => Self::PrivateMounts,
                MemberReader::OriginalMountTarget => Self::OriginalMountTarget,
                MemberReader::OriginalMountAdoption => Self::OriginalMountAdoption,
                MemberReader::OriginalMountReconciliation => Self::OriginalMountReconciliation,
                MemberReader::FoundingMountGrants => Self::FoundingMountGrants,
                MemberReader::MountUnlink => Self::MountUnlink,
                MemberReader::MountReplacement => Self::MountReplacement,
                MemberReader::MetadataPresence => Self::MetadataPresence,
            }
        }
    }
}

// Tests for PeerAddress, NodeAddress, hostname_to_node_id now live in transport.

#[cfg(test)]
mod peer_map_tests {
    use super::{NodeAddress, PeerMap};
    use std::collections::HashMap;

    const SELF_ID: u64 = 1001;

    fn addr(id: u64, port: u16) -> NodeAddress {
        NodeAddress::new(id, format!("http://node-{id}:{port}"))
    }

    fn records(entries: &[(u64, u16)]) -> HashMap<u64, NodeAddress> {
        entries
            .iter()
            .map(|&(id, port)| (id, addr(id, port)))
            .collect()
    }

    #[test]
    fn an_observation_outranks_the_record_until_the_record_changes() {
        let mut m = PeerMap::new(SELF_ID);
        m.set_registered(records(&[(2002, 9000), (3003, 9000)]));
        assert_eq!(m.route(2002), Some(&addr(2002, 9000)));

        assert!(m.observe(2002, addr(2002, 9100)), "a new address routes");
        assert_eq!(m.route(2002), Some(&addr(2002, 9100)));
        assert!(!m.observe(2002, addr(2002, 9100)), "repeat is unchanged");
        assert_eq!(m.len(), 2, "each peer routes once");

        // Re-installing identical records keeps the observation.
        m.set_registered(records(&[(2002, 9000), (3003, 9000)]));
        assert_eq!(m.route(2002), Some(&addr(2002, 9100)));

        // A changed record clears that peer's observation, and only that one.
        assert!(m.observe(3003, addr(3003, 9300)));
        m.set_registered(records(&[(2002, 9200), (3003, 9000)]));
        assert_eq!(m.route(2002), Some(&addr(2002, 9200)));
        assert_eq!(m.route(3003), Some(&addr(3003, 9300)));

        // A removed record clears its observation too.
        m.set_registered(records(&[(2002, 9200)]));
        assert_eq!(m.route(3003), None);
        assert_eq!(m.snapshot(), records(&[(2002, 9200)]));
    }

    #[test]
    fn self_is_never_a_peer() {
        let mut m = PeerMap::new(SELF_ID);
        assert!(!m.observe(SELF_ID, addr(SELF_ID, 9000)));
        m.set_registered(records(&[(SELF_ID, 9000), (2002, 9000)]));
        assert_eq!(m.route(SELF_ID), None);
        assert_eq!(m.len(), 1);
        assert!(!m.snapshot().contains_key(&SELF_ID));
    }

    #[test]
    fn an_observation_routes_a_peer_without_a_record() {
        let mut m = PeerMap::new(SELF_ID);
        assert!(m.is_empty());
        assert!(m.observe(4004, addr(4004, 9000)));
        assert!(!m.is_empty());
        assert_eq!(m.route(4004), Some(&addr(4004, 9000)));
        // An observation equal to the record adds nothing to hold.
        m.set_registered(records(&[(5005, 9000)]));
        assert!(!m.observe(5005, addr(5005, 9000)));
        assert_eq!(m.len(), 2);
    }

    /// Data nodes and witnesses observe senders through one function, which
    /// schemes a bare advertise address by the local TLS posture.
    #[cfg(all(feature = "grpc", has_protos))]
    #[test]
    fn an_observed_sender_is_schemed_by_the_local_tls_posture() {
        let peers: super::SharedPeerMap =
            std::sync::Arc::new(std::sync::RwLock::new(PeerMap::new(SELF_ID)));
        assert!(super::observe_sender(&peers, 7, "nexus-7:2126", true));
        assert_eq!(
            peers
                .read()
                .unwrap()
                .route(7)
                .map(|route| route.endpoint.clone()),
            Some("https://nexus-7:2126".to_string())
        );
        assert!(
            !super::observe_sender(&peers, 7, "https://nexus-7:2126", true),
            "the route it already has changes nothing"
        );
        assert!(!super::observe_sender(&peers, 0, "nexus-0:2126", true));
        assert!(!super::observe_sender(&peers, 8, "", true));
        assert!(!super::observe_sender(
            &peers,
            SELF_ID,
            "nexus-1:2126",
            true
        ));
        assert_eq!(peers.read().unwrap().len(), 1);
    }
}

#[cfg(all(test, feature = "grpc", has_protos))]
mod proposal_client_tests;

#[cfg(all(test, feature = "grpc", has_protos))]
mod decode_tests {
    use super::proto::nexus::raft::RaftResponse;
    use super::proto_result_to_command_result;
    use crate::raft::CommandResult;

    #[test]
    fn inner_refusal_decodes_to_error() {
        // The exact shape command_result_to_proto emits for
        // CommandResult::Error: inner success:false + error, no typed result
        // (the outer ProposeResponse stays success:true for any applied
        // command). A follower replaying a forwarded CAS conflict through
        // this decoder must see the refusal — collapsing it to Success would
        // claim the insert and defeat the journal's single-executor grant.
        let resp = RaftResponse {
            success: false,
            error: Some("control state z/k already exists".to_string()),
            result: None,
        };
        let decoded = proto_result_to_command_result(Some(resp));
        assert!(matches!(
            decoded,
            CommandResult::Error(ref e) if e == "control state z/k already exists"
        ));
    }

    #[test]
    fn absent_result_decodes_to_success() {
        let resp = RaftResponse {
            success: true,
            error: None,
            result: None,
        };
        assert!(matches!(
            proto_result_to_command_result(Some(resp)),
            CommandResult::Success
        ));
        // No inner response at all — the old single-node shape.
        assert!(matches!(
            proto_result_to_command_result(None),
            CommandResult::Success
        ));
    }

    /// Absence of `applied_index` is "not reported", never index 0: a leader
    /// that predates the field leaves it off the wire, and a follower that
    /// read it as 0 would call the write visible before applying it.
    #[test]
    fn a_success_without_applied_index_reports_the_index_unknown() {
        use super::decode_propose_response;
        use super::proto::nexus::raft::ProposeResponse;
        use prost::Message as _;

        let success = |applied_index| ProposeResponse {
            rejected_before_submission: false,
            success: true,
            error: None,
            leader_address: None,
            result: Some(RaftResponse {
                success: true,
                error: None,
                result: None,
            }),
            applied_index,
        };
        assert_eq!(
            decode_propose_response(success(Some(17))).unwrap().index,
            Some(17)
        );
        assert_eq!(decode_propose_response(success(None)).unwrap().index, None);

        // What a leader that predates the field puts on the wire: the same
        // response with no field 5 at all.
        let old_leader = success(None).encode_to_vec();
        let decoded = ProposeResponse::decode(old_leader.as_slice()).unwrap();
        assert_eq!(decoded.applied_index, None);
        assert_eq!(decode_propose_response(decoded).unwrap().index, None);
        // An explicit 0 is still an index: proto3 `optional` keeps presence.
        let zero = ProposeResponse::decode(success(Some(0)).encode_to_vec().as_slice()).unwrap();
        assert_eq!(zero.applied_index, Some(0));
    }

    #[test]
    fn only_an_explicit_consistent_refusal_proves_non_submission() {
        use super::decode_propose_response;
        use super::proto::nexus::raft::ProposeResponse;
        use crate::raft::RaftError;
        use prost::Message;
        let refused = ProposeResponse {
            error: Some("reader qualification is incomplete".into()),
            rejected_before_submission: true,
            ..Default::default()
        };
        let wire = refused.encode_to_vec();
        let live = ProposeResponse::decode(wire.as_slice()).unwrap();
        assert!(matches!(
            decode_propose_response(live),
            Err(RaftError::ProposalRejected(_))
        ));
        for reply in [
            ProposeResponse {
                rejected_before_submission: false,
                ..refused.clone()
            },
            ProposeResponse {
                success: true,
                ..refused.clone()
            },
            ProposeResponse {
                applied_index: Some(0),
                ..refused.clone()
            },
            ProposeResponse {
                result: Some(Default::default()),
                ..refused.clone()
            },
            ProposeResponse {
                leader_address: Some("peer".into()),
                ..refused.clone()
            },
            ProposeResponse {
                error: None,
                ..refused
            },
        ] {
            assert!(decode_propose_response(reply)
                .unwrap_err()
                .proposal_outcome_unknown());
        }
    }

    #[test]
    fn only_a_definite_pre_submission_refusal_can_redirect_a_write() {
        use super::proto::nexus::raft::ProposeResponse;
        use super::{decode_propose_response, NOT_LEADER_ERROR};
        use crate::raft::RaftError;

        let refused = ProposeResponse {
            rejected_before_submission: false,
            success: false,
            error: Some(NOT_LEADER_ERROR.into()),
            leader_address: Some("127.0.0.1:9000".into()),
            result: None,
            applied_index: None,
        };
        let error = decode_propose_response(refused.clone()).unwrap_err();
        assert!(
            matches!(error, RaftError::NotLeader { leader_hint: Some(ref address) }
            if address == "127.0.0.1:9000")
        );
        for response in [
            ProposeResponse {
                error: Some("Proposal failed: not leader after an uncertain operation".into()),
                ..refused.clone()
            },
            ProposeResponse {
                applied_index: Some(42),
                ..refused.clone()
            },
            ProposeResponse {
                result: Some(RaftResponse {
                    success: true,
                    error: None,
                    result: None,
                }),
                ..refused
            },
        ] {
            let error = decode_propose_response(response).unwrap_err();
            assert!(!matches!(error, RaftError::NotLeader { .. }));
            assert!(error.proposal_outcome_unknown());
        }
    }
}

#[cfg(all(test, feature = "grpc", has_protos))]
mod connect_failure_tests {
    use super::{forward_propose, propose_to, NodeAddress, RaftClientPool};
    use crate::raft::{Command, RaftError};
    use std::time::Duration;

    /// An endpoint nothing listens on: bound to learn a free port, then closed.
    fn closed_endpoint() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{address}")
    }

    fn command() -> Command {
        Command::SetMetadata {
            key: "/never-sent".into(),
            value: b"value".to_vec(),
        }
    }

    /// A leader whose port refuses the connection received nothing: the forward
    /// is not submitted, not an unknown outcome, and not a leadership answer.
    /// Nothing is cached for the next forward to reuse.
    #[tokio::test]
    async fn a_forward_whose_connection_never_came_up_was_not_submitted() {
        let endpoint = closed_endpoint();
        let leader = NodeAddress::new(2, endpoint.clone());
        let cached = tokio::sync::Mutex::new(None);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let error = forward_propose(
            &RaftClientPool::new(),
            &leader,
            &command(),
            "zone",
            deadline,
            &cached,
        )
        .await
        .unwrap_err();
        match &error {
            RaftError::NotSubmitted {
                endpoint: dialed, ..
            } => assert_eq!(*dialed, endpoint),
            other => panic!("a refused connection must be not submitted, got {other:?}"),
        }
        assert!(!error.proposal_outcome_unknown(), "{error}");
        assert!(error.to_string().contains("nothing was sent"), "{error}");
        assert!(cached.lock().await.is_none(), "no channel was established");
    }

    /// The control-write path dials the same way and reports the same fact.
    #[tokio::test]
    async fn a_direct_proposal_whose_connection_never_came_up_was_not_submitted() {
        let endpoint = closed_endpoint();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let error = propose_to(
            &super::ClientConfig::default(),
            &endpoint,
            &command(),
            "zone",
            deadline,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, RaftError::NotSubmitted { .. }),
            "a refused connection must be not submitted, got {error:?}"
        );
        assert!(!error.proposal_outcome_unknown(), "{error}");
    }
}
