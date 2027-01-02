//! Pure-Rust `ZoneManager` — multi-zone raft registry owner.
//!
//! Kernel-internal: the kernel crate owns an `Arc<ZoneManager>` and
//! reads env vars at `Kernel::new()` time to bootstrap federation.
//! Never exposed to Python.

#![cfg(all(feature = "grpc", has_protos))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

#[allow(unused_imports)]
use crate::raft::StateMachine;
use crate::raft::{
    Command, CommandResult, FullStateMachine, RaftError, Result, ZoneConsensus, ZoneLoadPolicy,
    ZoneRaftRegistry,
};
use crate::transport::{
    call_delete_zone, call_join_cluster, hostname_to_node_id, NodeAddress, RaftGrpcServer,
    ServerConfig, TlsConfig,
};
use crate::zone_handle::ZoneHandle;
use lib::rt::block_on_via as bridge_block_on;
use lib::rt::OwnedRuntime;
use lib::transport_primitives::SharedTlsConfig;

mod joined_mounts;
mod mount_release_worker;
mod mount_withdrawal;
mod share;
mod static_mounts;

// ── Federation mount helpers ─────────────────────────────────────────

/// DirEntryType codes — must match proto/nexus/core/metadata.proto and
/// Python constants in `src/nexus/contracts/metadata.py`.
pub(crate) const DT_REG: i32 = 0;
pub(crate) const DT_DIR: i32 = 1;
pub(crate) const DT_MOUNT: i32 = 2;

pub(crate) use crate::raft::mount_references::{decode_links_count, I_LINKS_COUNT_KEY};

pub(crate) fn read_links_count(state: &FullStateMachine) -> Result<i64> {
    decode_links_count(state.get_metadata(I_LINKS_COUNT_KEY)?.as_deref())
}

/// Encode a minimal `FileMetadata` proto for federation mount writes.
pub(crate) fn encode_file_metadata(
    path: &str,
    entry_type: i32,
    zone_id: &str,
    target_zone_id: &str,
) -> Vec<u8> {
    use crate::transport::proto::nexus::core::FileMetadata as ProtoFileMetadata;
    use prost::Message;

    let proto = ProtoFileMetadata {
        path: path.to_string(),
        entry_type,
        zone_id: zone_id.to_string(),
        target_zone_id: target_zone_id.to_string(),
        ..Default::default()
    };
    proto.encode_to_vec()
}

/// Encode a DT_MOUNT record, including WHICH subtree of the target zone it
/// exposes.
///
/// Separate from [`encode_file_metadata`] rather than a fifth positional
/// argument on it: of that function's eight callers only two write a mount, so
/// the other six would be passing `""` for a field that has no meaning for a
/// directory — and `encode_file_metadata(p, DT_DIR, z, "", "")` reads as two
/// mistakes rather than one intent.
///
/// `target_subtree` is `"/"` for the whole zone. A mount DECLARES it; deriving
/// it from `path` would make two nodes that mount one zone at different local
/// paths disagree about that zone's keys, which `join <peer>:/<zone> <local>`
/// permits.
pub use crate::raft::MountDecl;

pub(crate) fn encode_mount_metadata(
    path: &str,
    parent_zone_id: &str,
    target_zone_id: &str,
    target_subtree: &str,
) -> Vec<u8> {
    use crate::transport::proto::nexus::core::FileMetadata as ProtoFileMetadata;
    use prost::Message;

    let proto = ProtoFileMetadata {
        path: path.to_string(),
        entry_type: DT_MOUNT,
        zone_id: parent_zone_id.to_string(),
        target_zone_id: target_zone_id.to_string(),
        target_subtree: target_subtree.to_string(),
        ..Default::default()
    };
    proto.encode_to_vec()
}

/// Compare a declaration to the stored route without rewriting its metadata.
/// An empty subtree in a same-zone row can designate a local driver.
pub(crate) fn mount_points_to(
    row: &crate::transport::proto::nexus::core::FileMetadata,
    parent: &str,
    target: &str,
    subtree: &str,
) -> bool {
    use crate::zone_meta_store::subtree_or_whole_zone;

    if row.entry_type != DT_MOUNT || row.target_zone_id != target {
        return false;
    }
    if parent == target {
        return row.target_subtree == subtree;
    }
    subtree_or_whole_zone(&row.target_subtree) == subtree_or_whole_zone(subtree)
}

/// Decode `FileMetadata` proto bytes.
pub(crate) fn decode_file_metadata(
    bytes: &[u8],
) -> std::result::Result<crate::transport::proto::nexus::core::FileMetadata, prost::DecodeError> {
    use crate::transport::proto::nexus::core::FileMetadata as ProtoFileMetadata;
    use prost::Message;
    ProtoFileMetadata::decode(bytes)
}

/// One normalizer so a subtree means the same thing to every caller: trailing slashes
/// are noise (`/agents/` and `/agents` are one subtree), and `""` means the whole zone —
/// which only `"/"` may ask for, because an empty argument anywhere else is a caller
/// that lost its path, not a request to share everything.
fn normalize_subtree_prefix(prefix: &str) -> Result<String> {
    let normalized = prefix.trim_end_matches('/').to_string();
    if normalized.is_empty() && prefix != "/" {
        return Err(RaftError::InvalidState(format!(
            "subtree prefix is empty (got '{prefix}')"
        )));
    }
    Ok(normalized)
}

fn plain_mount_entry(
    handle: &tokio::runtime::Handle,
    parent_node: &ZoneConsensus<FullStateMachine>,
    path: &str,
) -> Result<Option<crate::transport::proto::nexus::core::FileMetadata>> {
    plain_mount_image(handle, parent_node, path)?
        .map(|bytes| decode_file_metadata(&bytes))
        .transpose()
        .map_err(|e| RaftError::Storage(format!("decode mount point {path}: {e}")))
}

fn plain_mount_image(
    handle: &tokio::runtime::Handle,
    parent_node: &ZoneConsensus<FullStateMachine>,
    path: &str,
) -> Result<Option<Vec<u8>>> {
    bridge_block_on(
        handle,
        parent_node.confirmed_unless_released(|sm| {
            if sm.mount_parent_identity()?.is_some() {
                return Err(RaftError::InvalidState(
                    "qualified parent requires an enrolled mount target".into(),
                ));
            }
            sm.get_metadata(path)
        }),
    )
}

fn propose_set_metadata(
    handle: &tokio::runtime::Handle,
    node: &ZoneConsensus<FullStateMachine>,
    key: &str,
    value: Vec<u8>,
) -> Result<()> {
    let cmd = Command::SetMetadata {
        key: key.to_string(),
        value,
    };
    match bridge_block_on(handle, node.propose(cmd))? {
        CommandResult::Success | CommandResult::Value(_) => Ok(()),
        CommandResult::Error(e) => Err(RaftError::Raft(e)),
        other => Err(RaftError::InvalidState(format!(
            "unexpected propose result: {:?}",
            other
        ))),
    }
}

pub(crate) fn propose_delete_metadata(
    handle: &tokio::runtime::Handle,
    node: &ZoneConsensus<FullStateMachine>,
    key: &str,
) -> Result<()> {
    let cmd = Command::DeleteMetadata {
        key: key.to_string(),
    };
    match bridge_block_on(handle, node.propose(cmd))? {
        CommandResult::Success | CommandResult::Value(_) => Ok(()),
        CommandResult::Error(e) => Err(RaftError::Raft(e)),
        other => Err(RaftError::InvalidState(format!(
            "unexpected propose result: {:?}",
            other
        ))),
    }
}

fn propose_adjust_counter(
    handle: &tokio::runtime::Handle,
    node: &ZoneConsensus<FullStateMachine>,
    key: &str,
    delta: i64,
) -> Result<i64> {
    let cmd = Command::AdjustCounter {
        key: key.to_string(),
        delta,
    };
    match bridge_block_on(handle, node.propose(cmd))? {
        CommandResult::Value(bytes) => {
            let arr: [u8; 8] = bytes.try_into().map_err(|_| {
                RaftError::InvalidState("invalid counter value encoding".to_string())
            })?;
            Ok(i64::from_be_bytes(arr))
        }
        // Forwarded to leader over gRPC: RaftResponse drops the
        // counter bytes, so the apply's Value(new_count) comes back
        // as Success. The counter mutation did land in state; we
        // just don't know the new value.
        CommandResult::Success => Ok(i64::MIN),
        CommandResult::Error(e) => Err(RaftError::Raft(e)),
        other => Err(RaftError::InvalidState(format!(
            "unexpected counter result: {:?}",
            other
        ))),
    }
}

// ── ZoneManager ─────────────────────────────────────────────────────

/// Aggregate cluster status for one zone — flat dict fields.
/// Returned by [`ZoneManager::cluster_status`].
#[derive(Debug, Clone)]
pub struct ClusterStatus {
    pub zone_id: String,
    pub node_id: u64,
    pub has_store: bool,
    pub is_leader: bool,
    pub leader_id: u64,
    pub term: u64,
    pub commit_index: u64,
    pub applied_index: u64,
    pub voter_count: usize,
    pub witness_count: usize,
    /// Milliseconds since this node last heard from its current leader —
    /// 0 on the leader, `None` before the first contact. Memory only.
    pub leader_contact_age_ms: Option<u64>,
    /// Replication progress: per-peer on the leader, the leader's commit
    /// index and this replica's stall on a follower. Memory only.
    pub replication: crate::raft::ReplicationStatus,
}

/// Local presence ladder for a zone — see [`ZoneManager::zone_presence`].
/// The proto-side enum (`ZoneStatusResponse::Presence`) adds `DELETED` on
/// top of this via the deletion registry; the raft layer answers local
/// facts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZonePresence {
    /// Hosted in the catalog AND the raft runtime is live here.
    Resident,
    /// Catalogued as hosted, runtime not currently materialized (cold).
    HostedNotResident,
    /// This node has no knowledge of the zone at all.
    LocalNotFound,
}

/// TLS configuration for a `ZoneManager` (all three fields required together).
#[derive(Debug, Clone)]
pub struct TlsFiles {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_path: PathBuf,
    /// CA private key read once at startup for server-side cert signing
    /// during `JoinCluster` RPC handling.
    pub ca_key_path: Option<PathBuf>,
    /// SHA-256 hash of the join token password for verifying
    /// incoming `JoinCluster` requests.
    pub join_token_hash: Option<String>,
}

impl TlsFiles {
    fn load(&self) -> Result<TlsConfig> {
        let read = |path: &std::path::Path, kind| {
            std::fs::read(path).map_err(|error| {
                RaftError::Config(format!(
                    "Failed to read TLS {kind} '{}': {error}",
                    path.display()
                ))
            })
        };
        Ok(TlsConfig {
            cert_pem: read(&self.cert_path, "cert")?,
            key_pem: read(&self.key_path, "key")?,
            ca_pem: read(&self.ca_path, "CA")?,
        })
    }
}

fn load_tls_source(files: Option<&TlsFiles>) -> Result<SharedTlsConfig> {
    Ok(SharedTlsConfig::new(files.map(TlsFiles::load).transpose()?))
}

/// Is this bind failure "somebody else already has the address"?
///
/// Walks the source chain to an `io::Error` and reads its `kind`, rather than matching
/// the rendered message. The text is
/// `connection error: bind 0.0.0.0:2126: address already in use (os error 10048)` on
/// Windows and `(os error 98)` on Linux, so a string test would be platform-specific
/// and would go quiet the day tonic rewords it — while still compiling.
fn addr_in_use(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            return io.kind() == std::io::ErrorKind::AddrInUse;
        }
        cur = err.source();
    }
    false
}

/// Multi-zone raft registry owner (pure Rust, kernel-internal).
pub struct ZoneManager {
    /// Format selected when this listener explicitly founds a federation data zone.
    federation_origin: crate::raft::NewZone,
    pub(crate) mount_projection: Arc<kernel::vfs_router::MountProjection>,
    registry: Arc<ZoneRaftRegistry>,
    /// The runtime every zone's `transport_loop` and the gRPC server run on.
    ///
    /// [`OwnedRuntime`] because dropping a runtime from an async context panics, and
    /// this manager is built and dropped on both sides of that line — the daemon's
    /// `#[tokio::main]` and sync tooling — including the constructor's own error
    /// paths, which drop it before there is a `ZoneManager` to have a `Drop` impl.
    runtime: OwnedRuntime,
    shutdown_tx: tokio::sync::Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    /// The gRPC server task, joined by [`Self::shutdown`]: its in-flight
    /// handlers hold zone handles, and its listener holds the bind address.
    server_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    node_id: u64,
    /// Late-bindable slot the kernel populates with a `BlobFetcher`
    /// once its root mount backend is ready. Shared with the gRPC
    /// server so `ZoneApiService::read_blob` serves once the kernel
    /// installs an impl. Stays empty on slim / no-federation runtimes
    /// (the RPC is still advertised but returns `NotFound`).
    blob_fetcher_slot: crate::blob_fetcher::BlobFetcherSlot,
    search_capabilities_slot: crate::search_capabilities::SearchCapabilitiesSlot,
    /// Shared with the gRPC server so `ZoneApiService::mint_agent` can sign
    /// agent certs once the founder installs an `CaIssuer`. Empty on a
    /// joiner (not the CA holder) — the RPC returns success=false there.
    ca_issuer_slot: crate::ca_issuer::CaIssuerSlot,
    /// Shared with the gRPC server so `ZoneApiService::mint_key`/`revoke_key`
    /// can mint/revoke sk- credentials once the daemon installs a `KeyMinter`.
    /// Empty under `--no-tls` (no sk- plane).
    key_minter_slot: crate::key_minter::KeyMinterSlot,
    /// Shared with the gRPC server so `ZoneApiService::register_foreign_ca` (+
    /// siblings) can record cross-org CA anchors once the daemon installs a
    /// `ForeignCaRegistrar`. Empty under `--no-tls`.
    foreign_ca_registrar_slot: crate::foreign_ca_registrar::ForeignCaRegistrarSlot,
    session_mint_admin_slot: crate::session_mint_admin::SessionMintAdminSlot,
    agent_node_admin_slot: crate::agent_node_admin::AgentNodeAdminSlot,
    /// The federated mTLS client-cert verifier — the client-auth trust roots,
    /// hot-swappable so a foreign CA registered at runtime is trusted without a
    /// restart. Built eagerly from the cluster CA (the only root until the
    /// cross-org apply-observer calls `set_foreign_cas`); the SAME `Arc` is
    /// shared with the gRPC serve path and that observer. `None` under `--no-tls`.
    foreign_ca_verifier: Option<Arc<lib::transport_primitives::FederatedClientCertVerifier>>,
    /// Holders outside this manager that present the Node identity, told of
    /// every installed replacement.
    node_identity_holders: parking_lot::Mutex<Vec<NodeIdentityHolder>>,
    local_node_renewer_slot: crate::ca_issuer::LocalNodeRenewerSlot,
    /// Static topology mounts staged by `bootstrap_static`, drained
    /// incrementally by `apply_topology` as parent + target zones'
    /// leaders settle. BTreeMap so parent paths process before children.
    /// Empty when no static topology is configured.
    pending_mounts: parking_lot::Mutex<BTreeMap<String, MountDecl>>,
    local_zone_operation: parking_lot::Mutex<()>,
}

/// A holder of this Node's TLS identity outside the `ZoneManager` (an outbound
/// client with its own channel cache), handed each renewed identity.
pub type NodeIdentityHolder = Box<dyn Fn(&TlsConfig) + Send + Sync>;

#[derive(Clone, Copy)]
enum RuntimeProfile {
    Networked,
    NetworkedLocalRoot,
    IsolatedRoot,
}

/// Validated transport and a reserved listener, ready to open durable zones.
/// Dropping this value releases its socket. Opening consumes that same socket
/// and credential source, allowing callers to prepare before their own storage.
pub struct PreparedZoneManager {
    hostname: String,
    node_id: u64,
    peers: Vec<String>,
    tls: SharedTlsConfig,
    tls_config: Option<TlsConfig>,
    self_address: Option<String>,
    load_policy: ZoneLoadPolicy,
    profile: RuntimeProfile,
    bind_socket: std::net::SocketAddr,
    foreign_ca_verifier: Option<Arc<lib::transport_primitives::FederatedClientCertVerifier>>,
    prepared_listener: Option<(
        crate::transport::PreparedRaftListener,
        std::net::TcpListener,
    )>,
    storage_upgrade: bool,
}

impl PreparedZoneManager {
    #[allow(clippy::too_many_arguments)]
    fn prepare(
        hostname: &str,
        node_id: u64,
        peers: Vec<String>,
        bind_addr: &str,
        tls: SharedTlsConfig,
        self_address: Option<String>,
        load_policy: ZoneLoadPolicy,
        profile: RuntimeProfile,
    ) -> Result<Self> {
        // Initialize tracing once.
        static TRACING_INIT: std::sync::Once = std::sync::Once::new();
        TRACING_INIT.call_once(|| {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::from_default_env()
                        .add_directive("info".parse().unwrap()),
                )
                .try_init();
        });

        let initial = tls.snapshot();
        let tls_config = match profile {
            RuntimeProfile::NetworkedLocalRoot => initial.configured_material(),
            RuntimeProfile::Networked | RuntimeProfile::IsolatedRoot => initial.config(),
        }
        .map_err(|e| RaftError::Config(e.into()))?
        .cloned();
        if let Some(t) = &tls_config {
            let certificate_id = match profile {
                RuntimeProfile::NetworkedLocalRoot => {
                    let cert_der =
                        lib::transport_primitives::first_certificate_der(&t.cert_pem, "peer")
                            .map_err(RaftError::Config)?;
                    let ca_der =
                        lib::transport_primitives::first_certificate_der(&t.ca_pem, "cluster CA")
                            .map_err(RaftError::Config)?;
                    crate::transport::prepared_local_replication_id(&cert_der, &ca_der)
                }
                RuntimeProfile::Networked | RuntimeProfile::IsolatedRoot => {
                    crate::transport::local_node_identity(&t.cert_pem, &t.ca_pem)
                        .map(|identity| identity.node_id)
                }
            }
            .map_err(RaftError::Config)?;
            if certificate_id != node_id {
                return Err(RaftError::Config(format!(
                    "peer certificate identifies {certificate_id}, but the configured Raft Node ID is {node_id}"
                )));
            }
        }

        let bind_socket: std::net::SocketAddr = bind_addr.parse().map_err(|e| {
            RaftError::Config(format!("Invalid bind address '{}': {}", bind_addr, e))
        })?;

        // Prepare one trust snapshot and reserve the socket before storage opens.
        // Withdrawal after preparation is enforced by handshake and RPC admission.
        let foreign_ca_verifier = tls_config
            .as_ref()
            .map(|t| lib::transport_primitives::FederatedClientCertVerifier::new(&t.ca_pem))
            .transpose()
            .map_err(|e| RaftError::Config(format!("build client-cert verifier: {e}")))?;
        let prepared_listener = if matches!(profile, RuntimeProfile::IsolatedRoot) {
            None
        } else {
            let prepared = RaftGrpcServer::prepare_listener(
                tls.clone(),
                tls_config.as_ref(),
                foreign_ca_verifier.clone(),
            )
            .map_err(|e| RaftError::Config(format!("prepare gRPC listener: {e}")))?;
            let listener = std::net::TcpListener::bind(bind_socket)
                .and_then(|listener| {
                    listener.set_nonblocking(true)?;
                    Ok(listener)
                })
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::AddrInUse => {
                        RaftError::ListenerAddressInUse(bind_addr.to_owned())
                    }
                    _ => RaftError::Config(format!("bind gRPC listener {bind_addr}: {e}")),
                })?;
            Some((prepared, listener))
        };

        Ok(Self {
            hostname: hostname.to_owned(),
            node_id,
            peers,
            tls,
            tls_config,
            self_address,
            load_policy,
            profile,
            bind_socket,
            foreign_ca_verifier,
            prepared_listener,
            storage_upgrade: false,
        })
    }

    /// Let the node's stores leave the format the previous release reads.
    /// See [`ZoneRaftRegistry::allow_storage_upgrade`]. It is decided here,
    /// before a zone opens or a peer is served.
    pub fn allowing_storage_upgrade(mut self, allowed: bool) -> Self {
        self.storage_upgrade = allowed;
        self
    }

    /// Open storage and serve the prepared transport with the supplied services.
    pub fn open(
        self,
        base_path: &str,
        extra_grpc_services: Option<tonic::service::Routes>,
    ) -> Result<Arc<ZoneManager>> {
        let Self {
            hostname,
            node_id,
            peers,
            tls,
            tls_config,
            self_address,
            load_policy,
            profile,
            bind_socket,
            foreign_ca_verifier,
            prepared_listener,
            storage_upgrade,
        } = self;
        // A managed home already requires a format-aware daemon. In a flat
        // installation, upgrading a default mount here would also upgrade root
        // and prevent the prior daemon from serving any of its other zones.
        let root = std::path::Path::new(base_path);
        let managed_home = crate::node_storage::host_directory(root)
            .map_err(|e| RaftError::Storage(format!("resolve node home: {e}")))?
            != root;
        let federation_origin = if tls_config.is_some() && managed_home {
            crate::raft::NewZone::MountTarget
        } else {
            crate::raft::NewZone::Identified
        };
        let bind_addr = bind_socket.to_string();
        // This runtime hosts BOTH the tonic gRPC server (accept loop +
        // per-connection HTTP/2 handshakes for raft and VFS) and every
        // zone's `transport_loop` (which does synchronous redb disk I/O
        // in `advance`). A hardcoded 2-worker pool starves the
        // accept/handshake path under load — new connections finish the
        // TCP handshake but never get an HTTP/2 SETTINGS frame, so peers
        // see most join/replication dials time out while heartbeats on
        // established connections survive. Size to the host like the
        // outer daemon runtime, with a floor that keeps the accept path
        // live even on small multi-zone hosts.
        let worker_threads =
            contracts::recommended_worker_threads(contracts::MIN_SERVER_RUNTIME_WORKERS);
        // Owned from birth, not from `Ok(...)`: every `?` below this line is a path an
        // operator can reach (a data dir another process has open, unreadable TLS
        // material, a bind address that is not on this host), and each one drops this
        // runtime while unwinding — which must not panic over the error it carries.
        let runtime = OwnedRuntime::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(worker_threads)
                .enable_all()
                .thread_name("nexus-zone-mgr")
                .build()
                .map_err(|e| RaftError::Config(format!("Failed to create runtime: {}", e)))?,
        );

        let registry = Arc::new(match profile {
            RuntimeProfile::Networked => {
                ZoneRaftRegistry::with_shared_tls(PathBuf::from(base_path), node_id, tls.clone())
            }
            RuntimeProfile::NetworkedLocalRoot => {
                let root_node_id = crate::distributed_coordinator::read_or_mint_node_id(base_path)
                    .map_err(RaftError::Config)?;
                ZoneRaftRegistry::with_local_root(
                    PathBuf::from(base_path),
                    node_id,
                    root_node_id,
                    tls.clone(),
                )
            }
            RuntimeProfile::IsolatedRoot => {
                ZoneRaftRegistry::isolated_root(PathBuf::from(base_path), node_id)
            }
        });
        // The previous release cannot open a managed home, so its stores have
        // no way back to keep. A flat installation keeps its stores in the
        // released format until its operator allows the upgrade.
        if managed_home || storage_upgrade {
            registry.allow_storage_upgrade();
        }
        if let Some(ref addr) = self_address {
            registry.set_self_address(addr.clone());
        }
        // Seeds are RPC targets (JoinZone, member-address registration),
        // never zone routes: those derive from member-address records.
        registry.set_seeds(
            peers
                .iter()
                .map(|s| {
                    NodeAddress::parse(s.trim(), tls_config.is_some())
                        .map_err(|e| RaftError::Config(format!("Invalid peer '{}': {}", s, e)))
                })
                .collect::<Result<Vec<_>>>()?,
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let config = ServerConfig {
            bind_address: bind_socket,
            tls: tls_config.clone(),
            ..Default::default()
        };
        let use_tls = tls_config.is_some();

        // Index what this node hosts BEFORE the gRPC server accepts traffic,
        // so an arriving vote / append / VFS call can never be told "no such
        // zone" about a zone that is sitting right there on disk. Opening it
        // is a separate question, answered on first access — see
        // `ZoneRaftRegistry::index_persisted_zones`. Boot therefore costs one
        // readdir instead of one raft-group opening per persisted zone, which
        // is what decouples restart time from zones-accumulated-over-a-year.
        //
        // Sync (no campaign, no nested runtime): calling it directly avoids the
        // `Handle::block_on` panic that hit `nexusd-cluster`'s `#[tokio::main]`
        // async path — the worker thread driving `ZoneManager::new` would
        // otherwise be parked on the inner runtime's block_on, which tokio
        // rejects to prevent deadlock.
        registry
            .index_persisted_zones()
            .map_err(|e| RaftError::Raft(format!("Failed to enumerate zones on startup: {}", e)))?;
        registry.arm_materialization(runtime.handle().clone(), load_policy.clone());
        // The zones that must be resident before anything can be served at
        // all: `root`, whose DT_MOUNT entries define the namespace, and — for
        // offline tooling — exactly the zone it was told to touch.
        let eager: Vec<String> = match &load_policy {
            ZoneLoadPolicy::OnDemand | ZoneLoadPolicy::OnDemandAfterDeletions => {
                vec![contracts::ROOT_ZONE_ID.to_string()]
            }
            ZoneLoadPolicy::Only(zone_ids) => zone_ids.clone(),
        };
        registry
            .materialize_now(&eager, runtime.handle())
            .map_err(|e| {
                RaftError::zone_open(e, format!("Failed to open zones {eager:?} on startup"))
            })?;

        let blob_fetcher_slot = crate::blob_fetcher::new_blob_fetcher_slot();
        let search_capabilities_slot = crate::search_capabilities::new_search_capabilities_slot();
        let ca_issuer_slot = crate::ca_issuer::new_ca_issuer_slot();
        let key_minter_slot = crate::key_minter::new_key_minter_slot();
        let foreign_ca_registrar_slot =
            crate::foreign_ca_registrar::new_foreign_ca_registrar_slot();
        let session_mint_admin_slot = crate::session_mint_admin::new_session_mint_admin_slot();
        let agent_node_admin_slot = crate::agent_node_admin::new_agent_node_admin_slot();
        let local_node_renewer_slot = crate::ca_issuer::new_local_node_renewer_slot();
        let mut server = RaftGrpcServer::new(registry.clone(), config)
            .with_blob_fetcher_slot(blob_fetcher_slot.clone())
            .with_search_capabilities_slot(search_capabilities_slot.clone())
            .with_ca_issuer_slot(ca_issuer_slot.clone())
            .with_key_minter_slot(key_minter_slot.clone())
            .with_foreign_ca_registrar_slot(foreign_ca_registrar_slot.clone())
            .with_session_mint_admin_slot(session_mint_admin_slot.clone())
            .with_agent_node_admin_slot(agent_node_admin_slot.clone())
            .with_local_node_renewer_slot(local_node_renewer_slot.clone())
            .with_foreign_ca_verifier(foreign_ca_verifier.clone());
        // Node enrollment (JoinCluster cert provisioning) is NOT served here —
        // this bind is strict mTLS, which a certless joiner cannot reach. The
        // cluster daemon runs it on a separate plaintext listener via
        // `transport::serve_node_enrollment` when `--enroll-listen` is set.
        if let Some(extra) = extra_grpc_services {
            server = server.with_extra_services(extra);
        }
        let shutdown_rx_server = shutdown_rx.clone();
        // Owned: the failure message below names the address, and the task outlives
        // this borrow.
        let bind_for_error = bind_addr.to_string();
        let server_task = prepared_listener.map(|(prepared, listener)| {
            let shutdown = async move {
                let mut rx = shutdown_rx_server;
                let _ = rx.changed().await;
            };
            let serving = server.serve_prepared(prepared, listener, shutdown);
            runtime.spawn(async move {
                if let Err(e) = serving.await {
                    // gRPC bind failure (port in use, IP not assigned to any
                    // interface — e.g. Tailscale in NoState — TLS cert
                    // mismatch, etc.) leaves the daemon half-alive: raft
                    // driver + FUSE plugin + LocalConnector all up, but no
                    // one can talk to us over the wire.  Operators observed
                    // this as "everything looks fine locally, but peers
                    // never see me" for 30+ minutes before diagnosis.
                    //
                    // Fail loud: log at ERROR (visible in every launcher
                    // stdout) and exit(1) so the process supervisor / CI
                    // gate / operator's `echo $?` sees non-zero.  gRPC
                    // server startup is a strict prerequisite for
                    // federation and there is no recovery from within the
                    // process — bind is either possible or not.
                    // Name the one cause an operator can act on. "Someone else has this
                    // address" is a different instruction from "this address is not on any
                    // interface", and a one-shot subcommand hitting the first one used to
                    // read this daemon-shaped sentence and conclude its own federation was
                    // broken (#328).
                    if addr_in_use(&e) {
                        tracing::error!(
                            error = %e,
                            bind = %bind_for_error,
                            "another process already holds {bind_for_error}. This process has to \
                             be reachable THERE — a zone with other voters delivers their \
                             append/vote responses to the address its peers were told to \
                             dial, so an ephemeral port would leave it waiting forever. \
                             Stop whatever holds it, or run this against the data dir whose \
                             node owns that address",
                        );
                    } else {
                        tracing::error!(
                            error = %e,
                            bind = %bind_for_error,
                            "gRPC bind on {bind_for_error} failed for a reason other than the \
                             address being taken — an IP not assigned to any interface (a \
                             Tailscale address while the tunnel is down does this) or a TLS \
                             material mismatch. Nothing can reach this process until it \
                             binds, so there is no degraded mode to continue in",
                        );
                    }
                    std::process::exit(1);
                }
            })
        });

        tracing::info!(
            "ZoneManager local_node_id={} hostname={} started (bind={}, tls={})",
            node_id,
            hostname,
            bind_addr,
            use_tls,
        );

        let manager = Arc::new(ZoneManager {
            federation_origin,
            mount_projection: Arc::default(),
            registry,
            runtime,
            shutdown_tx: tokio::sync::Mutex::new(Some(shutdown_tx)),
            server_task: tokio::sync::Mutex::new(server_task),
            node_id,
            blob_fetcher_slot,
            search_capabilities_slot,
            ca_issuer_slot,
            key_minter_slot,
            foreign_ca_registrar_slot,
            session_mint_admin_slot,
            agent_node_admin_slot,
            foreign_ca_verifier,
            node_identity_holders: parking_lot::Mutex::new(Vec::new()),
            local_node_renewer_slot,
            pending_mounts: parking_lot::Mutex::new(BTreeMap::new()),
            local_zone_operation: parking_lot::Mutex::new(()),
        });
        manager.observe_mount_releases();
        Ok(manager)
    }
}

impl ZoneManager {
    /// Execution ownership for the process holding this local root store.
    pub(crate) fn try_local_zone_operation(&self) -> Option<parking_lot::MutexGuard<'_, ()>> {
        self.local_zone_operation.try_lock()
    }

    /// Create a new `ZoneManager`.
    ///
    /// Starts a tokio runtime + gRPC server. Indexes every previously-persisted
    /// zone from disk before the gRPC server accepts traffic (R15.e), and
    /// materializes each on first access.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hostname: &str,
        base_path: &str,
        peers: Vec<String>,
        bind_addr: &str,
        tls: Option<TlsFiles>,
    ) -> Result<Arc<Self>> {
        Self::with_node_id(
            hostname,
            hostname_to_node_id(hostname),
            base_path,
            peers,
            bind_addr,
            tls,
            None,
            None,
        )
    }

    /// Create a `ZoneManager` with an explicit node ID.
    ///
    /// Used by `RaftDistributedCoordinator::init_from_env` to bind the
    /// node ID returned by `read_or_mint_node_id` (opaque random u64
    /// persisted at `<NEXUS_DATA_DIR>/.node_id`).  `peers` are the
    /// operator seed addresses (`NEXUS_PEERS` / `--peers`): RPC targets for
    /// JoinZone and for self-registration, never zone routes and never
    /// ConfState — ConfState is mutated only by ConfChange driven by
    /// JoinZone.
    /// Callers that supply an explicit ID also supply its matching TLS identity.
    /// `self_address` is this node's advertise address (e.g.,
    /// `"http://10.0.0.3:2126"` or `"10.0.0.3:2126"`).  Carried in every
    /// outbound `StepMessageRequest.sender_address` so peers learn
    /// `(self.node_id -> self_address)` from inbound messages — the
    /// runtime SSOT for transport routing under the opaque-ID contract.
    /// `None` disables sender-address advertisement; use only for
    /// tests / sync-only deployments.
    #[allow(clippy::too_many_arguments)]
    pub fn with_node_id(
        hostname: &str,
        node_id: u64,
        base_path: &str,
        peers: Vec<String>,
        bind_addr: &str,
        tls: Option<TlsFiles>,
        self_address: Option<String>,
        extra_grpc_services: Option<tonic::service::Routes>,
    ) -> Result<Arc<Self>> {
        // Default: the daemon contract — every hosted zone is reachable, and
        // becomes resident when something asks for it.
        Self::with_node_id_opts(
            hostname,
            node_id,
            base_path,
            peers,
            bind_addr,
            tls,
            self_address,
            extra_grpc_services,
            ZoneLoadPolicy::OnDemand,
            false,
        )
    }

    /// [`Self::with_node_id`] plus the choices a daemon makes at start.
    ///
    /// An explicit [`ZoneLoadPolicy`] lets offline tooling open only the zones
    /// it needs (e.g. `Only(["root"])`) and be structurally unable to reach
    /// any other, instead of spinning up federated zones as lone nodes.
    /// `storage_upgrade` says whether the node's stores may leave the format
    /// the previous release reads
    /// ([`PreparedZoneManager::allowing_storage_upgrade`]).
    #[allow(clippy::too_many_arguments)]
    pub fn with_node_id_opts(
        hostname: &str,
        node_id: u64,
        base_path: &str,
        peers: Vec<String>,
        bind_addr: &str,
        tls: Option<TlsFiles>,
        self_address: Option<String>,
        extra_grpc_services: Option<tonic::service::Routes>,
        load_policy: ZoneLoadPolicy,
        storage_upgrade: bool,
    ) -> Result<Arc<Self>> {
        PreparedZoneManager::prepare(
            hostname,
            node_id,
            peers,
            bind_addr,
            load_tls_source(tls.as_ref())?,
            self_address,
            load_policy,
            RuntimeProfile::Networked,
        )?
        .allowing_storage_upgrade(storage_upgrade)
        .open(base_path, extra_grpc_services)
    }

    /// Host data-zone replicas alongside a root with fixed local membership.
    /// The root uses its existing `.node_id`; `node_id` identifies the network
    /// replica and never replaces the root's committed membership.
    /// The existing TLS, control authorization and per-zone Raft paths apply.
    #[allow(clippy::too_many_arguments)]
    pub fn with_local_root(
        hostname: &str,
        node_id: u64,
        base_path: &str,
        peers: Vec<String>,
        bind_addr: &str,
        tls: Option<TlsFiles>,
        self_address: Option<String>,
        extra_grpc_services: Option<tonic::service::Routes>,
    ) -> Result<Arc<Self>> {
        Self::with_node_id_profile(
            hostname,
            node_id,
            base_path,
            peers,
            bind_addr,
            load_tls_source(tls.as_ref())?,
            self_address,
            extra_grpc_services,
            ZoneLoadPolicy::OnDemand,
            RuntimeProfile::NetworkedLocalRoot,
        )
    }

    /// Host a fixed local root and admitted data zones using the credential
    /// owner's live installation. Listener and Raft clients retain this source.
    /// The owner validates replacements against the same peer and trust anchor.
    #[allow(clippy::too_many_arguments)]
    pub fn with_local_root_shared(
        hostname: &str,
        node_id: u64,
        base_path: &str,
        peers: Vec<String>,
        bind_addr: &str,
        tls: SharedTlsConfig,
        self_address: Option<String>,
        extra_grpc_services: Option<tonic::service::Routes>,
    ) -> Result<Arc<Self>> {
        Self::with_node_id_profile(
            hostname,
            node_id,
            base_path,
            peers,
            bind_addr,
            tls,
            self_address,
            extra_grpc_services,
            ZoneLoadPolicy::OnDemand,
            RuntimeProfile::NetworkedLocalRoot,
        )
    }

    /// Validate the local-root transport and reserve its listener before the
    /// caller opens storage. `open` consumes the same prepared transport.
    pub fn prepare_local_root_shared(
        hostname: &str,
        node_id: u64,
        peers: Vec<String>,
        bind_addr: &str,
        tls: SharedTlsConfig,
        self_address: Option<String>,
    ) -> Result<PreparedZoneManager> {
        PreparedZoneManager::prepare(
            hostname,
            node_id,
            peers,
            bind_addr,
            tls,
            self_address,
            ZoneLoadPolicy::OnDemand,
            RuntimeProfile::NetworkedLocalRoot,
        )
    }

    /// Open one local durable root zone without a peer or control-plane listener.
    /// The persisted node ID and ConfState retain the normal Raft restart contract.
    pub fn isolated(base_path: &str) -> Result<Arc<Self>> {
        let node_id = crate::distributed_coordinator::read_or_mint_node_id(base_path)
            .map_err(RaftError::Config)?;
        Self::with_node_id_profile(
            "user-runtime",
            node_id,
            base_path,
            Vec::new(),
            "127.0.0.1:0",
            SharedTlsConfig::default(),
            None,
            None,
            ZoneLoadPolicy::Only(vec![contracts::ROOT_ZONE_ID.to_string()]),
            RuntimeProfile::IsolatedRoot,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_node_id_profile(
        hostname: &str,
        node_id: u64,
        base_path: &str,
        peers: Vec<String>,
        bind_addr: &str,
        tls: SharedTlsConfig,
        self_address: Option<String>,
        extra_grpc_services: Option<tonic::service::Routes>,
        load_policy: ZoneLoadPolicy,
        profile: RuntimeProfile,
    ) -> Result<Arc<Self>> {
        PreparedZoneManager::prepare(
            hostname,
            node_id,
            peers,
            bind_addr,
            tls,
            self_address,
            load_policy,
            profile,
        )?
        .open(base_path, extra_grpc_services)
    }

    /// Hand the shared `BlobFetcher` slot back to the kernel so it
    /// can install a concrete fetcher once its root mount backend is
    /// wired. Clone-cheap (just an `Arc`).
    pub fn blob_fetcher_slot(&self) -> crate::blob_fetcher::BlobFetcherSlot {
        self.blob_fetcher_slot.clone()
    }

    pub fn search_capabilities_slot(&self) -> crate::search_capabilities::SearchCapabilitiesSlot {
        self.search_capabilities_slot.clone()
    }

    /// Hand the shared `CaIssuer` slot back so the cluster profile can
    /// install a concrete minter on the founder (CA holder). Clone-cheap.
    pub fn ca_issuer_slot(&self) -> crate::ca_issuer::CaIssuerSlot {
        self.ca_issuer_slot.clone()
    }

    /// Hand the shared `KeyMinter` slot back so the cluster profile can install a
    /// concrete minter on every auth-on daemon. Clone-cheap.
    pub fn key_minter_slot(&self) -> crate::key_minter::KeyMinterSlot {
        self.key_minter_slot.clone()
    }

    /// Hand the shared `ForeignCaRegistrar` slot back so the cluster profile can
    /// install a concrete registrar on every auth-on daemon. Clone-cheap.
    pub fn foreign_ca_registrar_slot(&self) -> crate::foreign_ca_registrar::ForeignCaRegistrarSlot {
        self.foreign_ca_registrar_slot.clone()
    }

    /// Hand back the session-mint admin slot so the cluster profile can install
    /// the impl once the control zone is up. Same late-binding shape as the
    /// foreign-CA registrar above, for the same reason: the store it administers
    /// rides the control-zone consensus, which is not ready at construction.
    pub fn session_mint_admin_slot(&self) -> crate::session_mint_admin::SessionMintAdminSlot {
        self.session_mint_admin_slot.clone()
    }

    /// Hand back the slot the cluster profile installs the agent-name binding
    /// into once the control zone is up.
    pub fn agent_node_admin_slot(&self) -> crate::agent_node_admin::AgentNodeAdminSlot {
        self.agent_node_admin_slot.clone()
    }

    /// Hand back the shared federated client-cert verifier so the cluster profile
    /// can wire the `CONTROL_NS_FOREIGN_CA` apply-observer to `set_foreign_cas`
    /// (hot-swap the trusted foreign-CA set on register/unregister). `None` under
    /// `--no-tls`. Clone-cheap (`Arc`).
    pub fn foreign_ca_verifier(
        &self,
    ) -> Option<Arc<lib::transport_primitives::FederatedClientCertVerifier>> {
        self.foreign_ca_verifier.clone()
    }

    /// This Node's current TLS identity (`None` under `--no-tls`).
    pub fn node_tls(&self) -> std::result::Result<Option<TlsConfig>, String> {
        self.registry.tls_config()
    }

    /// Serve and present a renewed Node identity everywhere, without a restart:
    /// the gRPC server's new connections, every pooled Raft client, then each
    /// registered [`NodeIdentityHolder`]. The bundle must name this Node and
    /// chain to the cluster CA it already uses, whose verifier is unchanged.
    pub fn install_node_identity(&self, tls: TlsConfig) -> std::result::Result<(), String> {
        let original = self.registry.shared_tls().snapshot();
        self.install_node_identity_from(&original, tls)
    }

    fn install_node_identity_from(
        &self,
        original: &lib::transport_primitives::TlsSnapshot,
        tls: TlsConfig,
    ) -> std::result::Result<(), String> {
        self.check_node_identity_from(original, &tls)?;
        let verifier = self
            .foreign_ca_verifier
            .as_ref()
            .ok_or("a plaintext node has no TLS identity to replace")?;
        // Validate the key/certificate pair before publishing the shared installation.
        lib::transport_primitives::server_config(
            Arc::clone(verifier),
            &tls.cert_pem,
            &tls.key_pem,
        )?;
        if !self.registry.shared_tls().replace_if_current(
            original,
            lib::transport_primitives::TlsPolicy::Configured(tls.clone()),
        ) {
            return Err("Node credential installation changed during renewal validation".into());
        }
        for holder in self.node_identity_holders.lock().iter() {
            holder(&tls);
        }
        tracing::info!(
            local_node_id = self.node_id,
            "renewed Node identity installed"
        );
        Ok(())
    }

    /// Whether `tls` may replace this Node's identity: a current leaf naming
    /// this Node, chained to the cluster CA it already uses.
    pub fn check_node_identity(&self, tls: &TlsConfig) -> std::result::Result<(), String> {
        self.check_node_identity_from(&self.registry.shared_tls().snapshot(), tls)
    }

    fn check_node_identity_from(
        &self,
        original: &lib::transport_primitives::TlsSnapshot,
        tls: &TlsConfig,
    ) -> std::result::Result<(), String> {
        let current = original
            .config()?
            .ok_or("a plaintext node has no TLS identity to replace")?;
        if tls.ca_pem != current.ca_pem {
            return Err("a renewed Node identity must chain to the same cluster CA".into());
        }
        let named = crate::transport::local_node_identity(&tls.cert_pem, &tls.ca_pem)?;
        if named.node_id != self.node_id {
            return Err(format!(
                "the renewed certificate names Node {}, not this Node {}",
                named.node_id, self.node_id
            ));
        }
        Ok(())
    }

    /// Register a holder outside this manager that presents the Node identity
    /// (an outbound client with its own channels); it receives each identity
    /// [`Self::install_node_identity`] installs.
    pub fn on_node_identity(&self, holder: NodeIdentityHolder) {
        self.node_identity_holders.lock().push(holder);
    }

    /// Hand back the slot the daemon binds its own Node certificate renewer into.
    pub fn local_node_renewer_slot(&self) -> crate::ca_issuer::LocalNodeRenewerSlot {
        self.local_node_renewer_slot.clone()
    }

    /// The operator seed addresses this node was started with, parsed with
    /// this node's TLS posture. A seed's `id` is derived from its hostname,
    /// which identifies only a witness.
    pub fn seed_peers(&self) -> Vec<NodeAddress> {
        self.registry.seeds()
    }

    /// The members of this node's cluster that a request for membership of a
    /// zone is sent to: the operator seed addresses, then the members of the
    /// control zone this node has a route to, each address once. A node that
    /// founded its cluster has no seed and knows the other members through
    /// that zone, which is where a mount finds the member that holds its
    /// target too ([`crate::transport::MountAuthority`]). They are RPC
    /// targets, never zone routes: a member that does not hold the zone says
    /// so, and the next is asked.
    pub fn membership_targets(&self) -> Vec<NodeAddress> {
        let mut targets = self.registry.seeds();
        let mut members: Vec<NodeAddress> = self
            .registry
            .get_peers(contracts::CONTROL_ZONE_ID)
            .unwrap_or_default()
            .into_values()
            .collect();
        members.sort_unstable_by_key(|member| member.id);
        for member in members {
            let known = |target: &NodeAddress| target.grpc_target() == member.grpc_target();
            if !targets.iter().any(known) {
                targets.push(member);
            }
        }
        targets
    }

    /// Open an existing Raft group or create one with its ordinary initial format.
    pub fn get_or_create_zone(&self, zone_id: &str) -> Result<Arc<ZoneHandle>> {
        self.create_zone(zone_id)
    }

    /// Found a named federation data zone or reopen its existing group. A fresh
    /// authenticated founder in a managed home publishes its own physical
    /// mount identity. Existing stores retain their founding format.
    pub fn found_federation_zone(&self, zone_id: &str) -> Result<Arc<ZoneHandle>> {
        let origin = if contracts::RESERVED_ZONE_IDS.contains(&zone_id) {
            crate::raft::NewZone::Plain
        } else {
            self.federation_origin
        };
        self.create_zone_with(zone_id, origin)
    }

    /// The network replica ID. Per-zone status reports the root's local ID.
    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    /// Tokio runtime handle — used by `ZoneHandle` construction + apply
    /// helpers that need to `block_on` raft proposals.
    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.rt().handle().clone()
    }

    /// Internal runtime accessor.
    fn rt(&self) -> &tokio::runtime::Runtime {
        self.runtime.get()
    }

    /// Let this node's stores leave the format the previous release reads.
    /// See [`ZoneRaftRegistry::allow_storage_upgrade`].
    pub fn allow_storage_upgrade(&self) {
        self.registry.allow_storage_upgrade();
    }

    /// The internal zone registry — kernel uses this for apply-cb
    /// installation (per v20.10 `install_federation_mount_coherence`).
    pub fn registry(&self) -> Arc<ZoneRaftRegistry> {
        self.registry.clone()
    }

    /// Every zone this node hosts, materialized or not.
    pub fn list_zones(&self) -> Vec<String> {
        self.registry.list_zones()
    }

    /// Does this node host `zone_id`? Catalog-only — never materializes.
    pub fn hosts_zone(&self, zone_id: &str) -> bool {
        self.registry.hosts(zone_id)
    }

    /// The replicated deletion epoch for `zone_id` (R12), via the
    /// registry's injected [`crate::zone_deletion_registry::DeletionEpochSource`].
    /// `None` = not deleted / source not wired — pre-R12 behavior.
    pub fn deletion_epoch(&self, zone_id: &str) -> Option<u64> {
        self.registry.deletion_epoch(zone_id)
    }

    /// R12's epoch comparison as the boot/guard facade: does the recorded
    /// deletion outrank this replica's on-disk `.creation-epoch`? Thin
    /// delegate to the registry's single implementation
    /// ([`ZoneRaftRegistry::deletion_outranks_disk`]) — every D9 guard and
    /// the CLI guard call THIS so the judgment cannot drift.
    pub fn deleted_newer_than_disk(&self, zone_id: &str) -> bool {
        self.registry.deletion_outranks_disk(zone_id)
    }

    /// `--force` escape hatch (R12/D9): stamp a FRESH creation epoch on this
    /// node's replica of `zone_id`, making any recorded deletion no longer
    /// outrank it. Called where a force boot chooses to resume/re-found a
    /// registry-deleted zone, so the operator's intent survives later
    /// sweeps WITHOUT depending on the boot sweep having deleted the stale
    /// dir first (which only happens when the local deletion record was
    /// already visible — a node whose control replica was behind would
    /// otherwise be torn down once it catches up).
    ///
    /// Only a replica is dated: the epoch marks its dir as a replica's. A dir
    /// without a history is missing or left by a stopped creation, and the
    /// creation in `setup_zone` dates the history it installs.
    ///
    /// Best-effort, mirroring `setup_zone`'s marker write: a failure only
    /// degrades the resurrection check back to the old epoch.
    pub fn bump_creation_epoch(&self, zone_id: &str) {
        use crate::raft::ZonePersistence;
        // Wall-clock ms — the same epoch space `.creation-epoch` and the
        // replicated deletion epochs live in.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let base = self.registry.base_path();
        let dated = ZonePersistence::has_history(&base.join(zone_id)).and_then(|replica| {
            if replica {
                ZonePersistence::open(base, zone_id)?.write_creation_epoch(now_ms)?;
            }
            Ok(replica)
        });
        match dated {
            Ok(true) => tracing::info!(
                zone = %zone_id,
                "--force re-found: creation-epoch bumped — recorded deletion no \
                 longer outranks this replica",
            ),
            Ok(false) => {}
            Err(e) => tracing::warn!(
                zone = %zone_id,
                error = %e,
                "--force re-found: failed to bump creation-epoch (resurrection \
                 check keeps the old epoch for this replica)",
            ),
        }
    }

    /// R12 sweep facade: run the deletion purge over the catalogued zones
    /// (see [`ZoneRaftRegistry::purge_deleted_zones`]). Boot and the
    /// daemon's periodic timer both go through this so the registry's
    /// internal interface stays behind the manager.
    pub fn purge_deleted_zones(&self) {
        self.registry.purge_deleted_zones(self.rt().handle());
    }

    /// Presence ladder for the typed ZoneStatus surface (R10): the registry
    /// distinguishes the durable catalog ("this node hosts the zone") from
    /// the runtime fact ("its raft group is currently resident"), and callers
    /// need both — `HOSTED_NOT_RESIDENT` is a healthy cold zone, not a
    /// missing one. DELETED is layered on by the deletion registry at the
    /// ZoneRuntimeBackend level; this method answers the local ladder only.
    pub fn zone_presence(&self, zone_id: &str) -> ZonePresence {
        if !self.registry.hosts(zone_id) {
            return ZonePresence::LocalNotFound;
        }
        if self.registry.is_resident(zone_id) {
            ZonePresence::Resident
        } else {
            ZonePresence::HostedNotResident
        }
    }

    /// Create a new zone (raft group) on this node, founded with this node
    /// as its sole voter. Idempotent — an existing zone returns its handle.
    pub fn create_zone(&self, zone_id: &str) -> Result<Arc<ZoneHandle>> {
        self.create_zone_with(zone_id, crate::raft::NewZone::Plain)
    }

    pub(crate) fn create_zone_with(
        &self,
        zone_id: &str,
        origin: crate::raft::NewZone,
    ) -> Result<Arc<ZoneHandle>> {
        if let Some(existing) = self.try_get_zone(zone_id)? {
            return Ok(existing);
        }
        let node = self
            .registry
            .create_zone_with(zone_id, self.rt().handle(), origin)
            .map_err(|e| RaftError::zone_open(e, "Failed to create zone"))?;

        Ok(ZoneHandle::new(
            node,
            self.rt().handle().clone(),
            zone_id.to_string(),
        ))
    }

    /// Join an existing zone as a Voter (learner=false) or Learner (learner=true).
    ///
    /// Sets up the local Raft state machine with skip_bootstrap=true so the
    /// leader's snapshot installs the correct ConfState. Membership itself is
    /// requested with the same learner flag through
    /// [`crate::distributed_coordinator::join_zone_via_peers`], so the leader
    /// proposes AddNode vs AddLearnerNode accordingly.
    pub fn join_zone(&self, zone_id: &str, learner: bool) -> Result<Arc<ZoneHandle>> {
        // R12: the join path can never resurrect a deprovisioned zone —
        // a deletion epoch that outranks this replica's creation epoch
        // refuses the join outright (auto-rejoin against a stale identity
        // entry dies here, loudly). Escape hatch:
        // NEXUS_FORCE_DELETED_ZONE_RECREATE, which ALSO bumps the local
        // creation epoch so the operator's re-found survives later sweeps.
        if crate::raft::deleted_zone_recreate_forced() {
            self.bump_creation_epoch(zone_id);
        } else if self.deleted_newer_than_disk(zone_id) {
            return Err(RaftError::InvalidState(format!(
                "Zone '{zone_id}' was deprovisioned (recorded deletion outranks this \
                 replica); refusing to join. Set NEXUS_FORCE_DELETED_ZONE_RECREATE=1 to \
                 override."
            )));
        }
        let node = self
            .registry
            .join_zone(zone_id, learner, self.rt().handle())
            .map_err(|e| RaftError::zone_open(e, "Failed to join zone"))?;

        Ok(ZoneHandle::new(
            node,
            self.rt().handle().clone(),
            zone_id.to_string(),
        ))
    }

    /// Whether this node began a replica of `zone_id` under its node id and
    /// holds none: it lost the zone's store, and takes the zone again by a
    /// join ([`crate::distributed_coordinator::join_zone_via_peers`]).
    pub fn lost_store(&self, zone_id: &str) -> Result<bool> {
        self.registry
            .lost_store(zone_id)
            .map_err(|e| RaftError::zone_open(e, format_args!("zone '{zone_id}'")))
    }

    /// The zones whose store this node lost ([`Self::lost_store`]).
    pub fn lost_stores(&self) -> Result<Vec<String>> {
        self.registry
            .lost_stores()
            .map_err(|e| RaftError::zone_open(e, "zones begun under this node id"))
    }

    /// Begin a replica of a zone whose store this node lost. `left` is the
    /// answer of the zone's leader once it had taken this node out of the
    /// zone's membership: every join asks for it ahead of its first round.
    /// `learner` is the role the join asks for, as in [`Self::join_zone`].
    pub(crate) fn rejoin_zone(
        &self,
        zone_id: &str,
        learner: bool,
        left: crate::raft::LeftAt,
    ) -> Result<()> {
        self.registry
            .rejoin_zone(zone_id, learner, left, self.rt().handle())
            .map(drop)
            .map_err(|e| RaftError::zone_open(e, "Failed to join zone"))
    }

    /// Get an existing zone handle, or `None`.
    pub fn get_zone(&self, zone_id: &str) -> Option<Arc<ZoneHandle>> {
        self.registry
            .get_node(zone_id)
            .map(|node| ZoneHandle::new(node, self.rt().handle().clone(), zone_id.to_string()))
    }

    pub(crate) fn try_get_node(
        &self,
        zone_id: &str,
    ) -> Result<Option<ZoneConsensus<FullStateMachine>>> {
        self.registry
            .try_get_node(zone_id)
            .map_err(|e| RaftError::zone_open(e, format_args!("open zone '{zone_id}'")))
    }

    pub(crate) fn try_get_zone(&self, zone_id: &str) -> Result<Option<Arc<ZoneHandle>>> {
        Ok(self
            .try_get_node(zone_id)?
            .map(|node| ZoneHandle::new(node, self.rt().handle().clone(), zone_id.to_string())))
    }

    /// Static Day-1 cluster formation: idempotently create raft groups
    /// for every zone in the federation, then stage `mounts` for the
    /// next `apply_topology()` pass.
    ///
    /// All nodes in the cluster call this with identical parameters
    /// during startup. Each node initializes its own raft state machine
    /// for every zone (no cross-node consensus required at this stage —
    /// raft-rs handles election once peers can reach each other).
    ///
    /// `mounts` maps a global path to its target zone id (e.g.
    /// `{"/corp": "corp", "/corp/eng": "corp-eng"}`). Storage is purely
    /// in-memory; mounts are applied lazily by `apply_topology()` once
    /// the relevant parent + target leaders are reachable. Calling
    /// `bootstrap_static` again replaces the pending set.
    ///
    /// Mirrors Python `ZoneManager.bootstrap_static`. Idempotent.
    pub fn bootstrap_static(
        &self,
        zones: &[String],
        mounts: &BTreeMap<String, MountDecl>,
    ) -> Result<()> {
        // Zones skipped by the D9 guard below — mounts pointing at them are
        // dropped from the pending set, or the topology loop would chase a
        // target that never comes back (ensure_links_count fails forever,
        // apply_topology never converges, the data plane never reports
        // ready).
        let mut deprovisioned: std::collections::HashSet<String> = Default::default();
        for zone_id in zones {
            // Founding asks about EXISTENCE, not residency. A zone this node
            // already hosts needs nothing done to it, and materializing every
            // declared zone just to discover that would put the whole declared
            // topology back on the boot path — which is exactly the cost
            // on-demand materialization removes. A restart re-runs this with
            // the same `--cluster-init` list, so it is the hot case.
            if self.hosts_zone(zone_id) {
                tracing::debug!("Zone '{}' already hosted, skipping", zone_id);
                continue;
            }
            // D9 (R12): a zone whose recorded deletion outranks this
            // replica's creation epoch is NOT re-founded from a stale
            // topology declaration — skip it (fail-open, the rest of the
            // topology proceeds). Escape hatch:
            // NEXUS_FORCE_DELETED_ZONE_RECREATE=1, which also bumps the
            // local creation epoch so the re-found survives later sweeps.
            if crate::raft::deleted_zone_recreate_forced() {
                self.bump_creation_epoch(zone_id);
            } else if self.deleted_newer_than_disk(zone_id) {
                tracing::error!(
                    zone = %zone_id,
                    "refusing to re-found a deprovisioned zone (fail-open: skipping this \
                     zone; set NEXUS_FORCE_DELETED_ZONE_RECREATE=1 to override)"
                );
                deprovisioned.insert(zone_id.clone());
                continue;
            }
            self.found_federation_zone(zone_id)?;
        }
        let mut pending = BTreeMap::new();
        for (path, decl) in mounts {
            if deprovisioned.contains(&decl.zone) {
                tracing::warn!(
                    path = %path,
                    target = %decl.zone,
                    "skipping declared mount: target zone was deprovisioned (D9 skip)"
                );
                continue;
            }
            // D9 for targets NOT declared in `zones`: `deprovisioned` above
            // only covers declared-and-skipped zones, so a
            // `--cluster-init-mount` pointing at an undeclared (already
            // deprovisioned) zone would otherwise stage a mount whose
            // write_mount_entry lands a dangling DT_MOUNT and whose
            // ensure_links_count defers forever — apply_topology never
            // converges. Same epoch comparison and same operator escape
            // hatch as the zones loop (no epoch bump here: this path does
            // not re-found the zone).
            else if !crate::raft::deleted_zone_recreate_forced()
                && self.deleted_newer_than_disk(&decl.zone)
            {
                tracing::warn!(
                    path = %path,
                    target = %decl.zone,
                    "skipping declared mount: target zone was deprovisioned (D9 skip)"
                );
                continue;
            }
            pending.insert(path.clone(), decl.clone());
        }
        // These targets must open for topology to converge. Check each selected
        // local store before publishing the new pending set. Unreferenced
        // hosted zones stay cold.
        for zone_id in pending
            .values()
            .map(|decl| &decl.zone)
            .collect::<std::collections::BTreeSet<_>>()
        {
            self.try_get_node(zone_id)?;
        }
        *self.pending_mounts.lock() = pending;
        Ok(())
    }

    /// Snapshot of mounts staged by `bootstrap_static` that have not
    /// yet been applied. Empty when topology has converged.
    pub fn pending_mounts(&self) -> BTreeMap<String, MountDecl> {
        self.pending_mounts.lock().clone()
    }

    /// Resolve boot declarations in parent-first order. An enrolled target grants
    /// a reference to the physical parent generation before the path is published.
    /// An unqualified parent and target publish the mount entry directly and retain scalar link accounting.
    /// A deferred declaration and its descendants stay pending for the next tick.
    pub fn apply_topology(&self, root_zone_id: &str) -> Result<bool> {
        // Root "/" entry must exist before any mount path resolution.
        if !self.ensure_root_entry(root_zone_id)? {
            return Ok(false);
        }

        let snapshot = self.pending_mounts.lock().clone();
        if snapshot.is_empty() {
            return Ok(true);
        }

        // Sort by path depth so a parent mount lands before its children
        // (longest-prefix nested mount resolution depends on it).
        let mut sorted: Vec<(String, MountDecl)> = snapshot.into_iter().collect();
        sorted.sort_by_key(|(path, _)| path.matches('/').count());

        // Per-target expected link counts: every pending mount pointing
        // at the same zone increments its i_links_count once.
        let mut expected: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for (_, decl) in &sorted {
            *expected.entry(decl.zone.clone()).or_insert(0) += 1;
        }

        let mut remaining: BTreeMap<String, MountDecl> = BTreeMap::new();
        let mut first_error = None;

        for (global_path, decl) in &sorted {
            let target_zone = decl.zone.as_str();
            if static_mounts::ancestors(global_path)
                .any(|ancestor| remaining.contains_key(ancestor))
            {
                remaining.insert(global_path.clone(), decl.clone());
                continue;
            }

            let want = expected[target_zone];
            match self.apply_static_mount(root_zone_id, global_path, decl, want) {
                Ok(true) => {}
                result => {
                    if let Err(error) = result {
                        tracing::debug!(path = %global_path, target = %target_zone, %error, "static mount deferred");
                        first_error.get_or_insert_with(|| {
                            format!("{global_path} -> {target_zone}: {error}")
                        });
                    }
                    remaining.insert(global_path.clone(), decl.clone());
                }
            }
        }

        let total = sorted.len();
        let pending_after = remaining.len();
        *self.pending_mounts.lock() = remaining;

        if pending_after == 0 {
            tracing::info!(
                "Static topology applied: {} mounts via raft consensus",
                total
            );
            Ok(true)
        } else {
            tracing::info!(
                first_mount_error = first_error.as_deref(),
                "Topology progress: {}/{} mounts applied, {} pending",
                total - pending_after,
                total,
                pending_after,
            );
            Ok(false)
        }
    }

    fn ensure_root_entry(&self, root_zone_id: &str) -> Result<bool> {
        let Some(zone) = self.try_get_zone(root_zone_id)? else {
            return Ok(false);
        };
        bridge_block_on(
            self.rt().handle(),
            zone.ensure_directory(contracts::VFS_ROOT),
        )
    }

    /// Publish the declared target and subtree at `local_path` in `parent_zone`.
    /// An identical declaration already satisfies the topology.
    fn write_mount_entry(
        &self,
        parent_zone: &str,
        local_path: &str,
        target_zone: &str,
        target_subtree: &str,
    ) -> Result<()> {
        let parent_node = self.try_get_node(parent_zone)?.ok_or_else(|| {
            RaftError::InvalidState(format!("Parent zone '{}' not found", parent_zone))
        })?;
        let handle = self.rt().handle().clone();

        let existing = plain_mount_entry(&handle, &parent_node, local_path)?;

        if existing
            .as_ref()
            .is_some_and(|row| mount_points_to(row, parent_zone, target_zone, target_subtree))
        {
            return Ok(());
        }

        let mount_bytes =
            encode_mount_metadata(local_path, parent_zone, target_zone, target_subtree);
        propose_set_metadata(&handle, &parent_node, local_path, mount_bytes)
    }

    /// Bump `target_zone`'s `i_links_count` if it is below `expected`.
    /// Idempotent: re-reads the counter after each propose so repeated
    /// calls converge without overshooting.
    fn ensure_links_count(&self, target_zone: &str, expected: i64) -> Result<()> {
        let target_node = self.try_get_node(target_zone)?.ok_or_else(|| {
            RaftError::InvalidState(format!("Target zone '{}' not found", target_zone))
        })?;
        let handle = self.rt().handle().clone();
        loop {
            let current =
                bridge_block_on(&handle, target_node.with_state_machine(read_links_count))?;
            if current >= expected {
                return Ok(());
            }
            propose_adjust_counter(&handle, &target_node, I_LINKS_COUNT_KEY, expected - current)?;
            // Loop re-reads to confirm convergence (counter forwarding
            // returns Success without the new value, so we can't trust
            // the propose return).
        }
    }

    /// Read a zone's POSIX `i_links_count` (mount references).
    ///
    /// Returns `0` for zones that have never been mounted (key absent).
    /// Returns `Ok(None)` if the zone itself is not registered locally.
    pub fn get_links_count(&self, zone_id: &str) -> Result<Option<i64>> {
        let Some(node) = self.try_get_node(zone_id)? else {
            return Ok(None);
        };
        bridge_block_on(
            self.rt().handle(),
            node.with_state_machine(FullStateMachine::mount_reference_view),
        )?
        .link_count()
        .map(Some)
    }

    /// Linearizable twin of [`Self::get_links_count`]: the ReadIndex barrier
    /// guarantees the value observes every write committed cluster-wide
    /// before the call, including writes submitted through OTHER nodes that
    /// a local read on a follower may not have applied yet, so a guard
    /// decision made on it cannot miss an already-committed mount. One leader heartbeat round-trip, no log
    /// write — the same primitive `ControlStateStore::read_barrier` uses.
    pub fn get_links_count_linearizable(&self, zone_id: &str) -> Result<Option<i64>> {
        let Some(node) = self.try_get_node(zone_id)? else {
            return Ok(None);
        };
        bridge_block_on(
            self.rt().handle(),
            node.read_linearizable(FullStateMachine::mount_reference_view),
        )??
        .link_count()
        .map(Some)
    }

    /// Remove a zone — shut down transport loop, delete on-disk dir.
    ///
    /// POSIX semantics: when `force` is false, refuses removal while
    /// `i_links_count > 0` (i.e. the zone is still mounted somewhere).
    /// Mirrors Python `ZoneManager.remove_zone(force=...)`.
    pub fn remove_zone(&self, zone_id: &str, force: bool) -> Result<()> {
        self.check_zone_removal(zone_id, force)?;
        self.registry
            .check_legacy_global_removal(zone_id)
            .map_err(|e| RaftError::Raft(e.to_string()))?;

        self.delete_on_peers(zone_id, force, |_, error| Err(error))?;
        self.remove_legacy_global_replica(zone_id)
    }

    /// Ask every other full member of `zone_id` to drop its replica. A
    /// member that could not be told goes to `missed`, which decides whether
    /// the remaining members are still asked.
    fn delete_on_peers(
        &self,
        zone_id: &str,
        force: bool,
        mut missed: impl FnMut(&str, RaftError) -> Result<()> + Send,
    ) -> Result<()> {
        let peers = self.registry.get_peers(zone_id).unwrap_or_default();
        let self_id = self.registry.node_id();
        bridge_block_on(self.rt().handle(), async {
            for (peer_id, peer) in peers {
                if peer_id == self_id || peer.hostname.to_ascii_lowercase().starts_with("witness") {
                    continue;
                }
                let told = match self.registry.tls_config() {
                    Ok(tls) => call_delete_zone(&peer.endpoint, zone_id, force, tls, 10)
                        .await
                        .map_err(|e| {
                            RaftError::Raft(format!(
                                "Failed to remove zone '{zone_id}' from peer {}: {e}",
                                peer.endpoint
                            ))
                        }),
                    Err(error) => Err(RaftError::Config(error)),
                };
                if let Err(error) = told {
                    missed(&peer.endpoint, error)?;
                }
            }
            Ok(())
        })
    }

    /// Remove `zone_id` after its deletion was published in the form of the
    /// previous release, as that release does: each other member is asked to
    /// drop its replica, then this node drops its own. Without TLS the
    /// request is the only way a running member learns of the deletion,
    /// because each node then keeps a deletion registry of its own.
    ///
    /// A member that did not drop its replica is not an error. Where the
    /// registry is replicated, a member that was not reached drops it from
    /// the published deletion at its next start.
    pub(crate) fn remove_deleted_zone(&self, zone_id: &str) -> Result<()> {
        let _ = self.delete_on_peers(zone_id, false, |peer, error| {
            tracing::warn!(zone = %zone_id, %peer, %error,
                "zone deprovision: a member did not drop its replica when asked");
            Ok(())
        });
        self.remove_legacy_global_replica(zone_id)
    }

    fn remove_legacy_global_replica(&self, zone_id: &str) -> Result<()> {
        bridge_block_on(self.rt().handle(), self.registry.remove_zone(zone_id))
            .map_err(|e| RaftError::Raft(e.to_string()))
    }

    /// Remove this node's replica, enforcing the reference guard unless forced.
    /// Other members keep their storage and committed membership.
    pub fn remove_local_replica(&self, zone_id: &str, force: bool) -> Result<()> {
        self.remove_replica(zone_id, force, crate::raft::ReplicaRemoval::Local)
    }

    /// Remove the replica a join began and no leader ever reached. It held
    /// nothing, so this node may begin the zone anew.
    pub(crate) fn remove_unadmitted_replica(&self, zone_id: &str) -> Result<()> {
        self.remove_replica(zone_id, true, crate::raft::ReplicaRemoval::Unadmitted)
    }

    fn remove_replica(
        &self,
        zone_id: &str,
        force: bool,
        removal: crate::raft::ReplicaRemoval,
    ) -> Result<()> {
        self.check_zone_removal(zone_id, force)?;
        bridge_block_on(
            self.rt().handle(),
            self.registry.remove_zone_for(zone_id, removal),
        )
        .map(drop)
        .map_err(|e| RaftError::Raft(format!("Failed to remove zone: {}", e)))
    }

    pub(crate) fn remove_retired_replica(
        &self,
        zone_id: &str,
        decision: crate::zone_deletion_registry::ReplicaDeletion,
    ) -> Result<()> {
        bridge_block_on(
            self.rt().handle(),
            self.registry
                .remove_zone_for(zone_id, crate::raft::ReplicaRemoval::Published(decision)),
        )
        .map(drop)
        .map_err(|error| RaftError::Raft(error.to_string()))
    }

    fn check_zone_removal(&self, zone_id: &str, force: bool) -> Result<()> {
        // R12 entry guard — the registry's `remove_zone` re-checks this
        // (defense in depth), but refusing HERE keeps the reserved zone's
        // peer fan-out from ever starting.
        if contracts::RESERVED_ZONE_IDS.contains(&zone_id) {
            return Err(RaftError::InvalidState(format!(
                "Zone '{zone_id}' is reserved and cannot be removed"
            )));
        }
        if !force {
            if let Some(count) = self.get_links_count(zone_id)? {
                if count > 0 {
                    return Err(RaftError::InvalidState(format!(
                        "Zone '{}' still has {} reference(s) (i_links_count > 0); \
                         unmount all references first, or pass force=true.",
                        zone_id, count
                    )));
                }
            }
        }

        Ok(())
    }

    /// Peer roster for a zone: `(id, hostname, endpoint, is_witness)`.
    /// Empty list if zone unknown. Witness = hostname starts with
    /// `witness` (convention).
    pub fn zone_peers(&self, zone_id: &str) -> Vec<(u64, String, String, bool)> {
        match self.registry.get_peers(zone_id) {
            None => Vec::new(),
            Some(peers) => peers
                .into_values()
                .map(|p| {
                    let is_witness = p.hostname.to_ascii_lowercase().starts_with("witness");
                    (p.id, p.hostname, p.endpoint, is_witness)
                })
                .collect(),
        }
    }

    /// One-shot authoritative status snapshot for one zone. See
    /// `ClusterStatus` docs.
    pub fn cluster_status(&self, zone_id: &str) -> ClusterStatus {
        let Some(node) = self.registry.get_node(zone_id) else {
            return ClusterStatus {
                zone_id: zone_id.to_string(),
                node_id: self.registry.node_id_for_zone(zone_id),
                has_store: false,
                is_leader: false,
                leader_id: 0,
                term: 0,
                commit_index: 0,
                applied_index: 0,
                voter_count: 0,
                witness_count: 0,
                leader_contact_age_ms: None,
                replication: Default::default(),
            };
        };
        self.resident_cluster_status(zone_id, &node)
    }

    pub(crate) fn resident_cluster_status(
        &self,
        zone_id: &str,
        node: &ZoneConsensus<FullStateMachine>,
    ) -> ClusterStatus {
        // Membership SSOT is raft's ConfState (the authoritative voter set),
        // NOT the transport peer address book. Iterate `node.voters()` —
        // learners are already excluded (they never count toward quorum). The
        // peer map is consulted only to classify each voter as witness-vs-full
        // by advertised hostname. Self is a voter but is never in the peer map
        // (PeerMap invariant — self is a ConfState member, not a transport
        // peer), and a ZoneManager node is never a witness, so self — and any
        // voter whose address is not yet learned — counts as a full voter.
        let (mut voter_count, mut witness_count) = (0usize, 0usize);
        let peers = self.registry.get_peers(zone_id).unwrap_or_default();
        for id in node.voters() {
            let is_witness = peers
                .get(&id)
                .map(|p| p.hostname.to_ascii_lowercase().starts_with("witness"))
                .unwrap_or(false);
            if is_witness {
                witness_count += 1;
            } else {
                voter_count += 1;
            }
        }
        ClusterStatus {
            zone_id: zone_id.to_string(),
            node_id: node.id(),
            has_store: true,
            is_leader: node.is_leader(),
            leader_id: node.leader_id().unwrap_or(0),
            term: node.term(),
            commit_index: node.commit_index(),
            applied_index: node.applied_index(),
            voter_count,
            witness_count,
            leader_contact_age_ms: node.leader_contact_age().map(|age| age.as_millis() as u64),
            replication: node.replication(),
        }
    }

    /// Find which zone stores metadata for `path`; `(zone_id, bytes)`.
    /// Iterates the live registry; used by federation join / nested
    /// mount resolution where a root-only lookup would miss.
    pub fn lookup_path(&self, path: &str) -> Result<Option<(String, Vec<u8>)>> {
        bridge_block_on(self.rt().handle(), async {
            let mut open_error = None;
            for zone_id in self.registry.list_zones() {
                let node = match self.try_get_node(&zone_id) {
                    Ok(Some(node)) => node,
                    Ok(None) => continue,
                    Err(error) => {
                        open_error.get_or_insert(error);
                        continue;
                    }
                };
                if let Some(bytes) = node.with_state_machine(|sm| sm.get_metadata(path)).await? {
                    return Ok(Some((zone_id, bytes)));
                }
            }
            open_error.map_or(Ok(None), Err)
        })
    }

    /// Mount target zone at `mount_path` inside parent zone (NFS-style).
    ///
    /// An enrolled target grants one reference per physical parent slot.
    /// Repeating the same selection reuses its grant. For scalar-accounted
    /// targets, `increment_links` controls the counter update.
    pub fn mount(
        &self,
        parent_zone_id: &str,
        mount_path: &str,
        target_zone_id: &str,
        increment_links: bool,
    ) -> Result<()> {
        self.mount_subtree(
            parent_zone_id,
            mount_path,
            target_zone_id,
            contracts::VFS_ROOT,
            increment_links,
        )
    }

    /// Like [`Self::mount`], but exposing only `target_subtree` of the target
    /// zone.
    ///
    /// A separate entry point for the same reason `ZoneMetaStore` has one:
    /// every existing caller mounts a WHOLE zone, and making them all say `"/"`
    /// would be one more place for one of them to say something else. The
    /// subtree is what keeps several mounts of ONE zone from aliasing
    /// (nexi-lab/nexus-vfs#361).
    pub fn mount_subtree(
        &self,
        parent_zone_id: &str,
        mount_path: &str,
        target_zone_id: &str,
        target_subtree: &str,
        increment_links: bool,
    ) -> Result<()> {
        let (parent, target) = self.mount_groups(parent_zone_id, target_zone_id)?;
        self.mount_on(
            &parent,
            mount_path,
            &target,
            target_subtree,
            increment_links,
        )
    }

    fn mount_groups(
        &self,
        parent: &str,
        target: &str,
    ) -> Result<(Arc<ZoneHandle>, Arc<ZoneHandle>)> {
        let parent = self
            .try_get_zone(parent)?
            .ok_or_else(|| RaftError::InvalidState(format!("Parent zone '{parent}' not found")))?;
        let target = self
            .try_get_zone(target)?
            .ok_or_else(|| RaftError::InvalidState(format!("Target zone '{target}' not found")))?;
        Ok((parent, target))
    }

    fn mount_on(
        &self,
        parent: &ZoneHandle,
        mount_path: &str,
        target: &ZoneHandle,
        target_subtree: &str,
        increment_links: bool,
    ) -> Result<()> {
        let parent_zone_id = parent.zone_id();
        let target_zone_id = target.zone_id();
        // R12: a deprovisioned target must not gain a mount. A RESIDENT
        // target bypasses the cold-boot materialize gate (that gate only
        // sees zones materializing from disk), so the deletion check is
        // repeated here — the same epoch-vs-creation comparison the boot
        // and purge paths use. This closes the mount side of the
        // deprovision/mount race to the (replication-lag + interleave)
        // window shared by both checks.
        if self.deleted_newer_than_disk(target_zone_id) {
            return Err(RaftError::InvalidState(format!(
                "Target zone '{}' was deprovisioned; mount refused",
                target_zone_id
            )));
        }

        let handle = self.rt().handle().clone();

        match bridge_block_on(&handle, parent.publish_mount(mount_path, target, target_subtree, crate::zone_handle::DeclarationMode::Create))? {
            Some(crate::raft::mount_parent::Status::Mounted) => return Ok(()),
            Some(status) => return Err(RaftError::InvalidState(format!(
                "mount {parent_zone_id}:{mount_path} could not publish {target_zone_id}:{target_subtree}: {status:?}"
            ))),
            None => {}
        }
        self.mount_flat_subtree(
            parent,
            target,
            mount_path,
            target_subtree,
            encode_mount_metadata(mount_path, parent_zone_id, target_zone_id, target_subtree),
            increment_links,
        )
    }

    fn mount_flat_subtree(
        &self,
        parent: &ZoneHandle,
        target: &ZoneHandle,
        mount_path: &str,
        target_subtree: &str,
        mount_bytes: Vec<u8>,
        increment_links: bool,
    ) -> Result<()> {
        let handle = self.rt().handle().clone();
        let parent_node = parent.consensus_node();
        let target_node = target.consensus_node();
        let existing = plain_mount_entry(&handle, &parent_node, mount_path)?;

        if let Some(ref meta) = existing {
            if mount_points_to(meta, parent.zone_id(), target.zone_id(), target_subtree) {
                return Ok(());
            }
            if meta.entry_type == DT_MOUNT {
                if meta.target_zone_id == target.zone_id() {
                    return Err(RaftError::InvalidState(format!(
                        "Mount point '{}' already mounts a different subtree of zone '{}' \
                         ('{}' != '{}'); unmount first",
                        mount_path,
                        target.zone_id(),
                        meta.target_subtree,
                        target_subtree
                    )));
                }
                return Err(RaftError::InvalidState(format!(
                    "Mount point '{}' is already a DT_MOUNT in zone '{}'. Unmount first.",
                    mount_path,
                    parent.zone_id()
                )));
            }
            if meta.entry_type != DT_DIR {
                return Err(RaftError::InvalidState(format!(
                    "Mount point '{}' is not a directory (type={}) in zone '{}'. \
                     Mount points must be directories.",
                    mount_path,
                    meta.entry_type,
                    parent.zone_id()
                )));
            }
        }

        if increment_links {
            // A later ask reads the row as a mount that is made, so the row
            // is written once the zone that counts its link has a leader.
            bridge_block_on(&handle, target_node.confirmed_term_leader())?;
        }
        propose_set_metadata(&handle, &parent_node, mount_path, mount_bytes)?;

        if increment_links {
            if let Err(error) = propose_adjust_counter(&handle, &target_node, I_LINKS_COUNT_KEY, 1)
            {
                tracing::warn!(
                    parent_zone = parent.zone_id(),
                    mount_path,
                    target_zone = target.zone_id(),
                    %error,
                    "mount row is written and counting its link returned an error"
                );
                return Err(error);
            }
        }

        Ok(())
    }

    /// Release one mount, restore its directory and return the former target zone.
    pub fn unmount(&self, parent_zone_id: &str, mount_path: &str) -> Result<Option<String>> {
        let parent = self.try_get_zone(parent_zone_id)?.ok_or_else(|| {
            RaftError::InvalidState(format!("Parent zone '{parent_zone_id}' not found"))
        })?;
        if let Some(target) = self.withdraw_mount(
            &parent,
            mount_path,
            None,
            crate::raft::mount_parent::Disposition::RestoreDirectory,
        )? {
            return Ok(Some(target));
        }
        let parent_node = parent.consensus_node();
        let handle = self.rt().handle().clone();

        let existing = bridge_block_on(
            &handle,
            parent_node.with_state_machine(|sm: &FullStateMachine| sm.get_metadata(mount_path)),
        )
        .map_err(|e| RaftError::Raft(format!("get_metadata: {}", e)))?
        .map(|bytes| decode_file_metadata(&bytes))
        .transpose()
        .map_err(|e| RaftError::Raft(format!("decode existing: {}", e)))?;

        let existing = match existing {
            Some(m) if m.entry_type == DT_MOUNT => m,
            _ => {
                return Err(RaftError::InvalidState(format!(
                    "'{}' is not a mount point in zone '{}'",
                    mount_path, parent_zone_id
                )));
            }
        };

        let target_zone_id_opt: Option<String> = if existing.target_zone_id.is_empty() {
            None
        } else {
            Some(existing.target_zone_id.clone())
        };

        let target_node = match target_zone_id_opt.as_deref() {
            Some(target) => self.try_get_node(target)?,
            None => None,
        };

        // Restore DT_DIR at the mount point.
        let dir_bytes = encode_file_metadata(mount_path, DT_DIR, parent_zone_id, "");
        propose_set_metadata(&handle, &parent_node, mount_path, dir_bytes)?;

        if let Some(target_node) = target_node {
            propose_adjust_counter(&handle, &target_node, I_LINKS_COUNT_KEY, -1)?;
        }

        Ok(target_zone_id_opt)
    }

    // ── Shared-zone registry (peer discovery) ────────────────────────
    //
    // SSOT for federation share metadata lives in the root zone's raft
    // state machine, keyed under `SHARE_REGISTRY_PREFIX + origin_path`.
    // One `FileMetadata` row per shared subtree carries
    // `target_zone_id = new_zone_id`.  Because the root zone is raft-
    // replicated to every cluster member, a peer that wants to join a
    // shared zone just queries its **local** root-zone state — no
    // separate peer-discovery RPC needed.

    /// Canonical registry key for `origin_path`.
    fn share_registry_key(origin_path: &str) -> String {
        // Concatenate the reserved prefix with the absolute origin path.
        // Origin paths are VFS-global ("/corp/eng/shared-X") → result is
        // "/__shares__/corp/eng/shared-X". Empty / non-absolute inputs
        // fall back to prefix itself (caller should have validated).
        if origin_path.is_empty() || !origin_path.starts_with('/') {
            contracts::SHARE_REGISTRY_PREFIX.to_string()
        } else {
            format!("{}{}", contracts::SHARE_REGISTRY_PREFIX, origin_path)
        }
    }

    /// Register `origin_path → zone_id` in the root zone's share
    /// registry.  Must be called on the raft leader (propose forwards
    /// to leader on follower, so follower-side calls also work but
    /// incur one extra RPC hop).  Idempotent: re-registering the same
    /// pair is a no-op at steady state (raft log gets a duplicate
    /// SetMetadata, state machine settles to the same value).
    pub fn register_share(&self, origin_path: &str, zone_id: &str) -> Result<()> {
        let root = self
            .registry
            .get_node(contracts::ROOT_ZONE_ID)
            .ok_or_else(|| {
                RaftError::InvalidState(
                    "root zone not found — share registry requires a live root raft group"
                        .to_string(),
                )
            })?;
        let key = Self::share_registry_key(origin_path);
        // Encode as a DT_REG FileMetadata; target_zone_id carries the
        // advertised zone. backend_name is a marker that tells readers
        // "this is a share registry row, not a user inode".
        let value = encode_file_metadata(&key, DT_REG, contracts::ROOT_ZONE_ID, zone_id);
        let handle = self.rt().handle().clone();
        propose_set_metadata(&handle, &root, &key, value)
    }

    /// Resolve `origin_path` back to the zone id a peer shared it as.
    /// Returns `None` when no share has been registered for that path
    /// (caller treats as "zone not advertised").
    pub fn lookup_share(&self, origin_path: &str) -> Result<Option<String>> {
        let root = self
            .registry
            .get_node(contracts::ROOT_ZONE_ID)
            .ok_or_else(|| {
                RaftError::InvalidState(
                    "root zone not found — share registry requires a live root raft group"
                        .to_string(),
                )
            })?;
        let key = Self::share_registry_key(origin_path);
        let handle = self.rt().handle().clone();
        let bytes = bridge_block_on(
            &handle,
            root.with_state_machine(move |sm: &FullStateMachine| sm.get_metadata(&key)),
        )
        .map_err(|e| RaftError::Raft(format!("lookup_share: {}", e)))?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let proto = decode_file_metadata(&bytes).map_err(|e| {
            RaftError::InvalidState(format!("share registry row decode failed: {}", e))
        })?;
        if proto.target_zone_id.is_empty() {
            Ok(None)
        } else {
            Ok(Some(proto.target_zone_id))
        }
    }

    /// Gracefully shut down all zones and the gRPC server.
    pub fn shutdown(&self) {
        bridge_block_on(self.rt().handle(), self.shutdown_async());
    }

    /// Wait for all zone and server tasks to release their resources. Cancelling
    /// this wait leaves the original task available for another shutdown caller.
    pub async fn shutdown_async(&self) {
        let stopped = self.registry.shutdown();
        stopped.released().await;
        let mut owner = self.server_task.lock().await;
        if let Some(tx) = self.shutdown_tx.lock().await.take() {
            let _ = tx.send(true);
        }
        if let Some(server) = owner.as_mut() {
            if let Err(error) = server.await {
                tracing::warn!(%error, "gRPC server task did not finish cleanly");
            }
            owner.take();
        }
        tracing::info!("ZoneManager local_node_id={} shut down", self.node_id);
    }
}

// ── Async wrappers for `#[tokio::main]` callers ───────────────────
//
// `ZoneManager` exposes the sync façade above for callers that drive
// it from a sync context — the `DistributedCoordinator` trait impl
// reached from `Kernel::setattr_mount` (sync because the kernel is
// sync), and tests / founder paths that build their runtime around
// `main()`.
//
// `nexusd-cluster`'s `run_daemon` / `run_share` / `run_join` are
// `#[tokio::main]` async, so calling the sync methods from them
// needs a `spawn_blocking` hop off the
// async worker — otherwise the inner runtime's `block_on` from
// `bridge_block_on` panics if its `block_in_place` releases a worker
// holding an `Arc<Runtime>` referent (same panic shape PR #4011
// introduced `spawn_blocking` for `bootstrap_or_join_zone`).
//
// Rather than push that `spawn_blocking` pattern onto every async call
// site (DRY violation + repeated leaky abstraction), host one wrapper
// per affected method here.  Sync API, `bridge_block_on`,
// `propose_set_metadata`, runtime ownership, and `Drop` semantics are
// all unchanged — zero raft contract risk; the wrappers only add an
// async-friendly entry point.
//
// Only methods that internally (directly or transitively) use
// `bridge_block_on` get a wrapper.  Pure state-read methods like
// `pending_mounts` (mutex lock only, no nested runtime) are safe to
// call from async contexts unwrapped.
impl ZoneManager {
    /// Async wrapper for [`Self::mount`].
    pub async fn mount_async(
        self: &Arc<Self>,
        parent_zone_id: &str,
        mount_path: &str,
        target_zone_id: &str,
        increment_links: bool,
    ) -> Result<()> {
        self.mount_subtree_async(
            parent_zone_id,
            mount_path,
            target_zone_id,
            contracts::VFS_ROOT,
            increment_links,
        )
        .await
    }

    /// Apply one subtree mount off the caller's async worker.
    pub async fn mount_subtree_async(
        self: &Arc<Self>,
        parent_zone_id: &str,
        mount_path: &str,
        target_zone_id: &str,
        target_subtree: &str,
        increment_links: bool,
    ) -> Result<()> {
        let this = Arc::clone(self);
        let parent = parent_zone_id.to_string();
        let path = mount_path.to_string();
        let target = target_zone_id.to_string();
        let subtree = target_subtree.to_string();
        tokio::task::spawn_blocking(move || {
            this.mount_subtree(&parent, &path, &target, &subtree, increment_links)
        })
        .await
        .map_err(|e| RaftError::InvalidState(format!("mount_subtree_async task panicked: {e}")))?
    }

    /// Async wrapper for [`Self::create_zone`].
    pub async fn create_zone_async(self: &Arc<Self>, zone_id: &str) -> Result<Arc<ZoneHandle>> {
        let this = Arc::clone(self);
        let zone_id = zone_id.to_string();
        tokio::task::spawn_blocking(move || this.create_zone(&zone_id))
            .await
            .map_err(|e| RaftError::InvalidState(format!("create_zone_async task panicked: {e}")))?
    }

    /// Async wrapper for [`Self::share_subtree_core`].
    pub async fn share_subtree_core_async(
        self: &Arc<Self>,
        parent_zone_id: &str,
        prefix: &str,
        new_zone_id: &str,
    ) -> Result<usize> {
        let this = Arc::clone(self);
        let parent = parent_zone_id.to_string();
        let prefix = prefix.to_string();
        let new_zone = new_zone_id.to_string();
        tokio::task::spawn_blocking(move || this.share_subtree_core(&parent, &prefix, &new_zone))
            .await
            .map_err(|e| {
                RaftError::InvalidState(format!("share_subtree_core_async task panicked: {e}"))
            })?
    }

    /// Async wrapper for [`Self::bootstrap_static`].
    pub async fn bootstrap_static_async(
        self: &Arc<Self>,
        zones: Vec<String>,
        mounts: BTreeMap<String, MountDecl>,
    ) -> Result<()> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || this.bootstrap_static(&zones, &mounts))
            .await
            .map_err(|e| {
                RaftError::InvalidState(format!("bootstrap_static_async task panicked: {e}"))
            })?
    }

    /// Async wrapper for [`Self::apply_topology`].
    pub async fn apply_topology_async(self: &Arc<Self>, root_zone_id: &str) -> Result<bool> {
        let this = Arc::clone(self);
        let root = root_zone_id.to_string();
        tokio::task::spawn_blocking(move || this.apply_topology(&root))
            .await
            .map_err(|e| {
                RaftError::InvalidState(format!("apply_topology_async task panicked: {e}"))
            })?
    }
}

impl Drop for ZoneManager {
    fn drop(&mut self) {
        // Signal only: the owned runtime's own drop ends the zones' tasks.
        let _ = self.registry.shutdown();
        // Best-effort shutdown signal.
        if let Ok(mut guard) = self.shutdown_tx.try_lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
        // The inner runtime shuts itself down context-correctly — see the `runtime`
        // field.
    }
}

// ── Join-cluster helper (pre-ZoneManager-exists TLS bootstrap) ────────

/// K3s-style join: generate this node's key, have the leader certify it for
/// the persisted opaque Node ID (token-authorized), verify the CA fingerprint
/// from the join token, and write `ca.pem` / `node.pem` / `node-key.pem` into
/// `<data_dir>/tls`. The key never leaves this node. Called BEFORE ZoneManager
/// exists.
pub fn join_cluster_and_provision_tls(
    peer_address: &str,
    join_token: &str,
    data_dir: &std::path::Path,
) -> Result<()> {
    let token_prefix = "K10";
    let separator = "::server:";
    if !join_token.starts_with(token_prefix) {
        return Err(RaftError::Config(
            "Invalid join token: must start with 'K10'".to_string(),
        ));
    }
    let body = &join_token[token_prefix.len()..];
    let sep_pos = body.find(separator).ok_or_else(|| {
        RaftError::Config("Invalid join token: missing '::server:' separator".to_string())
    })?;
    let password = &body[..sep_pos];
    let expected_fingerprint = &body[sep_pos + separator.len()..];

    if password.is_empty() {
        return Err(RaftError::Config(
            "Invalid join token: empty password".to_string(),
        ));
    }
    if !expected_fingerprint.starts_with("SHA256:") {
        return Err(RaftError::Config(
            "Invalid join token: fingerprint must start with 'SHA256:'".to_string(),
        ));
    }

    let data_path = data_dir
        .to_str()
        .ok_or_else(|| RaftError::Config("data directory must be UTF-8".into()))?;
    let node_id = crate::distributed_coordinator::read_or_mint_node_id(data_path)
        .map_err(RaftError::Config)?;

    let endpoint = if peer_address.starts_with("http") {
        peer_address.to_string()
    } else {
        format!("http://{}", peer_address)
    };

    // Owned (see `OwnedRuntime`) so the `?`s below — a refused RPC, a CA fingerprint
    // that does not match, an unwritable TLS dir — report their reason instead of
    // panicking on this runtime's drop while unwinding.
    //
    // Driven with `Runtime::block_on`, NOT `bridge_block_on`: this runtime is
    // current-thread, so nothing but this call drives its IO driver, and a
    // `Handle::block_on` from elsewhere would poll the future while the connect it is
    // waiting on is never polled at all — boot hangs at "auto-enrolling" until the
    // budget expires. Callers reach this from a blocking context (where
    // `Runtime::block_on` is legal) for exactly that reason.
    let runtime = OwnedRuntime::new(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| RaftError::Config(format!("Failed to create runtime: {}", e)))?,
    );

    let (csr_pem, key_pem) =
        crate::transport::generate_node_key_request().map_err(RaftError::Config)?;
    let result = runtime
        .block_on(call_join_cluster(
            &endpoint, node_id, "", "root", password, &csr_pem, 30,
        ))
        .map_err(|e| RaftError::Raft(format!("JoinCluster RPC failed: {}", e)))?;

    let ca_fingerprint = crate::transport::certgen::ca_fingerprint_from_pem(&result.ca_pem)
        .map_err(|e| RaftError::Raft(format!("Failed to compute CA fingerprint: {}", e)))?;
    if ca_fingerprint != expected_fingerprint {
        return Err(RaftError::Raft(format!(
            "CA fingerprint mismatch: expected '{}', got '{}'",
            expected_fingerprint, ca_fingerprint
        )));
    }

    let dir = data_dir.join("tls");
    std::fs::create_dir_all(&dir)
        .map_err(|e| RaftError::Config(format!("Failed to create TLS dir: {}", e)))?;

    std::fs::write(dir.join("ca.pem"), &result.ca_pem)
        .map_err(|e| RaftError::Config(format!("Failed to write ca.pem: {}", e)))?;
    crate::transport::persist_node_identity(&dir, &result.node_cert_pem, &key_pem)
        .map_err(RaftError::Config)?;

    // Persist the cluster API-key secret (if the founder served one) to the
    // single SSOT `tls/api-key-secret`, so this joiner authenticates
    // cluster-minted `sk-` keys with NO local `NEXUS_API_KEY_SECRET`. Absent ⇒
    // founder is auth-off, so write nothing and the joiner stays auth-off too.
    if let Some(secret) = &result.api_key_secret {
        lib::transport_primitives::write_secret(&dir.join("api-key-secret"), secret.as_bytes())
            .map_err(|e| RaftError::Config(format!("Failed to write api-key-secret: {}", e)))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn renewal_fixture() -> (TempDir, Arc<ZoneManager>, TlsConfig, TlsConfig) {
        let directory = TempDir::new().unwrap();
        let (ca, ca_key) = crate::transport::generate_zone_ca("root").unwrap();
        let identity = || {
            let (cert_pem, key_pem) =
                crate::transport::generate_node_cert(7, "root", &ca, &ca_key, &[], None).unwrap();
            TlsConfig {
                cert_pem,
                key_pem,
                ca_pem: ca.clone(),
            }
        };
        let initial = identity();
        let files = TlsFiles {
            cert_path: directory.path().join("node.pem"),
            key_path: directory.path().join("node-key.pem"),
            ca_path: directory.path().join("ca.pem"),
            ca_key_path: None,
            join_token_hash: None,
        };
        std::fs::write(&files.cert_path, &initial.cert_pem).unwrap();
        lib::transport_primitives::write_secret(&files.key_path, &initial.key_pem).unwrap();
        std::fs::write(&files.ca_path, &initial.ca_pem).unwrap();
        let manager = ZoneManager::with_node_id(
            "test-host",
            7,
            directory.path().join("data").to_str().unwrap(),
            Vec::new(),
            "127.0.0.1:0",
            Some(files),
            None,
            None,
        )
        .unwrap();
        (directory, manager, initial, identity())
    }

    #[test]
    fn renewal_publishes_one_shared_installation_after_key_validation() {
        let (_directory, manager, initial, next) = renewal_fixture();
        let credentials = manager.registry().shared_tls();
        let original = credentials.snapshot();
        let mut wrong_key = next.clone();
        wrong_key.key_pem = initial.key_pem;
        assert!(manager.install_node_identity(wrong_key).is_err());
        assert!(credentials.is_current(&original));

        manager.install_node_identity(next.clone()).unwrap();
        assert!(!credentials.is_current(&original));
        assert_eq!(manager.node_tls().unwrap(), Some(next.clone()));
        assert_eq!(credentials.snapshot().config().unwrap(), Some(&next));
        credentials.replace(lib::transport_primitives::TlsPolicy::Rejected("revoked"));
        assert_eq!(manager.node_tls(), Err("revoked".into()));
        assert!(manager.install_node_identity(next).is_err());
        assert_eq!(manager.node_tls(), Err("revoked".into()));
    }

    #[test]
    fn renewal_preserves_rejection_or_replacement_during_validation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (_directory, manager, initial, next) = renewal_fixture();
        let notifications = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&notifications);
        manager.on_node_identity(Box::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
        }));
        let credentials = manager.registry().shared_tls();
        let original = credentials.snapshot();
        credentials.replace(lib::transport_primitives::TlsPolicy::Configured(
            initial.clone(),
        ));
        let reinstalled = credentials.snapshot();
        assert_eq!(
            manager.install_node_identity_from(&original, next.clone()),
            Err("Node credential installation changed during renewal validation".into())
        );
        assert!(credentials.is_current(&reinstalled));
        assert_eq!(manager.node_tls().unwrap(), Some(initial.clone()));
        credentials.replace(lib::transport_primitives::TlsPolicy::Rejected("revoked"));
        assert_eq!(
            manager.install_node_identity_from(&reinstalled, next.clone()),
            Err("Node credential installation changed during renewal validation".into())
        );
        assert_eq!(manager.node_tls(), Err("revoked".into()));
        assert_eq!(notifications.load(Ordering::SeqCst), 0);

        credentials.replace(lib::transport_primitives::TlsPolicy::Configured(initial));
        manager.install_node_identity(next.clone()).unwrap();
        assert_eq!(manager.node_tls().unwrap(), Some(next));
        assert_eq!(notifications.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn mismatched_node_certificate_is_refused_before_opening_zone_storage() {
        let directory = TempDir::new().unwrap();
        let data = directory.path().join("data");
        let (ca, ca_key) = crate::transport::generate_zone_ca("root").unwrap();
        let (cert, key) =
            crate::transport::generate_node_cert(7, "root", &ca, &ca_key, &[], None).unwrap();
        let files = TlsFiles {
            cert_path: directory.path().join("node.pem"),
            key_path: directory.path().join("node-key.pem"),
            ca_path: directory.path().join("ca.pem"),
            ca_key_path: None,
            join_token_hash: None,
        };
        std::fs::write(&files.cert_path, &cert).unwrap();
        lib::transport_primitives::write_secret(&files.key_path, &key).unwrap();
        std::fs::write(&files.ca_path, &ca).unwrap();
        let result = ZoneManager::with_node_id(
            "test-host",
            9,
            data.to_str().unwrap(),
            Vec::new(),
            "127.0.0.1:0",
            Some(files.clone()),
            None,
            None,
        );
        let Err(RaftError::Config(error)) = result else {
            panic!("mismatched certificate must fail before starting the node");
        };
        assert!(error.contains("configured Raft Node ID is 9"), "{error}");
        assert!(
            !data.exists(),
            "refusal must leave existing zone storage alone"
        );
        assert_eq!(std::fs::read(files.cert_path).unwrap(), cert);
    }

    /// Reusable ZoneManager fixture binding to an OS-allocated port so
    /// parallel tests don't collide.  Tests must drop the returned
    /// TempDir last so the on-disk redb is unlinked after the manager
    /// shuts its runtime down.
    fn make_zm(node_id: u64) -> (Arc<ZoneManager>, TempDir) {
        let dir = TempDir::new().expect("tempdir");
        let zm = ZoneManager::with_node_id(
            "test-host",
            node_id,
            dir.path().to_str().expect("utf-8"),
            vec![],
            "127.0.0.1:0",
            None,
            None,
            None,
        )
        .expect("ZoneManager");
        zm.allow_storage_upgrade();
        (zm, dir)
    }

    /// A zone has one founding under a node id, whichever caller asks for it.
    /// The record of the zones a node began lies outside their stores, so a
    /// store that is gone is told from a zone that never was. The record
    /// follows the founding: a process that stopped between the two holds the
    /// zone without it, and completes it from the stores it finds at its next
    /// start.
    #[test]
    fn a_zone_is_founded_once_and_its_lost_store_is_not_replaced() {
        use crate::node_storage::{begun_zones, ZONES_FILE};

        let home = contracts::home_zone_id(7);
        for (zone, joins_by) in [
            (home.as_str(), "does not join"),
            ("books", "out of the zone's membership"),
        ] {
            for stopped_before_the_record in [false, true] {
                let dir = TempDir::new().expect("tempdir");
                let path = dir.path().to_str().expect("utf-8").to_string();
                let manager = || {
                    ZoneManager::with_node_id(
                        "h1",
                        7,
                        &path,
                        vec![],
                        "127.0.0.1:0",
                        None,
                        None,
                        None,
                    )
                    .expect("zone manager")
                };
                let recorded = || {
                    begun_zones(dir.path())
                        .expect("read the record")
                        .contains(zone)
                };
                let founder = manager();
                assert!(!recorded());
                founder.found_federation_zone(zone).expect("the founding");
                assert!(recorded());
                founder
                    .found_federation_zone(zone)
                    .expect("a held zone stays");
                let other = contracts::home_zone_id(8);
                let refused = founder
                    .found_federation_zone(&other)
                    .err()
                    .expect("a node founds no home zone but its own")
                    .to_string();
                assert!(refused.contains("which founds it"), "{refused}");
                assert!(founder.hosts_zone(zone) && !founder.hosts_zone(&other));
                founder.shutdown();
                drop(founder);
                if stopped_before_the_record {
                    std::fs::remove_file(dir.path().join(ZONES_FILE)).expect("lose the record");
                }

                let restarted = manager();
                restarted
                    .found_federation_zone(zone)
                    .expect("a zone held after a restart stays");
                assert!(recorded());
                assert!(!restarted.lost_store(zone).expect("read the record"));
                restarted.shutdown();
                drop(restarted);

                std::fs::remove_dir_all(dir.path().join(zone)).expect("lose the store");
                let bereft = manager();
                assert!(bereft.lost_store(zone).expect("read the record"));
                let refused = bereft
                    .found_federation_zone(zone)
                    .err()
                    .expect("a founded zone is not founded again")
                    .to_string();
                assert!(refused.contains("is founded once"), "{refused}");
                let refused = bereft
                    .join_zone(zone, true)
                    .err()
                    .expect("a lost store is not replaced by a join of this node's own")
                    .to_string();
                assert!(refused.contains(joins_by), "{refused}");
                assert!(!bereft.hosts_zone(zone));
                assert!(!dir.path().join(zone).exists(), "no store was laid down");
                bereft.shutdown();
            }
        }
    }

    #[test]
    fn data_zone_genesis_preserves_the_original_format_across_reopen() {
        fn target(zone: Arc<ZoneHandle>) -> Option<[u8; 16]> {
            assert!(zone.wait_for_leader(std::time::Duration::from_secs(10)));
            zone.runtime_handle()
                .block_on(
                    zone.consensus_node()
                        .confirmed_read(crate::raft::FullStateMachine::mount_reference_target),
                )
                .unwrap()
        }

        let directory = TempDir::new().unwrap();
        let managed = directory.path().join("managed");
        let id = crate::raft::prepare_empty_node(&managed, None).unwrap();
        let (ca_pem, ca_key) = crate::transport::generate_zone_ca("root").unwrap();
        let (cert_pem, key_pem) =
            crate::transport::generate_node_cert(id, "root", &ca_pem, &ca_key, &[], None).unwrap();
        let tls = Some(TlsConfig {
            cert_pem,
            key_pem,
            ca_pem,
        });
        let open = |path: &std::path::Path, identity| {
            ZoneManager::with_node_id_profile(
                "test-host",
                id,
                path.to_str().unwrap(),
                Vec::new(),
                "127.0.0.1:0",
                SharedTlsConfig::new(identity),
                None,
                None,
                ZoneLoadPolicy::OnDemand,
                RuntimeProfile::Networked,
            )
            .unwrap()
        };
        let flat = open(&directory.path().join("flat"), tls.clone());
        assert_eq!(
            target(flat.found_federation_zone("documents").unwrap()),
            None
        );
        flat.shutdown();
        drop(flat);
        let secured = open(&managed, tls.clone());
        assert_eq!(target(secured.create_zone("existing").unwrap()), None);
        assert_eq!(
            target(secured.found_federation_zone("existing").unwrap()),
            None
        );
        for zone in contracts::RESERVED_ZONE_IDS {
            assert_eq!(target(secured.found_federation_zone(zone).unwrap()), None);
        }
        let original = target(secured.found_federation_zone("documents").unwrap())
            .expect("fresh federation data zone has a physical target");
        secured.shutdown();
        drop(secured);

        let reopened = open(&managed, None);
        assert_eq!(
            target(reopened.found_federation_zone("existing").unwrap()),
            None
        );
        assert_eq!(
            target(reopened.found_federation_zone("documents").unwrap()),
            Some(original)
        );
        assert_eq!(
            target(reopened.found_federation_zone("plain").unwrap()),
            None
        );
        reopened.shutdown();
        drop(reopened);

        let restored = open(&managed, tls);
        assert_eq!(
            target(restored.found_federation_zone("plain").unwrap()),
            None
        );
        assert_eq!(
            target(restored.found_federation_zone("documents").unwrap()),
            Some(original)
        );
        restored.shutdown();
    }

    #[test]
    fn a_delayed_unmount_cannot_remove_a_redeclared_subtree_even_after_switching_back() {
        use crate::raft::mount_parent::{Intent, Status};
        use crate::raft::mount_references::{Decision, Operation as Reference};

        let (manager, _directory) = make_zm(1);
        let root = manager.create_zone("root").unwrap();
        let books = manager.create_zone("books").unwrap();
        for group in [&root, &books] {
            assert!(group.wait_for_leader(std::time::Duration::from_secs(5)));
        }
        let rt = manager.runtime_handle();
        let issued = rt
            .block_on(
                books
                    .consensus_node()
                    .commit_mount_reference(Reference::Found { target: [19; 16] }),
            )
            .unwrap();
        assert_eq!(issued.decision, Decision::Accepted);
        let declare = |subtree: &str| {
            let decl = MountDecl {
                zone: "books".into(),
                subtree: subtree.into(),
            };
            let mounts = BTreeMap::from([("/shelf".into(), decl)]);
            manager
                .bootstrap_static(&["books".into()], &mounts)
                .unwrap();
            assert!(
                manager.apply_topology("root").unwrap(),
                "publish /shelf at {subtree}"
            );
            let bytes = root.get_metadata("/shelf").unwrap().unwrap();
            assert!(mount_points_to(
                &decode_file_metadata(&bytes).unwrap(),
                "root",
                "books",
                subtree
            ));
        };
        declare("/a");
        let parent = rt.block_on(root.ensure_mount_parent()).unwrap().id;
        rt.block_on(root.qualify_mount_parent(parent, None))
            .unwrap();
        let selected = rt
            .block_on(
                root.consensus_node()
                    .confirmed_read(|sm| sm.mount_generation_at(parent, "/shelf")),
            )
            .unwrap()
            .unwrap();
        let references = manager
            .get_links_count_linearizable("books")
            .unwrap()
            .unwrap();
        for subtree in ["/b", "/a"] {
            declare(subtree);
            assert_eq!(
                manager.get_links_count_linearizable("books").unwrap(),
                Some(references)
            );
        }
        let delayed = rt
            .block_on(root.accept_parent_mount(
                parent,
                "old-view".into(),
                Intent::UnmountAt {
                    path: "/shelf".into(),
                    generation: Some(selected),
                },
            ))
            .unwrap();
        assert_eq!(delayed.status, Status::Occupied);
        let bytes = root.get_metadata("/shelf").unwrap().unwrap();
        assert!(mount_points_to(
            &decode_file_metadata(&bytes).unwrap(),
            "root",
            "books",
            "/a"
        ));
        assert_eq!(
            manager.get_links_count_linearizable("books").unwrap(),
            Some(references)
        );
        manager.shutdown();
    }

    #[test]
    fn a_regular_file_cannot_become_a_declared_subtree() {
        use crate::raft::mount_references::Operation;
        let (manager, _directory) = make_zm(1);
        let root = manager.create_zone("root").unwrap();
        let books = manager.create_zone("books").unwrap();
        for group in [&root, &books] {
            assert!(group.wait_for_leader(std::time::Duration::from_secs(5)));
        }
        let rt = manager.runtime_handle();
        rt.block_on(
            books
                .consensus_node()
                .commit_mount_reference(Operation::Found { target: [19; 16] }),
        )
        .unwrap();
        let declare = |subtree| {
            let mounts =
                BTreeMap::from([("/shelf".into(), MountDecl::subtree_of("books", subtree))]);
            manager
                .bootstrap_static(&["books".into()], &mounts)
                .unwrap();
            manager.apply_topology("root").unwrap()
        };
        assert!(declare("/first"));
        let original = root.get_metadata("/shelf").unwrap().unwrap();
        let links = manager.get_links_count_linearizable("books").unwrap();
        let file = encode_file_metadata("/ledger", DT_REG, "books", "");
        books
            .set_metadata("/ledger", file.clone(), crate::Consistency::Sc)
            .unwrap();
        assert!(
            !declare("/ledger"),
            "a regular file cannot serve directory operations"
        );
        assert_eq!(books.get_metadata("/ledger").unwrap(), Some(file));
        assert_eq!(root.get_metadata("/shelf").unwrap(), Some(original));
        assert_eq!(
            manager.get_links_count_linearizable("books").unwrap(),
            links
        );
        manager.shutdown();
    }

    #[test]
    fn new_mounts_publish_only_the_mount_image_in_the_parent() {
        let (manager, _directory) = make_zm(1);
        let root = contracts::ROOT_ZONE_ID;
        let parent = manager.create_zone(root).unwrap();
        let target = manager.create_zone("books").unwrap();
        for zone in [&parent, &target] {
            assert!(zone.wait_for_leader(std::time::Duration::from_secs(5)));
        }
        let (send, applied) = std::sync::mpsc::channel();
        let _subscription = parent
            .consensus_node()
            .subscribe_apply_observer(move |entry| {
                if let Command::SetMetadata { key, value } = entry.command {
                    if matches!(key.as_str(), "/declared" | "/requested") {
                        let image = decode_file_metadata(value).unwrap();
                        send.send((key.clone(), image.entry_type)).unwrap();
                    }
                }
            })
            .unwrap();

        let declared = BTreeMap::from([("/declared".into(), MountDecl::whole_zone("books"))]);
        manager
            .bootstrap_static(&["books".into()], &declared)
            .unwrap();
        assert!(manager.apply_topology(root).unwrap());
        manager.mount(root, "/requested", "books", true).unwrap();
        manager.mount(root, "/requested", "books", true).unwrap();
        assert_eq!(manager.get_links_count("books").unwrap(), Some(2));
        assert_eq!(
            manager.unmount(root, "/requested").unwrap().as_deref(),
            Some("books")
        );
        let images: Vec<_> = applied.try_iter().collect();
        assert_eq!(
            images,
            [
                ("/declared".into(), DT_MOUNT),
                ("/requested".into(), DT_MOUNT),
                ("/requested".into(), DT_DIR),
            ]
        );
    }

    #[test]
    fn test_create_zone_repeated_is_noop() {
        // A second create_zone returns the existing handle; it never
        // re-bootstraps or shadows the original raft group.
        let (zm, _dir) = make_zm(1);
        let h1 = zm.create_zone("z1").expect("first create");
        let h2 = zm.create_zone("z1").expect("second create idempotent");
        assert_eq!(h1.zone_id(), h2.zone_id());
        assert_eq!(
            h1.consensus_node().coherence_id(),
            h2.consensus_node().coherence_id()
        );
    }

    #[test]
    fn test_share_subtree_core_after_fresh_create_no_notleader_race() {
        // Regression: ``share_subtree_core`` writes (``propose_set_metadata``)
        // target the freshly-created ``new_zone`` raft group.  Before the
        // SSOT wait moved into the helper, callers had to ``wait_for_leader``
        // themselves between ``create_zone`` and ``share_subtree_core``;
        // forgetting that (or waiting on the wrong zone, like the offline
        // ``nexusd-cluster share`` CLI did against ``parent_zone``) raced the
        // raft election and surfaced as ``NotLeader { leader_hint:
        // Some(self_id) }`` ~400 ms into the call.  This pin keeps the
        // contract: the helper owns its leadership precondition, so
        // back-to-back ``create_zone`` + ``share_subtree_core`` on a
        // single-node cluster must succeed without external waits.
        let (zm, _dir) = make_zm(1);
        // Seed a parent zone with one entry under ``/shared`` so the
        // share copies something non-trivial — the propose path against
        // ``new_zone`` is what we're really exercising.
        let parent = zm
            .create_zone(contracts::ROOT_ZONE_ID)
            .expect("root create");
        assert!(
            parent.wait_for_leader(std::time::Duration::from_secs(5)),
            "root must elect itself as 1-voter leader"
        );
        let meta = encode_file_metadata("/shared", DT_DIR, contracts::ROOT_ZONE_ID, "");
        let handle = zm.rt().handle().clone();
        let root_node = zm
            .registry
            .get_node(contracts::ROOT_ZONE_ID)
            .expect("root node");
        propose_set_metadata(&handle, &root_node, "/shared", meta).expect("seed /shared");

        // Fresh shared zone — created immediately before the share call
        // so the raft tick driver has had no time to elect.  Under the
        // old contract this raced and returned NotLeader.
        zm.create_zone("sharedzone").expect("shared zone create");
        let copied = zm
            .share_subtree_core(contracts::ROOT_ZONE_ID, "/shared", "sharedzone")
            .expect("share_subtree_core must wait for new_zone leader internally");
        assert!(copied >= 1, "at least the /shared root entry copied");
    }

    #[test]
    fn test_create_zone_after_join_with_persisted_conf_state_is_noop() {
        // Cross-process restart: zone "z1" was created in a prior
        // process (1-voter under the opaque-ID contract), redb files
        // persist on disk.  A subsequent process loading from disk
        // must no-op `create_zone` rather than reset the ConfState —
        // restart paths must always preserve persisted membership.
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().to_str().expect("utf-8").to_string();
        {
            let zm =
                ZoneManager::with_node_id("h1", 1, &path, vec![], "127.0.0.1:0", None, None, None)
                    .expect("zm-1");
            zm.create_zone("z1").expect("create");
            // Drop zm — runtime + gRPC server shut down, redb files
            // remain on disk.
        }
        let zm = ZoneManager::with_node_id("h1", 1, &path, vec![], "127.0.0.1:0", None, None, None)
            .expect("zm-2");
        // open_existing_zones_from_disk should have re-loaded "z1"
        // with the persisted ConfState; create_zone with identical
        // (empty) peer list must hit the idempotency branch.
        assert!(zm.get_zone("z1").is_some(), "zone reloaded from disk");
        let _ = zm.create_zone("z1").expect("create idempotent on restart");
    }

    #[test]
    fn a_forced_start_dates_a_replica_and_no_stopped_creation() {
        use crate::raft::zone_persistence::StoppedCreation;
        use crate::raft::ZonePersistence;
        let manager = |path: &str| {
            ZoneManager::with_node_id("h1", 1, path, vec![], "127.0.0.1:0", None, None, None)
                .expect("zone manager")
        };
        // The stop precedes the start, whose index removes a staged history,
        // or follows it, and the creation meets the staged history itself.
        for (stop, indexed) in StoppedCreation::ALL
            .into_iter()
            .flat_map(|stop| [(stop, false), (stop, true)])
        {
            let dir = TempDir::new().expect("tempdir");
            let path = dir.path().to_str().expect("utf-8").to_string();
            let epoch = || ZonePersistence::read_creation_epoch(dir.path(), "z1");
            let stopped = || stop.leave(dir.path(), "z1");
            {
                let before = indexed.then(stopped);
                let zm = manager(&path);
                let zone_dir = before.unwrap_or_else(stopped);
                // A start with `--force` dates each zone before it creates it.
                zm.bump_creation_epoch("z1");
                assert!(
                    !ZonePersistence::has_replica_record(&zone_dir).unwrap(),
                    "{stop:?}: a stopped creation is dated"
                );
                zm.create_zone("z1")
                    .expect("the stopped creation is founded");
                assert_eq!(epoch(), Some(0), "{stop:?}");
                zm.bump_creation_epoch("z1");
                assert!(epoch() > Some(0), "{stop:?}: the replica is not dated");
            }
            let zm = manager(&path);
            assert!(zm.get_zone("z1").is_some(), "{stop:?}: the zone resumes");
        }
    }
}

#[cfg(test)]
#[path = "zone_manager/shutdown_tests.rs"]
mod shutdown_tests;

#[cfg(test)]
mod bind_failure_tests {
    use super::addr_in_use;

    /// A tonic bind failure arrives wrapped, so the check has to walk the chain rather
    /// than look at the top-level error.
    #[derive(Debug)]
    struct Wrapped(std::io::Error);

    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "connection error")
        }
    }

    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn a_taken_address_is_recognised_through_the_wrapper() {
        let e = Wrapped(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "address already in use",
        ));
        assert!(addr_in_use(&e));
    }

    #[test]
    fn an_unassigned_address_is_not_a_taken_one() {
        // A Tailscale address while the tunnel is down: the operator's action is
        // different, so the two must not share a message.
        let e = Wrapped(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "cannot assign requested address",
        ));
        assert!(!addr_in_use(&e));
    }

    #[test]
    fn no_io_error_in_the_chain_is_not_a_taken_address() {
        #[derive(Debug)]
        struct Tls;
        impl std::fmt::Display for Tls {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "tls handshake failed")
            }
        }
        impl std::error::Error for Tls {}
        assert!(!addr_in_use(&Tls));
    }
}
