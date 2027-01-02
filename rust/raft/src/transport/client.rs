//! gRPC client for Raft transport.
//!
//! Provides a client to communicate with other Raft nodes using tonic gRPC.

use super::proto::nexus::raft::{
    node_enrollment_service_client::NodeEnrollmentServiceClient,
    raft_command::Command as ProtoCommandVariant, raft_query::Query as ProtoQueryVariant,
    zone_api_service_client::ZoneApiServiceClient,
    zone_transport_service_client::ZoneTransportServiceClient, AcquireLock,
    AllowSessionMinterRequest, BindAgentNodeRequest, DeleteMetadata, DeleteZoneRequest,
    DenySessionMinterRequest, DiscoverZonesRequest, EcReplicationEntry, ExtendLock,
    GetClusterInfoRequest, GetCrlRequest, GetLockInfo, GetMetadata, JoinClusterRequest,
    JoinZoneRequest, ListForeignCasRequest, ListKeysRequest, ListMetadata,
    ListSessionMintersRequest, MintAgentRequest, MintKeyRequest, MintSessionAgentRequest,
    PrepareReplicaControlReaderRequest, PrepareReplicaControlReaderResponse, ProposeRequest,
    PutMetadata, QueryRequest, RaftCommand, RaftQuery, RegisterForeignCaRequest, ReleaseLock,
    RemoveNodeRequest, RemoveVoterRequest, RenewLocalNodeCertificateRequest,
    RenewNodeCertificateRequest, RenewSessionAgentRequest, ReplicateEntriesRequest,
    RevokeAgentCertRequest, RevokeKeyRequest, SnapshotChunkRequest, SnapshotEcStateRequest,
    StepBoundary, StepMessageRequest, StepMessageResponse, UnregisterForeignCaRequest,
};
use super::{NodeAddress, Result, TransportError};
use lib::transport_primitives::{SharedTlsConfig, TlsSnapshot};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tonic::transport::Channel;

/// Default TTL for cached gRPC clients. Connections older than this are
/// evicted on next access and a fresh connection is established.
///
/// 60s is a balance: long enough that normal send/heartbeat traffic reuses
/// the Channel for many RPCs, short enough that a peer-restart-induced dead
/// connection not caught by HTTP/2 keep-alive is still forcibly refreshed
/// within a minute.
const DEFAULT_CLIENT_TTL: Duration = Duration::from_secs(60);

/// Connection-lifecycle observability for the raft client pool.
///
/// Typed so the level and fields for each phase are fixed at one site. The
/// distinct phases — first connect, routine TTL-driven pool refresh, and the
/// reconnect after a send failure — used to emit identical INFO "Connecting /
/// Connected" lines, so a routine ~60s refresh was indistinguishable from a
/// real reconnect and spammed INFO. The failure itself is WARNed at the send
/// site (`transport_loop`); this type owns only the connect side, and its
/// variants pin the level (Connected → INFO, Refreshed → DEBUG) so a routine
/// refresh can never be mislabelled as a fresh connection again.
///
/// `target` is intentionally omitted so `tracing` derives `module_path!()`
/// (`nexus_raft::transport::client`) — keeping the target `::`-namespaced by
/// construction (enforced workspace-wide by the observability lint).
enum ClientPoolEvent<'a> {
    /// First connection to a peer, or the reconnect after a failure the
    /// transport loop already WARNed about. Operator-meaningful → INFO.
    Connected { peer: u64, endpoint: &'a str },
    /// Routine refresh of a still-reachable peer whose pooled channel crossed
    /// the TTL. Housekeeping → DEBUG (must not spam INFO every interval).
    Refreshed { peer: u64, age_secs: u64 },
}

impl ClientPoolEvent<'_> {
    fn emit(&self) {
        match *self {
            ClientPoolEvent::Connected { peer, endpoint } => tracing::info!(
                phase = "connected",
                peer_node_id = peer,
                endpoint = endpoint,
                "raft client connected",
            ),
            ClientPoolEvent::Refreshed { peer, age_secs } => tracing::debug!(
                phase = "refreshed",
                peer_node_id = peer,
                age_secs = age_secs,
                "raft client pool entry refreshed (TTL expired)",
            ),
        }
    }
}

/// Configuration for Raft transport client.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Request timeout.
    pub request_timeout: Duration,
    /// Keep-alive interval.
    pub keep_alive_interval: Duration,
    /// Keep-alive timeout.
    pub keep_alive_timeout: Duration,
    /// The credential installation shared with the registry and listener.
    pub tls: SharedTlsConfig,
}

impl Default for ClientConfig {
    fn default() -> Self {
        // Industry-standard gRPC keep-alive numbers — same shape as
        // etcd / TiKV / Consul defaults.  Covers same-LAN, docker-
        // network, and WAN-via-Tailscale paths with the same config.
        //
        // Recovery from a stale peer (node restart, network blip) is
        // driven by raft-rs's own `Progress` state machine — the
        // transport layer reports send failures back via
        // `report_unreachable` / `report_snapshot` and raft-rs
        // transitions the peer to `Probe` state, retrying on the
        // next tick.  Aggressive transport-level fast-fail
        // (`connect_timeout=2s`, `keep_alive_interval=2s`,
        // `keep_alive_timeout=3s` — the previous defaults) is no
        // longer needed for recovery and actively breaks on paths
        // with normal latency jitter: a Tailscale WAN hop's PING
        // round-trip can exceed 3s under DERP fallback or NAT
        // hole-punch warmup, which would tear down an otherwise
        // healthy connection.
        //
        // The values:
        // - `connect_timeout=10s`: covers Tailscale first-connect
        //   warmup, DERP relay round-trip, and slow same-LAN setup
        //   while still failing-loud on truly unreachable peers.
        // - `keep_alive_interval=30s`: H2 PING only when the
        //   connection has been idle 30s — for raft this is
        //   essentially never (heartbeats flow every ~100ms), so
        //   PINGs only fire when the raft tick stops, which is
        //   itself the failure signal.
        // - `keep_alive_timeout=10s`: PONG must arrive within 10s.
        //   Big enough to absorb WAN jitter, small enough that a
        //   real outage is detected within a tick or two.
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(10),
            keep_alive_interval: Duration::from_secs(30),
            keep_alive_timeout: Duration::from_secs(10),
            tls: SharedTlsConfig::default(),
        }
    }
}

/// Translate the raft [`ClientConfig`] (+ a TLS snapshot) into the shared
/// [`lib::transport_primitives::ClientConfig`] so every raft gRPC client goes
/// through the one [`lib::transport_primitives::create_channel`] Endpoint
/// builder instead of hand-rolling its own.
///
/// Deliberately does NOT set `keep_alive_while_idle`: raft already keeps the
/// connection busy with heartbeats, and idle H2 PINGs risk tripping a peer's
/// ping-strike policy (GOAWAY / BrokenPipe). Matches the config the rest of
/// nexus's gRPC clients use.
fn channel_config(
    config: &ClientConfig,
    tls: Option<super::TlsConfig>,
) -> lib::transport_primitives::ClientConfig {
    lib::transport_primitives::ClientConfig {
        connect_timeout: config.connect_timeout,
        request_timeout: config.request_timeout,
        tcp_keepalive: None,
        http2_keepalive_interval: Some(config.keep_alive_interval),
        http2_keepalive_timeout: Some(config.keep_alive_timeout),
        tls,
    }
}

/// A cached client entry with its creation timestamp for TTL eviction.
struct CachedClient {
    client: RaftClient,
    created_at: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum PeerRole {
    Replication,
    StorageLearner,
    Owner,
    Node,
}

/// A pool of gRPC clients for connecting to Raft peers.
///
/// Provides lazy TTL-based eviction: on each `get()`, if the cached client
/// is older than the TTL, it is evicted and a fresh connection is created.
/// This ensures stale connections are cleaned up when peer addresses change.
#[derive(Clone)]
pub struct RaftClientPool {
    config: ClientConfig,
    clients: Arc<RwLock<HashMap<(u64, PeerRole), CachedClient>>>,
    /// The dials that callers hold and that have not ended. A caller that
    /// would make a dial listed here waits for that one and takes its outcome.
    dials: Arc<Dials>,
    client_ttl: Duration,
}

type Dials = parking_lot::Mutex<HashMap<DialKey, Listed>>;

/// Peer, role and endpoint.
type DialKey = (u64, PeerRole, String);

/// A dial and, once it has ended, its outcome.
type Dial = Arc<tokio::sync::OnceCell<Result<RaftClient>>>;

/// A listed dial, with the credentials it began under and the number of
/// callers that hold it.
struct Listed {
    began_under: TlsSnapshot,
    dial: Dial,
    callers: usize,
}

/// One caller's hold on a listed dial. A caller that leaves a dial that has
/// ended, or leaves it as its last caller, takes it off the list.
struct Hold<'a> {
    dials: &'a Dials,
    key: DialKey,
    dial: Dial,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        let mut dials = self.dials.lock();
        let Some(listed) = dials
            .get_mut(&self.key)
            .filter(|listed| Arc::ptr_eq(&listed.dial, &self.dial))
        else {
            return;
        };
        listed.callers -= 1;
        if listed.callers == 0 || self.dial.initialized() {
            dials.remove(&self.key);
        }
    }
}

impl RaftClientPool {
    /// Create a new client pool with default configuration.
    pub fn new() -> Self {
        Self::with_config(ClientConfig::default())
    }

    /// Create a new client pool with custom configuration.
    pub fn with_config(config: ClientConfig) -> Self {
        Self::with_config_and_ttl(config, DEFAULT_CLIENT_TTL)
    }

    /// Get the client configuration.
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Create a new client pool with custom configuration and TTL.
    pub fn with_config_and_ttl(config: ClientConfig, ttl: Duration) -> Self {
        Self {
            config,
            clients: Arc::new(RwLock::new(HashMap::new())),
            dials: Arc::default(),
            client_ttl: ttl,
        }
    }

    /// Get or create a client for the given node.
    ///
    /// Cached clients older than the TTL are evicted and reconnected.
    pub async fn get(&self, addr: &NodeAddress) -> Result<RaftClient> {
        self.get_for_role(addr, PeerRole::Replication).await
    }

    /// Connect to the exact cluster Node for control operations. Role is part
    /// of the cache key and of every TLS handshake on the retained channel.
    pub async fn get_node(&self, addr: &NodeAddress) -> Result<RaftClient> {
        self.get_for_role(addr, PeerRole::Node).await
    }

    pub(crate) async fn get_owner(&self, addr: &NodeAddress) -> Result<RaftClient> {
        self.get_for_role(addr, PeerRole::Owner).await
    }

    /// An exact mTLS recipient for a local disk preparation. A data learner
    /// may present its signed replication identity. Node control keeps its own channel.
    pub(crate) async fn storage_recipient(
        &self,
        address: &NodeAddress,
        data_learner: bool,
    ) -> Result<RaftClient> {
        let role = if data_learner {
            PeerRole::StorageLearner
        } else {
            PeerRole::Node
        };
        self.get_for_role(address, role).await
    }

    /// Whether the member at `address` may take its store for `zone` out of
    /// the format the previous release reads. A member that may not offers no
    /// newer log codec, and a member running that release has no answer.
    pub(crate) async fn may_leave_released_format(
        &self,
        address: &NodeAddress,
        zone: &str,
    ) -> Result<bool> {
        let offer = self
            .get(address)
            .await?
            .log_codec_offer(
                address.id,
                zone,
                crate::raft::MemberReader::MetadataPresence,
            )
            .await?;
        Ok(offer == Some(true))
    }

    /// Ask the member, over the channel its storage is prepared on, whether
    /// it may take its store for `zone` out of the released format: `None`
    /// when it runs the previous release and has no answer. A leader that is
    /// about to prepare the member asks this way, so it dials each member
    /// once.
    pub(crate) async fn recipient_may_leave_released_format(
        &self,
        address: &NodeAddress,
        zone: &str,
        data_learner: bool,
    ) -> Result<Option<bool>> {
        self.log_reader_recipient(address, data_learner)
            .await?
            .log_codec_offer(
                address.id,
                zone,
                crate::raft::MemberReader::MetadataPresence,
            )
            .await
    }

    /// The channel a member's log codecs are asked on.
    async fn log_reader_recipient(
        &self,
        address: &NodeAddress,
        data_learner: bool,
    ) -> Result<RaftClient> {
        if self.config.tls.snapshot().uses_tls() {
            self.storage_recipient(address, data_learner).await
        } else {
            self.get(address).await
        }
    }

    pub(crate) async fn qualify_log_reader(
        &self,
        address: &NodeAddress,
        zone: &str,
        reader: crate::raft::MemberReader,
        data_learner: bool,
        joining: Option<super::proto::JoiningStorageMember>,
    ) -> Result<()> {
        if reader == crate::raft::MemberReader::MetadataPresence {
            // A member on the previous release answers with its own refusal,
            // which the caller reports as it always has.
            let offered = self
                .log_reader_recipient(address, data_learner)
                .await?
                .log_codec_reply(address.id, zone, reader)
                .await??;
            if !offered {
                return Err(TransportError::Rpc(format!(
                    "member {} did not confirm the {reader:?} log codec",
                    address.id
                )));
            }
            return Ok(());
        }
        self.storage_recipient(address, data_learner)
            .await?
            .prepare_local_reader_for(zone, reader, joining)
            .await
    }

    async fn get_for_role(&self, addr: &NodeAddress, role: PeerRole) -> Result<RaftClient> {
        let (_, tls, cached) = self.cached(addr, role).await?;
        if let Some(cached) = cached {
            return Ok(cached);
        }
        // The first caller to hold a dial makes it and the others wait for
        // it. When that caller is dropped part-way, one of those waiting
        // makes it.
        let held = self.hold((addr.id, role, addr.endpoint.clone()), tls);
        let outcome = held.dial.get_or_init(|| self.dial(addr, role)).await;
        outcome.clone()
    }

    /// Hold the dial listed for `key` that began under `tls`, listing one
    /// when there is none.
    fn hold(&self, key: DialKey, tls: TlsSnapshot) -> Hold<'_> {
        let mut dials = self.dials.lock();
        let dial = match dials.get_mut(&key) {
            Some(listed)
                if listed.began_under.same_installation(&tls) && !listed.dial.initialized() =>
            {
                listed.callers += 1;
                Arc::clone(&listed.dial)
            }
            _ => {
                let dial = Dial::default();
                dials.insert(
                    key.clone(),
                    Listed {
                        began_under: tls,
                        dial: Arc::clone(&dial),
                        callers: 1,
                    },
                );
                dial
            }
        };
        Hold {
            dials: &self.dials,
            key,
            dial,
        }
    }

    /// The cached client for `addr` and `role` while it is fresh, with the
    /// credentials a dial would use. Otherwise the age of a cached client
    /// past its TTL: its replacement is a routine refresh, and a dial with
    /// no such entry is a new connection.
    async fn cached(
        &self,
        addr: &NodeAddress,
        role: PeerRole,
    ) -> Result<(Option<u64>, TlsSnapshot, Option<RaftClient>)> {
        let clients = self.clients.read().await;
        self.config.tls.read(|tls| -> Result<_> {
            tls.config()
                .map_err(|e| TransportError::Connection(e.into()))?;
            let age = match clients.get(&(addr.id, role)) {
                Some(cached)
                    if cached.created_at.elapsed() < self.client_ttl
                        && cached.client.endpoint() == addr.endpoint
                        && cached.client.tls_snapshot.same_installation(tls) =>
                {
                    return Ok((None, tls.clone(), Some(cached.client.clone())));
                }
                Some(cached) if cached.created_at.elapsed() >= self.client_ttl => {
                    Some(cached.created_at.elapsed().as_secs())
                }
                _ => None,
            };
            Ok((age, tls.clone(), None))
        })
    }

    /// Connect to `addr` as `role` and cache the client. A dial that ended
    /// just before this one began has cached it already.
    async fn dial(&self, addr: &NodeAddress, role: PeerRole) -> Result<RaftClient> {
        let key = (addr.id, role);
        let (stale_age_secs, tls_snapshot, cached) = self.cached(addr, role).await?;
        if let Some(cached) = cached {
            return Ok(cached);
        }

        let expected = if tls_snapshot.uses_tls() || role != PeerRole::Replication {
            Some((
                std::num::NonZeroU64::new(addr.id).ok_or_else(|| {
                    TransportError::Connection(
                        "authenticated peer requires a nonzero Node ID".into(),
                    )
                })?,
                role,
            ))
        } else {
            None
        };
        let client = RaftClient::connect_with_identity(
            &addr.endpoint,
            self.config.clone(),
            tls_snapshot.clone(),
            expected,
        )
        .await?;

        // Store in pool with current timestamp.
        {
            let mut clients = self.clients.write().await;
            self.config
                .tls
                .with_current(&tls_snapshot, || {
                    clients.insert(
                        key,
                        CachedClient {
                            client: client.clone(),
                            created_at: Instant::now(),
                        },
                    );
                })
                .ok_or_else(|| {
                    TransportError::Connection(
                        "Raft TLS configuration changed while connecting".into(),
                    )
                })?;
        }

        match stale_age_secs {
            Some(age_secs) => ClientPoolEvent::Refreshed {
                peer: addr.id,
                age_secs,
            }
            .emit(),
            None => ClientPoolEvent::Connected {
                peer: addr.id,
                endpoint: &addr.endpoint,
            }
            .emit(),
        }

        Ok(client)
    }

    /// Remove a client from the pool (e.g., after connection failure).
    pub async fn remove(&self, node_id: u64) {
        let mut clients = self.clients.write().await;
        for role in [PeerRole::Replication, PeerRole::Node] {
            clients.remove(&(node_id, role));
        }
    }

    /// Get the number of active connections.
    pub async fn connection_count(&self) -> usize {
        self.clients.read().await.len()
    }
}

impl Default for RaftClientPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Each step protocol's boundary, as a snapshot transfer names it on the wire.
impl From<crate::raft::RaftMessageProtocol> for StepBoundary {
    fn from(protocol: crate::raft::RaftMessageProtocol) -> Self {
        match protocol {
            crate::raft::RaftMessageProtocol::Legacy => Self::Legacy,
            crate::raft::RaftMessageProtocol::ReplicaControlV1 => Self::ReplicaControlV1,
        }
    }
}

/// A single gRPC client for communicating with a Raft node.
#[derive(Clone)]
pub struct RaftClient {
    endpoint: String,
    config: ClientConfig,
    tls_snapshot: TlsSnapshot,
    inner: ZoneTransportServiceClient<Channel>,
    authenticated_peer: Option<(std::num::NonZeroU64, PeerRole)>,
    /// The connection `inner` speaks over, for the zone API on the same one.
    channel: Channel,
}

fn require_current_credentials(config: &ClientConfig, snapshot: &TlsSnapshot) -> Result<()> {
    if config.tls.is_current(snapshot) {
        Ok(())
    } else {
        Err(TransportError::Connection(
            "Raft connection credential installation is no longer current".into(),
        ))
    }
}

pub(super) enum StepMethod {
    Legacy,
    StorageV1,
    ReplicaControlV1,
}

fn decode_step_response(response: StepMessageResponse) -> Result<Vec<Vec<u8>>> {
    if !response.success {
        return Err(TransportError::Rpc(
            response
                .error
                .unwrap_or_else(|| "step_message failed".to_string()),
        ));
    }
    Ok(response.replication_replies)
}

impl RaftClient {
    fn inner_mut(&mut self) -> Result<&mut ZoneTransportServiceClient<Channel>> {
        require_current_credentials(&self.config, &self.tls_snapshot)?;
        Ok(&mut self.inner)
    }

    /// Ask member `id` whether it offers `reader`'s log codec for `zone`. A
    /// member on the previous release has no such query, and its status is
    /// the answer.
    async fn log_codec_reply(
        &mut self,
        id: u64,
        zone: &str,
        reader: crate::raft::MemberReader,
    ) -> Result<std::result::Result<bool, tonic::Status>> {
        let request = super::proto::GetLogCodecsRequest {
            zone_id: zone.to_owned(),
        };
        let reply = self.inner_mut()?.get_log_codecs(request).await;
        Ok(reply.map(|codecs| {
            let codecs = codecs.into_inner();
            codecs.node_id == id
                && codecs
                    .readers
                    .contains(&(super::proto::StorageReader::from(reader) as i32))
        }))
    }

    /// Whether member `id` offers the codec: `None` when it runs the previous
    /// release and so has no answer.
    async fn log_codec_offer(
        &mut self,
        id: u64,
        zone: &str,
        reader: crate::raft::MemberReader,
    ) -> Result<Option<bool>> {
        match self.log_codec_reply(id, zone, reader).await? {
            Ok(offered) => Ok(Some(offered)),
            Err(status) if status.code() == tonic::Code::Unimplemented => Ok(None),
            Err(status) => Err(status.into()),
        }
    }

    /// Connect to a Raft node.
    pub async fn connect(endpoint: &str, config: ClientConfig) -> Result<Self> {
        let tls_snapshot = config.tls.snapshot();
        Self::connect_with_identity(endpoint, config, tls_snapshot, None).await
    }

    async fn connect_with_identity(
        endpoint: &str,
        config: ClientConfig,
        tls_snapshot: TlsSnapshot,
        expected: Option<(std::num::NonZeroU64, PeerRole)>,
    ) -> Result<Self> {
        // Pre-dial diagnostic only (surfaces a hang inside `create_channel`);
        // the operator-facing lifecycle signal is emitted by the caller
        // (`RaftClientPool::get`) via `ClientPoolEvent` once the dial succeeds.
        tracing::debug!(
            endpoint = endpoint,
            tls = tls_snapshot.uses_tls(),
            "dialing raft node",
        );

        let tls = tls_snapshot
            .config()
            .map_err(|e| TransportError::Connection(e.into()))?
            .cloned();
        let channel_config = channel_config(&config, tls);
        let channel = match expected {
            Some((expected, PeerRole::Replication | PeerRole::StorageLearner)) => {
                lib::transport_primitives::create_peer_channel(endpoint, &channel_config, expected)
                    .await?
            }
            Some((expected, PeerRole::Owner)) => {
                lib::transport_primitives::create_owner_channel(endpoint, &channel_config, expected)
                    .await?
            }
            Some((expected, PeerRole::Node)) => {
                lib::transport_primitives::create_node_channel(endpoint, &channel_config, expected)
                    .await?
            }
            None => lib::transport_primitives::create_channel(endpoint, &channel_config).await?,
        };
        let inner = bounded!(ZoneTransportServiceClient::new(channel.clone()));
        if !config.tls.is_current(&tls_snapshot) {
            return Err(TransportError::Connection(
                "Raft TLS configuration changed while connecting".into(),
            ));
        }

        Ok(Self {
            endpoint: endpoint.to_string(),
            config,
            tls_snapshot,
            inner,
            authenticated_peer: expected,
            channel,
        })
    }

    fn is_node_channel(&self) -> bool {
        matches!(self.authenticated_peer, Some((_, PeerRole::Node)))
    }

    pub(super) fn into_mount_api(self, zone_id: String) -> Result<RaftApiClient> {
        if !self.is_node_channel() {
            return Err(TransportError::Connection(
                "mount discovery requires an exact cluster Node channel".into(),
            ));
        }
        self.into_zone_api(zone_id)
    }

    /// The zone API of `zone_id` at this peer, over this client's connection.
    pub(super) fn into_zone_api(self, zone_id: String) -> Result<RaftApiClient> {
        require_current_credentials(&self.config, &self.tls_snapshot)?;
        Ok(RaftApiClient {
            endpoint: self.endpoint,
            config: self.config,
            tls_snapshot: self.tls_snapshot,
            inner: zone_api_client(self.channel),
            zone_id,
        })
    }

    fn mount_channel(&mut self) -> Result<&mut ZoneTransportServiceClient<Channel>> {
        if !self.is_node_channel() {
            return Err(TransportError::Connection(
                "mount transfer requires an exact cluster Node channel".into(),
            ));
        }
        self.inner_mut()
    }

    pub(crate) async fn withdraw_mount(
        &mut self,
        work: super::proto::MountWithdrawalCall,
    ) -> Result<bool> {
        Ok(self
            .mount_channel()?
            .withdraw_mount(work)
            .await?
            .into_inner()
            .confirmed)
    }

    pub(crate) async fn get_mount_withdrawal(
        &mut self,
        work: super::proto::MountWithdrawalCall,
    ) -> Result<super::proto::MountWithdrawalSelection> {
        Ok(self
            .mount_channel()?
            .get_mount_withdrawal(work)
            .await?
            .into_inner())
    }

    pub(crate) async fn establish_mount_parent(&mut self, zone: &str) -> Result<[u8; 16]> {
        let reply = self
            .mount_channel()?
            .establish_mount_parent(super::proto::EstablishMountParentRequest {
                zone_id: zone.into(),
            })
            .await?
            .into_inner();
        reply
            .parent_id
            .and_then(|id| <[u8; 16]>::try_from(id).ok())
            .filter(|id| *id != [0; 16])
            .ok_or_else(|| {
                TransportError::Connection(
                    "parent leader returned an invalid namespace identity".into(),
                )
            })
    }

    pub(crate) async fn advance_journaled_mount(
        &mut self,
        work: super::proto::JournaledMountRequest,
    ) -> Result<super::proto::QueuedMountConfirmation> {
        Ok(self
            .mount_channel()?
            .advance_journaled_mount(work)
            .await?
            .into_inner())
    }

    pub(crate) async fn resolve_mount_target(
        &mut self,
        work: super::proto::QueuedMountTransfer,
    ) -> Result<super::proto::MountTargetObservation> {
        Ok(self
            .mount_channel()?
            .resolve_mount_target(work)
            .await?
            .into_inner())
    }

    pub(crate) async fn confirm_queued_mount(
        &mut self,
        work: super::proto::QueuedMountTransfer,
    ) -> Result<bool> {
        if !self.is_node_channel() && !matches!(self.authenticated_peer, Some((_, PeerRole::Owner)))
        {
            return Err(TransportError::Connection(
                "mount confirmation requires the exact originating peer".into(),
            ));
        }
        Ok(self
            .inner_mut()?
            .confirm_queued_mount(work)
            .await?
            .into_inner()
            .confirmed)
    }

    pub(crate) async fn apply_queued_mount(
        &mut self,
        work: super::proto::QueuedMountTransfer,
    ) -> Result<bool> {
        Ok(self
            .mount_channel()?
            .apply_queued_mount(work)
            .await?
            .into_inner()
            .confirmed)
    }

    pub(crate) async fn apply_private_root_mount(
        &mut self,
        work: super::proto::QueuedMountTransfer,
    ) -> Result<bool> {
        Ok(self
            .mount_channel()?
            .apply_private_root_mount(work)
            .await?
            .into_inner()
            .confirmed)
    }

    pub async fn prepare_mount_reference_reader(&mut self, zone_id: &str) -> Result<()> {
        self.prepare_member_reader(zone_id, crate::raft::MemberReader::MountReferences)
            .await
    }

    pub async fn prepare_file_reader(&mut self, zone_id: &str) -> Result<()> {
        self.prepare_member_reader(zone_id, crate::raft::MemberReader::Files)
            .await
    }

    pub(crate) async fn prepare_member_reader(
        &mut self,
        zone_id: &str,
        reader: crate::raft::MemberReader,
    ) -> Result<()> {
        self.prepare_reader_for(zone_id, reader, None).await
    }

    pub(crate) async fn prepare_local_reader_for(
        &mut self,
        zone_id: &str,
        reader: crate::raft::MemberReader,
        joining: Option<super::proto::JoiningStorageMember>,
    ) -> Result<()> {
        let selected_learner = self.authenticated_peer.is_some_and(|(id, role)| {
            role == PeerRole::StorageLearner
                && contracts::validate_zone_id_for(contracts::ZoneIdUse::DataZone, zone_id).is_ok()
                && joining
                    .as_ref()
                    .is_none_or(|j| j.learner && j.member_id == id.get())
        });
        if !self.is_node_channel() && !selected_learner {
            return Err(TransportError::Connection(
                "local reader preparation requires an authenticated storage recipient".into(),
            ));
        }
        let requested = super::proto::StorageReader::from(reader) as i32;
        let reply = self
            .inner_mut()?
            .prepare_local_storage_reader(super::proto::PrepareStorageReaderRequest {
                zone_id: zone_id.to_owned(),
                reader: requested,
                joining,
            })
            .await?
            .into_inner();
        if reply.prepared != requested {
            return Err(TransportError::Rpc(format!(
                "peer did not acknowledge the requested {reader:?} reader"
            )));
        }
        Ok(())
    }

    pub(crate) async fn prepare_reader_for(
        &mut self,
        zone_id: &str,
        reader: crate::raft::MemberReader,
        joining: Option<super::proto::JoiningStorageMember>,
    ) -> Result<()> {
        if !self.is_node_channel() {
            return Err(TransportError::Connection(
                "reader preparation requires an exact cluster Node channel".into(),
            ));
        }
        use super::proto::StorageReader;
        use crate::raft::MemberReader;
        let acknowledged = if reader != MemberReader::Files {
            let requested = StorageReader::from(reader);
            self.inner_mut()?
                .prepare_storage_reader(super::proto::PrepareStorageReaderRequest {
                    zone_id: zone_id.to_owned(),
                    reader: requested as i32,
                    joining,
                })
                .await?
                .into_inner()
                .prepared
                == requested as i32
        } else {
            self.inner_mut()?
                .prepare_file_reader_v7(super::proto::PrepareFileReaderRequest {
                    zone_id: zone_id.to_owned(),
                    joining,
                })
                .await?
                .into_inner()
                .prepared
        };
        if !acknowledged {
            return Err(TransportError::Rpc(format!(
                "peer did not acknowledge the requested {reader:?} reader"
            )));
        }
        Ok(())
    }

    /// Get the endpoint this client is connected to.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Prepare the original remote reader through its owning Raft driver.
    /// A successful reply acknowledges local durability, not protocol activation.
    /// Errors retain the original request; this method has no legacy fallback.
    pub async fn prepare_replica_control_reader(&mut self, zone_id: &str) -> Result<()> {
        self.prepare_reader(zone_id).await.map(|_| ())
    }

    /// Prepare the original remote reader and require its current transport
    /// capability. An earlier empty acknowledgement cannot qualify a member.
    /// The caller retains the original configuration view across this await.
    pub async fn prepare_replica_control_transport(&mut self, zone_id: &str) -> Result<()> {
        if !self
            .prepare_reader(zone_id)
            .await?
            .replica_control_transport_v1
        {
            return Err(TransportError::Rpc(
                "peer did not acknowledge replica-control transport v1".into(),
            ));
        }
        Ok(())
    }

    async fn prepare_reader(
        &mut self,
        zone_id: &str,
    ) -> Result<PrepareReplicaControlReaderResponse> {
        if !self.is_node_channel() {
            return Err(TransportError::Connection(
                "storage reader preparation requires an exact cluster Node channel".into(),
            ));
        }
        Ok(self
            .inner_mut()?
            .prepare_replica_control_reader_v1(PrepareReplicaControlReaderRequest {
                zone_id: zone_id.to_owned(),
            })
            .await?
            .into_inner())
    }

    /// Send a raw raft-rs message to this node.
    ///
    /// This is the primary transport method used by the transport loop.
    /// The message bytes are an opaque serialized `eraftpb::Message` (protobuf v2).
    ///
    /// `sender_address` is this node's own advertise address; the
    /// receiver records `(message.from -> sender_address)` in its peer
    /// map's observed layer. Pass `""` from contexts that don't have an
    /// advertise address (the receiver keeps routing by the sender's
    /// member-address record).
    pub async fn step_message(
        &mut self,
        message_bytes: Vec<u8>,
        zone_id: String,
        sender_address: String,
    ) -> Result<()> {
        self.exchange_step(StepMethod::Legacy, message_bytes, zone_id, sender_address)
            .await
            .map(drop)
    }

    /// Send through the storage-v1 reader boundary on every exchange.
    /// An unsupported peer or reconnect failure is returned without retrying
    /// the legacy method. This method grants neither zone nor storage authority.
    pub async fn step_storage_v1(
        &mut self,
        message_bytes: Vec<u8>,
        zone_id: String,
        sender_address: String,
    ) -> Result<()> {
        self.exchange_step(
            StepMethod::StorageV1,
            message_bytes,
            zone_id,
            sender_address,
        )
        .await
        .map(drop)
    }

    /// Send a required replica-control exchange on the exact Node channel.
    /// Every reconnect uses the same RPC; an older method table refuses it.
    pub async fn step_replica_control_v1(
        &mut self,
        message_bytes: Vec<u8>,
        zone_id: String,
        sender_address: String,
    ) -> Result<()> {
        self.exchange_step(
            StepMethod::ReplicaControlV1,
            message_bytes,
            zone_id,
            sender_address,
        )
        .await
        .map(drop)
    }

    pub(super) async fn exchange_step(
        &mut self,
        method: StepMethod,
        message: Vec<u8>,
        zone_id: String,
        sender_address: String,
    ) -> Result<Vec<Vec<u8>>> {
        let request = StepMessageRequest {
            message,
            zone_id,
            sender_address,
        };
        let response = match method {
            StepMethod::Legacy => self.inner_mut()?.step_message(request).await?,
            StepMethod::StorageV1 => self.inner_mut()?.step_storage_v1(request).await?,
            StepMethod::ReplicaControlV1 => {
                if !self.is_node_channel() {
                    return Err(TransportError::Connection(
                        "replica-control transport requires an exact cluster Node channel".into(),
                    ));
                }
                self.inner_mut()?.step_replica_control_v1(request).await?
            }
        };
        decode_step_response(response.into_inner())
    }

    /// Send one slice of a raft snapshot, or its completing call, and return
    /// the offset the peer expects next. A transfer admitted through the
    /// replica-control boundary uses the exact Node channel, as
    /// [`Self::step_replica_control_v1`] does.
    pub async fn snapshot_chunk(&mut self, request: SnapshotChunkRequest) -> Result<u64> {
        if request.boundary == StepBoundary::ReplicaControlV1 as i32 && !self.is_node_channel() {
            return Err(TransportError::Connection(
                "replica-control transport requires an exact cluster Node channel".into(),
            ));
        }
        let response = self.inner_mut()?.snapshot_chunk(request).await?;
        Ok(response.into_inner().next_offset)
    }

    /// Send a batch of EC replication entries to this peer.
    ///
    /// Returns the highest sequence number the peer successfully applied.
    /// Used by the transport loop's Phase C background replication.
    pub async fn replicate_entries(
        &mut self,
        zone_id: String,
        entries: Vec<EcReplicationEntry>,
        sender_node_id: u64,
    ) -> Result<u64> {
        let request = tonic::Request::new(ReplicateEntriesRequest {
            zone_id,
            entries,
            sender_node_id,
        });

        let response = self.inner_mut()?.replicate_entries(request).await?;
        let resp = response.into_inner();

        if !resp.success {
            return Err(TransportError::Rpc(
                resp.error
                    .unwrap_or_else(|| "replicate_entries failed".to_string()),
            ));
        }

        Ok(resp.applied_up_to)
    }

    /// Send an EC state snapshot to this peer (anti-entropy catch-up).
    ///
    /// `entries` are the sender's CURRENT state re-materialized as SetMetadata
    /// commands; `covering_seq` is the seq the peer is caught up to once the
    /// snapshot is applied. Returns `acked_up_to` (= `covering_seq`) on success.
    pub async fn snapshot_ec_state(
        &mut self,
        zone_id: String,
        entries: Vec<EcReplicationEntry>,
        covering_seq: u64,
        sender_node_id: u64,
    ) -> Result<u64> {
        let request = tonic::Request::new(SnapshotEcStateRequest {
            zone_id,
            entries,
            covering_seq,
            sender_node_id,
        });

        let response = self.inner_mut()?.snapshot_ec_state(request).await?;
        let resp = response.into_inner();

        if !resp.success {
            return Err(TransportError::Rpc(
                resp.error
                    .unwrap_or_else(|| "snapshot_ec_state failed".to_string()),
            ));
        }

        Ok(resp.acked_up_to)
    }
}

// =============================================================================
// Client-Facing API Client (for Python/CLI)
// =============================================================================

fn optional_uuid(bytes: Option<Vec<u8>>, name: &str) -> Result<Option<uuid::Uuid>> {
    bytes
        .map(|bytes| {
            uuid::Uuid::from_slice(&bytes)
                .map_err(|error| TransportError::Rpc(format!("invalid {name}: {error}")))
        })
        .transpose()
}

pub(super) fn mount_uuid(bytes: Option<Vec<u8>>, name: &str) -> Result<Option<uuid::Uuid>> {
    let id = optional_uuid(bytes, name)?;
    if id.is_some_and(|id| id.is_nil()) {
        return Err(TransportError::Rpc(format!("invalid nil {name}")));
    }
    Ok(id)
}

/// A client for the Raft cluster's client-facing API.
///
/// This client is used by Python, CLI, and other external clients to
/// interact with the Raft cluster. It uses the ZoneApiService which
/// provides Propose (writes) and Query (reads) operations.
#[derive(Clone)]
pub struct RaftApiClient {
    endpoint: String,
    config: ClientConfig,
    tls_snapshot: TlsSnapshot,
    inner: ZoneApiServiceClient<Channel>,
    /// Zone ID for multi-zone routing (included in all requests).
    zone_id: String,
}

impl RaftApiClient {
    /// Connect to a Raft cluster node.
    pub async fn connect(endpoint: &str, config: ClientConfig) -> Result<Self> {
        let tls_snapshot = config.tls.snapshot();
        tracing::info!(
            "Connecting to Raft API at {} (tls={})",
            endpoint,
            tls_snapshot.uses_tls()
        );

        let tls = tls_snapshot
            .config()
            .map_err(|e| TransportError::Connection(e.into()))?
            .cloned();
        let channel =
            lib::transport_primitives::create_channel(endpoint, &channel_config(&config, tls))
                .await?;
        if !config.tls.is_current(&tls_snapshot) {
            return Err(TransportError::Connection(
                "Raft API TLS configuration changed while connecting".into(),
            ));
        }
        let inner = zone_api_client(channel);

        tracing::info!("Connected to Raft API at {}", endpoint);

        Ok(Self {
            endpoint: endpoint.to_string(),
            config,
            tls_snapshot,
            inner,
            zone_id: String::new(),
        })
    }

    /// Set the zone ID for multi-zone routing.
    pub fn with_zone_id(mut self, zone_id: String) -> Self {
        self.zone_id = zone_id;
        self
    }

    /// Get the endpoint this client is connected to.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// A cached proposal channel belongs to its original credential source and snapshot.
    pub(crate) fn uses_current_credentials(&self, config: &ClientConfig) -> bool {
        config.tls.is_current(&self.tls_snapshot)
    }

    /// Get mutable access to the inner gRPC client (for raw requests).
    pub(crate) fn inner_mut(&mut self) -> Result<&mut ZoneApiServiceClient<Channel>> {
        require_current_credentials(&self.config, &self.tls_snapshot)?;
        Ok(&mut self.inner)
    }

    // === Propose Methods (Writes) ===

    /// Put metadata for a file path.
    pub async fn put_metadata(
        &mut self,
        metadata: super::proto::nexus::core::FileMetadata,
    ) -> Result<ProposeResult> {
        let cmd = RaftCommand {
            command: Some(ProtoCommandVariant::PutMetadata(PutMetadata {
                metadata: Some(metadata),
            })),
        };
        self.propose(cmd, None).await
    }

    /// Delete metadata for a file path.
    pub async fn delete_metadata(&mut self, path: &str, zone_id: &str) -> Result<ProposeResult> {
        let cmd = RaftCommand {
            command: Some(ProtoCommandVariant::DeleteMetadata(DeleteMetadata {
                path: path.to_string(),
                zone_id: zone_id.to_string(),
            })),
        };
        self.propose(cmd, None).await
    }

    /// Acquire a distributed lock.
    pub async fn acquire_lock(
        &mut self,
        lock_id: &str,
        holder_id: &str,
        ttl_ms: i64,
        zone_id: &str,
    ) -> Result<ProposeResult> {
        let cmd = RaftCommand {
            command: Some(ProtoCommandVariant::AcquireLock(AcquireLock {
                lock_id: lock_id.to_string(),
                holder_id: holder_id.to_string(),
                ttl_ms,
                zone_id: zone_id.to_string(),
            })),
        };
        self.propose(cmd, None).await
    }

    /// Release a distributed lock.
    pub async fn release_lock(
        &mut self,
        lock_id: &str,
        holder_id: &str,
        zone_id: &str,
    ) -> Result<ProposeResult> {
        let cmd = RaftCommand {
            command: Some(ProtoCommandVariant::ReleaseLock(ReleaseLock {
                lock_id: lock_id.to_string(),
                holder_id: holder_id.to_string(),
                zone_id: zone_id.to_string(),
            })),
        };
        self.propose(cmd, None).await
    }

    /// Extend a distributed lock's TTL.
    pub async fn extend_lock(
        &mut self,
        lock_id: &str,
        holder_id: &str,
        ttl_ms: i64,
        zone_id: &str,
    ) -> Result<ProposeResult> {
        let cmd = RaftCommand {
            command: Some(ProtoCommandVariant::ExtendLock(ExtendLock {
                lock_id: lock_id.to_string(),
                holder_id: holder_id.to_string(),
                ttl_ms,
                zone_id: zone_id.to_string(),
            })),
        };
        self.propose(cmd, None).await
    }

    /// Generic propose method — sends a RaftCommand via gRPC Propose RPC.
    pub(crate) async fn propose(
        &mut self,
        command: RaftCommand,
        request_id: Option<String>,
    ) -> Result<ProposeResult> {
        let request = tonic::Request::new(ProposeRequest {
            command: Some(command),
            request_id: request_id.unwrap_or_default(),
            zone_id: self.zone_id.clone(),
            raw_command: Vec::new(),
            forwarded: false,
            zone_operation: None,
        });

        let response = self.inner_mut()?.propose(request).await?;
        let resp = response.into_inner();

        Ok(ProposeResult {
            success: resp.success,
            error: resp.error,
            leader_address: resp.leader_address,
            applied_index: resp.applied_index,
        })
    }

    // === Query Methods (Reads) ===

    /// Get metadata for a file path.
    pub async fn get_metadata(
        &mut self,
        path: &str,
        zone_id: &str,
        read_from_leader: bool,
    ) -> Result<QueryResult> {
        let query = RaftQuery {
            query: Some(ProtoQueryVariant::GetMetadata(GetMetadata {
                path: path.to_string(),
                zone_id: zone_id.to_string(),
            })),
        };
        self.query(query, read_from_leader).await
    }

    /// List metadata under a prefix.
    pub async fn list_metadata(
        &mut self,
        prefix: &str,
        zone_id: &str,
        recursive: bool,
        limit: i32,
        read_from_leader: bool,
    ) -> Result<QueryResult> {
        let query = RaftQuery {
            query: Some(ProtoQueryVariant::ListMetadata(ListMetadata {
                prefix: prefix.to_string(),
                zone_id: zone_id.to_string(),
                recursive,
                limit,
                cursor: String::new(),
            })),
        };
        self.query(query, read_from_leader).await
    }

    /// Read the current file publication through the addressed zone's quorum.
    pub async fn get_file_publication(&mut self) -> Result<Option<uuid::Uuid>> {
        use super::proto::nexus::raft::raft_query_response::Result as Value;
        match self
            .confirmed_query(
                ProtoQueryVariant::GetFilePublication(Default::default()),
                false,
            )
            .await?
        {
            Value::FilePublication(reply) => {
                optional_uuid(reply.lineage, "file publication lineage")
            }
            _ => Err(TransportError::Rpc(
                "missing file publication result".into(),
            )),
        }
    }

    /// Read the physical target that currently accepts grants through this zone's quorum.
    pub async fn get_mount_target(&mut self) -> Result<Option<uuid::Uuid>> {
        self.mount_identity(super::MountAuthority::GrantLedger, None)
            .await
    }

    /// Read the physical mount namespace through the addressed zone's quorum.
    pub async fn get_mount_parent(&mut self) -> Result<Option<uuid::Uuid>> {
        self.mount_identity(super::MountAuthority::Parent, None)
            .await
    }

    pub(super) async fn confirmed_query(
        &mut self,
        operation: ProtoQueryVariant,
        leader_only: bool,
    ) -> Result<super::proto::nexus::raft::raft_query_response::Result> {
        let query = RaftQuery {
            query: Some(operation),
        };
        // Identity queries take ReadIndex in the addressed group, including at
        // a follower. A routing hint alone cannot identify the same physical group.
        let reply = self.query(query, leader_only).await?;
        if !reply.success {
            return Err(TransportError::Rpc(
                reply
                    .error
                    .unwrap_or_else(|| "zone quorum did not confirm the query".into()),
            ));
        }
        let result = reply
            .result
            .ok_or_else(|| TransportError::Rpc("missing confirmed query response".into()))?;
        if !result.success {
            return Err(TransportError::Rpc(
                result.error.unwrap_or_else(|| "zone query failed".into()),
            ));
        }
        result
            .result
            .ok_or_else(|| TransportError::Rpc("missing confirmed query result".into()))
    }

    /// Get lock information.
    pub async fn get_lock_info(
        &mut self,
        lock_id: &str,
        zone_id: &str,
        read_from_leader: bool,
    ) -> Result<QueryResult> {
        let query = RaftQuery {
            query: Some(ProtoQueryVariant::GetLockInfo(GetLockInfo {
                lock_id: lock_id.to_string(),
                zone_id: zone_id.to_string(),
            })),
        };
        self.query(query, read_from_leader).await
    }

    async fn query(&mut self, query: RaftQuery, read_from_leader: bool) -> Result<QueryResult> {
        let request = tonic::Request::new(QueryRequest {
            query: Some(query),
            read_from_leader,
            zone_id: self.zone_id.clone(),
        });

        let response = self.inner_mut()?.query(request).await?;
        let resp = response.into_inner();

        Ok(QueryResult {
            success: resp.success,
            error: resp.error,
            leader_address: resp.leader_address,
            result: resp.result,
        })
    }

    // === Cluster Info ===

    /// Get cluster information.
    pub async fn get_cluster_info(&mut self) -> Result<ClusterInfoResult> {
        let request = tonic::Request::new(GetClusterInfoRequest {
            zone_id: self.zone_id.clone(),
        });

        let response = self.inner_mut()?.get_cluster_info(request).await?;
        let resp = response.into_inner();

        Ok(ClusterInfoResult {
            node_id: resp.node_id,
            leader_id: resp.leader_id,
            term: resp.term,
            is_leader: resp.is_leader,
            leader_address: resp.leader_address,
            config: resp.config,
            storage_readers: resp.storage_readers,
        })
    }
}

/// Result of a Propose operation.
#[derive(Debug, Clone)]
pub struct ProposeResult {
    /// Whether the proposal succeeded.
    pub success: bool,
    /// Error message if failed.
    pub error: Option<String>,
    /// Leader address if this node is not the leader.
    pub leader_address: Option<String>,
    /// On success, the index the answering node had applied when the command
    /// resolved; `None` when it did not say (a refusal, or an older node).
    pub applied_index: Option<u64>,
}

/// Result of a Query operation.
#[derive(Debug, Clone)]
pub struct QueryResult {
    /// Whether the query succeeded.
    pub success: bool,
    /// Error message if failed.
    pub error: Option<String>,
    /// Leader address if read_from_leader was requested but not leader.
    pub leader_address: Option<String>,
    /// Query result (proto message).
    pub result: Option<super::proto::nexus::raft::RaftQueryResponse>,
}

/// Result of a GetClusterInfo operation.
#[derive(Debug, Clone)]
pub struct ClusterInfoResult {
    /// This node's ID.
    pub node_id: u64,
    /// Current leader ID (0 if unknown).
    pub leader_id: u64,
    /// Current Raft term.
    pub term: u64,
    /// Whether this node is the leader.
    pub is_leader: bool,
    /// Leader address (if known).
    pub leader_address: Option<String>,
    /// Authoritative local membership, including learners. This does not
    /// certify reachability or support for a particular feature.
    pub config: Option<super::proto::nexus::raft::ClusterConfig>,
    /// Durable data readers of this node's store. An older server omits the observation.
    pub storage_readers: Option<super::proto::MemberStorageReaders>,
}

// =============================================================================
// JoinCluster client — shared by cluster nodes and witness binary
// =============================================================================

/// Result of a successful JoinCluster call: the certificate for the CSR's key.
pub struct JoinClusterResult {
    pub ca_pem: Vec<u8>,
    pub node_cert_pem: Vec<u8>,
    /// Cluster API-key HMAC secret the founder served (over the same
    /// token-gated channel as the CA). `None` when the founder is auth-off.
    /// The caller persists it to `tls/api-key-secret` (the single SSOT) so the
    /// joiner authenticates cluster-minted `sk-` keys without any local env.
    pub api_key_secret: Option<String>,
}

/// Dial a one-shot RPC through the shared channel builder and timeout policy.
/// The supplied credentials select mTLS; `what` identifies connection errors.
async fn connect_rpc_channel(
    peer_addr: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
    what: &str,
) -> Result<Channel> {
    let config = lib::transport_primitives::ClientConfig {
        connect_timeout: Duration::from_secs(timeout_secs),
        request_timeout: Duration::from_secs(timeout_secs),
        tcp_keepalive: None,
        http2_keepalive_interval: None,
        http2_keepalive_timeout: None,
        tls,
    };
    lib::transport_primitives::create_channel(peer_addr, &config)
        .await
        .map_err(|e| {
            TransportError::Connection(format!("{what} connect to {peer_addr} failed: {e}"))
        })
}

/// Dial a one-shot `ZoneApiService` client using the supplied credentials.
async fn connect_zone_api(
    peer_addr: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
    what: &str,
) -> Result<ZoneApiServiceClient<Channel>> {
    connect_rpc_channel(peer_addr, tls, timeout_secs, what)
        .await
        .map(zone_api_client)
}

/// A `ZoneApiService` client over `channel`, within the raft message bound.
pub fn zone_api_client(channel: Channel) -> ZoneApiServiceClient<Channel> {
    bounded!(ZoneApiServiceClient::new(channel))
}

/// A zone's presence and raft facts (`ZoneStatus`) from the daemon at
/// `peer_addr`, asked as this node: its certificate under mTLS, no bearer
/// token — the identity under which the facts are not redacted.
pub async fn call_zone_status_rpc(
    peer_addr: &str,
    zone_id: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<kernel::kernel::vfs_proto::ZoneStatusResponse> {
    let channel = connect_rpc_channel(peer_addr, tls, timeout_secs, "ZoneStatus").await?;
    bounded!(
        kernel::kernel::vfs_proto::zone_runtime_service_client::ZoneRuntimeServiceClient::new(
            channel
        )
    )
    .zone_status(kernel::kernel::vfs_proto::ZoneStatusRequest {
        auth_token: String::new(),
        zone_id: zone_id.to_string(),
    })
    .await
    .map(tonic::Response::into_inner)
    .map_err(|e| TransportError::Rpc(format!("ZoneStatus RPC failed: {e}")))
}

/// Call JoinCluster on a leader to certify this node's key (`csr_pem`, from
/// [`super::generate_node_key_request`]).
///
/// K3s-style: authenticates with join token password. The leader signs
/// the cert server-side — the CA key never leaves it, and the joiner's key
/// never leaves the joiner.
///
/// Intentionally plaintext: this is the pre-identity bootstrap RPC a
/// certless joiner uses to *obtain* its node cert, so it cannot present a
/// client identity yet. Every other one-shot helper below goes through
/// [`connect_zone_api`] and is mTLS-aware.
pub async fn call_join_cluster(
    leader_addr: &str,
    node_id: u64,
    node_address: &str,
    zone_id: &str,
    password: &str,
    csr_pem: &[u8],
    timeout_secs: u64,
) -> Result<JoinClusterResult> {
    let channel = connect_rpc_channel(leader_addr, None, timeout_secs, "JoinCluster").await?;

    let mut client = bounded!(NodeEnrollmentServiceClient::new(channel));
    let request = JoinClusterRequest {
        password: password.to_string(),
        node_id,
        node_address: node_address.to_string(),
        zone_id: zone_id.to_string(),
        csr_pem: csr_pem.to_vec(),
    };

    let response = client
        .join_cluster(request)
        .await
        .map_err(|e| TransportError::Rpc(format!("JoinCluster RPC failed: {}", e)))?
        .into_inner();

    if !response.success {
        return Err(TransportError::Rpc(format!(
            "JoinCluster rejected: {}",
            response.error.unwrap_or_default()
        )));
    }

    Ok(JoinClusterResult {
        ca_pem: response.ca_pem,
        node_cert_pem: response.node_cert_pem,
        api_key_secret: response.api_key_secret,
    })
}

/// Fetch the cluster's current CA-signed CRL from a node's enrollment listener.
///
/// Plaintext + tokenless, like [`call_join_cluster`]: the CRL is a public,
/// CA-signed artifact, so the caller trusts it by verifying the CA signature
/// (`certgen::crl_revoked_serials`), not by trusting the channel. Returns the
/// CRL PEM bytes.
pub async fn call_get_crl(enroll_addr: &str, timeout_secs: u64) -> Result<Vec<u8>> {
    // The enroll plane is plaintext h2c; callers pass a bare `host:port` (the
    // `enroll_port_addr` form), so give it a scheme for the URI parse.
    let uri = if enroll_addr.contains("://") {
        enroll_addr.to_string()
    } else {
        format!("http://{enroll_addr}")
    };
    let channel = connect_rpc_channel(&uri, None, timeout_secs, "GetCrl").await?;

    let response = bounded!(NodeEnrollmentServiceClient::new(channel))
        .get_crl(GetCrlRequest {})
        .await
        .map_err(|e| TransportError::Rpc(format!("GetCrl RPC failed: {e}")))?
        .into_inner();

    Ok(response.crl_pem)
}

/// Outcome of a [`call_join_zone_rpc`] invocation.
#[derive(Debug, Clone)]
pub struct JoinZoneResult {
    /// Whether the leader committed the `ConfChangeV2 AddNode` for the
    /// joiner.  `false` together with a non-empty `leader_address`
    /// means we hit a follower; the caller should retry against
    /// `leader_address`.
    pub success: bool,
    /// Server-side error string when `success=false` and the failure
    /// is not a follower redirect.
    pub error: Option<String>,
    /// Leader's advertise address — set on follower redirects.
    pub leader_address: Option<String>,
    /// The refusal was "still replicating to you", not a misconfiguration.
    ///
    /// Carried so the caller's retry budget can tell the two apart. See
    /// `JoinZoneResponse.catching_up` in `proto/nexus/raft/transport.proto`:
    /// charging a healthy catch-up to the budget that exists to catch an
    /// undeclared-founder mistake is what locked joiners out of any founder
    /// whose log had grown.
    pub catching_up: bool,
    /// Leader's commit index — the target `applied_index` is chasing.
    pub commit_index: u64,
    /// How far the leader has replicated to this joiner. The retry waits while
    /// this ADVANCES and gives up only when it stalls.
    pub applied_index: u64,
}

/// Call `ZoneApiService::JoinZone` on a single peer.
///
/// Used by `RaftDistributedCoordinator::join_cluster` (the joiner side
/// of the dynamic-bootstrap mount-with-source path).  Caller passes
/// the joiner's own `node_id` + advertise address; the leader
/// reverse-resolves through ConfChangeV2 AddNode + snapshot install.
///
/// Followers return `success=false` plus the leader's address in
/// `leader_address`; the caller follows the redirect once before
/// surfacing the failure.
pub async fn call_join_zone_rpc(
    peer_addr: &str,
    zone_id: &str,
    node_id: u64,
    node_address: &str,
    as_learner: bool,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<JoinZoneResult> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "JoinZone").await?;
    let request = JoinZoneRequest {
        zone_id: zone_id.to_string(),
        node_id,
        node_address: node_address.to_string(),
        as_learner,
    };

    let response = client
        .join_zone(request)
        .await
        .map_err(|e| TransportError::Rpc(format!("JoinZone RPC failed: {e}")))?
        .into_inner();

    Ok(JoinZoneResult {
        success: response.success,
        error: response.error,
        leader_address: response.leader_address,
        catching_up: response.catching_up,
        commit_index: response.commit_index,
        applied_index: response.applied_index,
    })
}

/// What one [`join_zone_round`] came to.
#[derive(Debug, Clone)]
pub enum JoinRound {
    /// The leader at `endpoint` admitted this node: its membership change
    /// committed there.
    Admitted { endpoint: String },
    /// No endpoint admitted this node. `refusals` is what each endpoint
    /// answered, in the order asked: a member that does not hold the zone
    /// says so, and its answer must not stand for the member that does.
    /// `catching_up` is the `(commit_index, applied_index)` a leader reported
    /// while still replicating to it as a learner.
    Refused {
        refusals: String,
        catching_up: Option<(u64, u64)>,
    },
}

/// What a member answered a request that only the zone's leader carries out.
enum LeaderAnswer<T, D> {
    /// The leader carried the request out.
    Done(T),
    /// This member did not. `leader` is where it says the leader is, and
    /// `detail` what else its answer tells the caller.
    Declined {
        reason: String,
        leader: Option<String>,
        detail: Option<D>,
    },
}

/// Put one request to the leader of `zone_id`: ask each of `endpoints` in
/// turn, following a follower's redirect to its leader once, until a leader
/// carries the request out, and return that leader's endpoint with its
/// answer. Otherwise
/// return what each endpoint answered, in the order asked, with the last
/// detail a member gave: a member that does not hold the zone says so, and
/// its answer must not stand for the member that does. Each endpoint and
/// redirect reads the current credentials.
async fn ask_zone_leader<T, D, Asked>(
    endpoints: impl IntoIterator<Item = String>,
    zone_id: &str,
    request: &'static str,
    credentials: &lib::transport_primitives::SharedTlsConfig,
    ask: impl Fn(String, Option<super::TlsConfig>) -> Asked,
) -> std::result::Result<(String, T), (String, Option<D>)>
where
    Asked: std::future::Future<Output = Result<LeaderAnswer<T, D>>>,
{
    let mut refusals = Vec::new();
    let mut last_detail = None;
    for seed in endpoints {
        let mut endpoint = seed;
        let mut redirected = false;
        loop {
            let snapshot = credentials.snapshot();
            let tls = match snapshot.config() {
                Ok(tls) => tls.cloned(),
                Err(error) => return Err((error.to_owned(), last_detail)),
            };
            match ask(endpoint.clone(), tls).await {
                Ok(LeaderAnswer::Done(answer)) => return Ok((endpoint, answer)),
                Ok(LeaderAnswer::Declined {
                    reason,
                    leader,
                    detail,
                }) => {
                    if let Some(leader) = leader
                        .filter(|leader| !redirected && !leader.is_empty() && *leader != endpoint)
                    {
                        tracing::info!(
                            from = %endpoint,
                            to = %leader,
                            zone = %zone_id,
                            "{request} redirect to leader",
                        );
                        endpoint = leader;
                        redirected = true;
                        continue;
                    }
                    if detail.is_some() {
                        last_detail = detail;
                    }
                    refusals.push(format!("{endpoint}: {reason}"));
                }
                Err(error) => refusals.push(format!("{endpoint}: {error}")),
            }
            tracing::debug!(
                zone = %zone_id,
                error = refusals.last().map(String::as_str),
                "{request} not carried out; next endpoint",
            );
            break;
        }
    }
    let refusals = if refusals.is_empty() {
        String::from("no endpoint to ask for the zone's leader")
    } else {
        refusals.join("; ")
    };
    Err((refusals, last_detail))
}

/// One JoinZone round: ask the zone's leader, through `endpoints`, to admit
/// `node_id` (advertising `node_address`). The one round data nodes and
/// witnesses run; the replica they host and the retry policy around the
/// round are theirs.
pub async fn join_zone_round(
    endpoints: impl IntoIterator<Item = String>,
    zone_id: &str,
    node_id: u64,
    node_address: &str,
    as_learner: bool,
    credentials: &lib::transport_primitives::SharedTlsConfig,
    timeout_secs: u64,
) -> JoinRound {
    let ask = move |endpoint: String, tls| async move {
        let result = call_join_zone_rpc(
            &endpoint,
            zone_id,
            node_id,
            node_address,
            as_learner,
            tls,
            timeout_secs,
        )
        .await?;
        Ok::<LeaderAnswer<(), (u64, u64)>, TransportError>(if result.success {
            LeaderAnswer::Done(())
        } else {
            LeaderAnswer::Declined {
                reason: result.error.unwrap_or_default(),
                leader: result.leader_address,
                detail: result
                    .catching_up
                    .then_some((result.commit_index, result.applied_index)),
            }
        })
    };
    match ask_zone_leader(endpoints, zone_id, "JoinZone", credentials, ask).await {
        Ok((endpoint, ())) => JoinRound::Admitted { endpoint },
        Err((refusals, catching_up)) => JoinRound::Refused {
            refusals,
            catching_up,
        },
    }
}

/// What the leader of a zone reported once it had taken a node out of the
/// zone's membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftZone {
    /// The leader that committed the removal.
    pub endpoint: String,
    /// The term that leader had reached after the removal.
    pub term: u64,
    /// That leader's node id.
    pub leader: u64,
}

/// One round that takes `node_id` out of the membership of `zone_id`: ask
/// the zone's leader, through `endpoints`, to commit the removal, and then
/// for the term it has reached. The removal ends the vote of `node_id`, if
/// it had one, and the replication progress the leader kept for its replica,
/// so a member admitted under the id afterwards is replicated to from the
/// start. The term bounds the terms in which the removed member may have
/// voted. A zone that does not name the node answers as one that removed it.
pub async fn leave_zone_round(
    endpoints: impl IntoIterator<Item = String>,
    zone_id: &str,
    node_id: u64,
    credentials: &lib::transport_primitives::SharedTlsConfig,
    timeout_secs: u64,
) -> std::result::Result<LeftZone, String> {
    let ask = move |endpoint: String, tls: Option<super::TlsConfig>| async move {
        let result =
            call_remove_voter_rpc(&endpoint, zone_id, node_id, tls.clone(), timeout_secs).await?;
        if !result.success {
            return Ok::<LeaderAnswer<(u64, u64), ()>, TransportError>(LeaderAnswer::Declined {
                reason: result.error.unwrap_or_default(),
                leader: result.leader_address,
                detail: None,
            });
        }
        let info = connect_zone_api(&endpoint, tls, timeout_secs, "GetClusterInfo")
            .await?
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: zone_id.to_string(),
            })
            .await
            .map_err(|e| TransportError::Rpc(format!("GetClusterInfo RPC failed: {e}")))?
            .into_inner();
        if info.term == 0 || info.node_id == 0 {
            return Err(TransportError::Rpc(format!(
                "the member that removed node {node_id} from '{zone_id}' reports term {} as \
                 node {}",
                info.term, info.node_id
            )));
        }
        Ok(LeaderAnswer::Done((info.term, info.node_id)))
    };
    ask_zone_leader(endpoints, zone_id, "RemoveVoter", credentials, ask)
        .await
        .map(|(endpoint, (term, leader))| LeftZone {
            endpoint,
            term,
            leader,
        })
        .map_err(|(refusals, _)| refusals)
}

/// One federation zone reported by [`call_discover_zones_rpc`] —
/// `zone_id` + the responder's local `mount_path` for it.
#[derive(Debug, Clone)]
pub struct DiscoveredZone {
    pub zone_id: String,
    pub mount_path: String,
    /// Subtree of `zone_id` that mount exposes; `"/"` for the whole zone.
    ///
    /// Carried so a joiner mounts what the founder PUBLISHED. Defaulting to the
    /// whole zone while the founder declared a subtree makes the two translate
    /// one path to different keys, and they diverge with nothing erroring —
    /// which is how a peer-created stream became `stream not found` on the
    /// other node.
    pub target_subtree: String,
}

/// Call `ZoneApiService::DiscoverZones` on a single peer.
///
/// S3 Phase D fresh-joiner auto-discovery.  No leader requirement —
/// the RPC is a straight read of the responder's local federation
/// mount snapshot.  Pure joiners return an empty list; that is
/// operator-correct: the caller falls through to the root-only founder
/// branch on the boot decision and waits for the operator's next
/// step (identity-driven auto-rejoin on a subsequent boot, or an
/// explicit `nexusd-cluster join` sidecar).
pub async fn call_discover_zones_rpc(
    peer_addr: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<Vec<DiscoveredZone>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "DiscoverZones").await?;
    let response = client
        .discover_zones(DiscoverZonesRequest {})
        .await?
        .into_inner();

    Ok(response
        .zones
        .into_iter()
        .map(|z| DiscoveredZone {
            zone_id: z.zone_id,
            mount_path: z.mount_path,
            // Empty is what a founder running a build without subtrees sends,
            // and it means the whole zone.
            target_subtree: crate::zone_meta_store::subtree_or_whole_zone(&z.target_subtree)
                .to_owned(),
        })
        .collect())
}

/// Outcome of a [`call_remove_voter_rpc`] invocation.
///
/// Mirror of [`JoinZoneResult`] for the reverse operation — pruning a
/// stale voter/learner from a zone's ConfState.
#[derive(Debug, Clone)]
pub struct RemoveVoterResult {
    /// Whether the leader committed the `RemoveNode` ConfChange.
    /// `false` together with a non-empty `leader_address` means we hit
    /// a follower; the caller should retry against `leader_address`.
    pub success: bool,
    /// Server-side error string when `success=false` and the failure
    /// is not a follower redirect.
    pub error: Option<String>,
    /// Leader's advertise address — set on follower redirects.
    pub leader_address: Option<String>,
}

/// Call `ZoneApiService::RemoveVoter` on a single peer.
///
/// Operator escape hatch for S3 Phase C voter wipe-rejoin.  See the
/// server-side handler [`crate::transport::server::ZoneApiServiceImpl::remove_voter`]
/// for the full rationale.  Follower redirects are surfaced back to the
/// caller via `leader_address`; the CLI does one redirect follow-up
/// before failing loud.
pub async fn call_remove_voter_rpc(
    peer_addr: &str,
    zone_id: &str,
    target_node_id: u64,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<RemoveVoterResult> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "RemoveVoter").await?;
    let request = RemoveVoterRequest {
        zone_id: zone_id.to_string(),
        target_node_id,
    };

    let response = client
        .remove_voter(request)
        .await
        .map_err(|e| TransportError::Rpc(format!("RemoveVoter RPC failed: {e}")))?
        .into_inner();

    Ok(RemoveVoterResult {
        success: response.success,
        error: response.error,
        leader_address: response.leader_address,
    })
}

/// Call `ZoneApiService::DeleteZone` on a single peer.
///
/// This is a local-only maintenance operation on the receiver; callers decide
/// which peers to contact and continue treating missing/unimplemented peers as
/// best-effort cleanup misses.
pub async fn call_delete_zone(
    peer_addr: &str,
    zone_id: &str,
    force: bool,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<()> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "DeleteZone").await?;
    let response = client
        .delete_zone(DeleteZoneRequest {
            zone_id: zone_id.to_string(),
            force,
        })
        .await
        .map_err(|e| {
            if e.code() == tonic::Code::Unimplemented {
                TransportError::Connection(format!(
                    "DeleteZone unimplemented at {peer_addr} \
                     (peer is likely a witness binary): {e}"
                ))
            } else {
                TransportError::Rpc(format!("DeleteZone RPC failed: {e}"))
            }
        })?
        .into_inner();

    if response.success {
        Ok(())
    } else {
        Err(TransportError::Rpc(format!(
            "DeleteZone rejected by {peer_addr}: {}",
            response.error.unwrap_or_default()
        )))
    }
}

/// Bundle returned by a successful [`call_mint_agent_rpc`] — the same three
/// artifacts a local `auth mint --subject-type agent` writes.
#[derive(Debug, Clone)]
pub struct MintAgentResult {
    /// Whether the CA holder signed + recorded the agent.
    pub success: bool,
    /// Server-side refusal when `success=false`: either "not the CA holder"
    /// (try another peer) or an authoritative rejection (e.g. name taken).
    pub error: Option<String>,
    /// The agent's signed identity cert (PEM). Empty on failure.
    pub agent_cert_pem: Vec<u8>,
    /// The agent's private key (PEM). Empty on failure.
    pub agent_key_pem: Vec<u8>,
    /// The cluster CA cert (PEM) the agent trusts its server with. Empty on
    /// failure.
    pub ca_pem: Vec<u8>,
}

/// Call `ZoneApiService::MintAgent` on a peer (the founder / CA holder).
///
/// Lets an agent on ANY node obtain a CA-signed identity cert without the CA
/// private key locally: the founder signs + records it (cluster-wide name
/// uniqueness + audit live there) and returns the bundle. A peer that does not
/// hold the CA returns `success=false` with "does not hold the cluster CA", so
/// the caller tries the next peer. mTLS-only — the caller presents its NODE
/// cert, which the founder's `CaIssuer` gate requires (an agent cert is a
/// pure identity and must not be able to mint further agents).
/// Permit `agent_id` to mint session credentials, against a live daemon.
///
/// Node-gated server-side: `tls` must carry a cluster node's client
/// certificate. Idempotent.
pub async fn call_allow_session_minter_rpc(
    peer_addr: &str,
    agent_id: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<(), String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "AllowSessionMinter").await?;
    let response = client
        .allow_session_minter(AllowSessionMinterRequest {
            agent_id: agent_id.to_string(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("AllowSessionMinter RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(())
    } else {
        Err(response.error.unwrap_or_else(|| "refused".to_string()))
    })
}

/// Take `node_id` out of the cluster for good. Returns whether it was a member
/// of the control zone.
pub async fn call_remove_node_rpc(
    peer_addr: &str,
    node_id: u64,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<bool> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "RemoveNode").await?;
    let response = client
        .remove_node(RemoveNodeRequest { node_id })
        .await
        .map_err(|e| TransportError::Rpc(format!("RemoveNode RPC failed: {e}")))?;
    Ok(response.into_inner().was_member)
}

/// Bind an issued agent name to the Node whose certificate `tls` carries.
pub async fn call_bind_agent_node_rpc(
    peer_addr: &str,
    agent_name: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<crate::agent_node_admin::BoundAgent, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "BindAgentNode").await?;
    let response = client
        .bind_agent_node(BindAgentNodeRequest {
            agent_name: agent_name.to_string(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("BindAgentNode RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(crate::agent_node_admin::BoundAgent {
            node_id: response.node_id,
            generation: response.generation,
        })
    } else {
        Err(response.error.unwrap_or_else(|| "refused".to_string()))
    })
}

/// Withdraw an agent's session-mint permission. `Ok(true)` if an entry was
/// present.
pub async fn call_deny_session_minter_rpc(
    peer_addr: &str,
    agent_id: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<bool, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "DenySessionMinter").await?;
    let response = client
        .deny_session_minter(DenySessionMinterRequest {
            agent_id: agent_id.to_string(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("DenySessionMinter RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(response.was_present)
    } else {
        Err(response.error.unwrap_or_else(|| "refused".to_string()))
    })
}

/// Enumerate the agents permitted to mint session credentials.
pub async fn call_list_session_minters_rpc(
    peer_addr: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<Vec<String>, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "ListSessionMinters").await?;
    let response = client
        .list_session_minters(ListSessionMintersRequest {})
        .await
        .map_err(|e| TransportError::Rpc(format!("ListSessionMinters RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(response.agent_ids)
    } else {
        Err(response.error.unwrap_or_else(|| "refused".to_string()))
    })
}

/// What a session mint returned: the bundle, plus the subject the server chose.
pub struct MintSessionAgentResult {
    pub success: bool,
    pub error: Option<String>,
    pub agent_cert_pem: Vec<u8>,
    pub agent_key_pem: Vec<u8>,
    pub ca_pem: Vec<u8>,
    pub subject_id: String,
}

impl From<super::proto::nexus::raft::MintSessionAgentResponse> for MintSessionAgentResult {
    fn from(response: super::proto::nexus::raft::MintSessionAgentResponse) -> Self {
        Self {
            success: response.success,
            error: response.error,
            agent_cert_pem: response.agent_cert_pem,
            agent_key_pem: response.agent_key_pem,
            ca_pem: response.ca_pem,
            subject_id: response.subject_id,
        }
    }
}

/// Ask the CA holder for a session credential bound to `owner_id`.
///
/// The caller must present an mTLS client certificate that is on the cluster's
/// session-mint allow-list; `tls` carries it. The subject is not an input — the
/// server mints one per call and reports it back.
pub async fn call_mint_session_agent_rpc(
    peer_addr: &str,
    owner_id: &str,
    validity_secs: u64,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<MintSessionAgentResult> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "MintSessionAgent").await?;
    let response = client
        .mint_session_agent(MintSessionAgentRequest {
            owner_id: owner_id.to_string(),
            validity_secs,
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("MintSessionAgent RPC failed: {e}")))?
        .into_inner();
    Ok(response.into())
}

/// Renew the same actor using a session-key proof bound to the minter's TLS leaf.
pub async fn call_renew_session_agent_rpc(
    peer_addr: &str,
    renewal: crate::ca_issuer::SessionRenewal<'_>,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<MintSessionAgentResult> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "RenewSessionAgent").await?;
    let response = client
        .renew_session_agent(RenewSessionAgentRequest {
            agent_cert_pem: renewal.cert_pem.to_vec(),
            validity_secs: renewal.validity_secs,
            issued_at_unix_ms: renewal.issued_at_unix_ms,
            proof: renewal.proof.to_vec(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("RenewSessionAgent RPC failed: {e}")))?
        .into_inner();
    Ok(response.into())
}

/// Revoke a certificate by handing it over — the holder is the party that has
/// it, and a session credential exists nowhere else.
///
/// Succeeds if the serial is recorded, including when it already was.
pub async fn call_revoke_agent_cert_rpc(
    peer_addr: &str,
    agent_cert_pem: &[u8],
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<(), String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "RevokeAgentCert").await?;
    let response = client
        .revoke_agent_cert(RevokeAgentCertRequest {
            agent_cert_pem: agent_cert_pem.to_vec(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("RevokeAgentCert RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(())
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "revocation refused".to_string()))
    })
}

pub async fn call_mint_agent_rpc(
    peer_addr: &str,
    subject_id: &str,
    display_name: &str,
    allow_existing: bool,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<MintAgentResult> {
    MintAgentChannel::connect(peer_addr, tls, timeout_secs)
        .await?
        .mint(subject_id, display_name, allow_existing)
        .await
}

/// An established channel for exactly one MintAgent request. Connecting sends
/// no request, so a [`Self::connect`] failure proves the issuer received
/// nothing; once [`Self::mint`] starts, the request may have been delivered.
pub struct MintAgentChannel(ZoneApiServiceClient<Channel>);

impl MintAgentChannel {
    /// Observe the selected issuer's applied records before an explicit enrollment recovery.
    pub async fn list_keys(
        &mut self,
    ) -> Result<std::result::Result<Vec<(String, Vec<u8>)>, String>> {
        list_keys(&mut self.0).await
    }

    pub async fn connect(
        peer_addr: &str,
        tls: Option<super::TlsConfig>,
        timeout_secs: u64,
    ) -> Result<Self> {
        connect_zone_api(peer_addr, tls, timeout_secs, "MintAgent")
            .await
            .map(Self)
    }

    pub async fn mint(
        mut self,
        subject_id: &str,
        display_name: &str,
        allow_existing: bool,
    ) -> Result<MintAgentResult> {
        let response = self
            .0
            .mint_agent(MintAgentRequest {
                subject_id: subject_id.to_string(),
                display_name: display_name.to_string(),
                allow_existing,
            })
            .await
            .map_err(|e| TransportError::Rpc(format!("MintAgent RPC failed: {e}")))?
            .into_inner();
        Ok(MintAgentResult {
            success: response.success,
            error: response.error,
            agent_cert_pem: response.agent_cert_pem,
            agent_key_pem: response.agent_key_pem,
            ca_pem: response.ca_pem,
        })
    }
}

/// Ask `peer_addr` to re-issue this Node's certificate for the key in
/// `csr_pem`, authenticating with the current Node identity in `tls`. A
/// refusal (`Ok(Err(..))`) carries the server's reason — a node that is not the
/// CA holder says so, and the caller asks the next candidate.
pub async fn call_renew_node_certificate_rpc(
    peer_addr: &str,
    csr_pem: &[u8],
    tls: super::TlsConfig,
    timeout_secs: u64,
) -> Result<std::result::Result<Vec<u8>, String>> {
    let mut client =
        connect_zone_api(peer_addr, Some(tls), timeout_secs, "RenewNodeCertificate").await?;
    let response = client
        .renew_node_certificate(RenewNodeCertificateRequest {
            csr_pem: csr_pem.to_vec(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("RenewNodeCertificate RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(response.node_cert_pem)
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "renewal refused".to_string()))
    })
}

/// Ask this Node's own daemon at `peer_addr` to renew its certificate now.
/// Returns the notAfter (Unix seconds) of the certificate it then serves.
pub async fn call_renew_local_node_certificate_rpc(
    peer_addr: &str,
    tls: super::TlsConfig,
    timeout_secs: u64,
) -> Result<std::result::Result<i64, String>> {
    let mut client = connect_zone_api(
        peer_addr,
        Some(tls),
        timeout_secs,
        "RenewLocalNodeCertificate",
    )
    .await?;
    let response = client
        .renew_local_node_certificate(RenewLocalNodeCertificateRequest {})
        .await
        .map_err(|e| TransportError::Rpc(format!("RenewLocalNodeCertificate RPC failed: {e}")))?
        .into_inner();
    Ok(if response.success {
        Ok(response.not_after_unix_s)
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "renewal refused".to_string()))
    })
}

/// Params for [`call_mint_key_rpc`] — mirrors the CLI's `auth mint` sk- flags.
pub struct MintKeyArgs<'a> {
    pub subject_type: &'a str,
    pub subject_id: &'a str,
    pub zones: Vec<String>,
    pub admin: bool,
    pub expires_at_ms: u64,
    pub name: &'a str,
    pub allow_existing: bool,
}

/// Mint an `sk-` credential through a peer's live daemon (`MintKey`).
///
/// The daemon HMACs + writes the record via consensus (forwards to the
/// control-zone leader), so any auth-on node serves it. Returns the one-time
/// plaintext key on success, or the server's refusal (`Ok(Err(msg))` — e.g.
/// auth-off, or the subject already has a key). mTLS presents this node's cert.
pub async fn call_mint_key_rpc(
    peer_addr: &str,
    args: MintKeyArgs<'_>,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<String, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "MintKey").await?;
    let response = client
        .mint_key(MintKeyRequest {
            subject_type: args.subject_type.to_string(),
            subject_id: args.subject_id.to_string(),
            zones: args.zones,
            admin: args.admin,
            expires_at_ms: args.expires_at_ms,
            name: args.name.to_string(),
            allow_existing: args.allow_existing,
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("MintKey RPC failed: {e}")))?
        .into_inner();
    if response.success {
        Ok(Ok(response.key))
    } else {
        Ok(Err(response.error.unwrap_or_default()))
    }
}

/// Revoke an `sk-` credential through a peer's live daemon (`RevokeKey`), by key
/// OR key-hash (exactly one `Some`). `Ok(Ok(removed))` on success, `Ok(Err(msg))`
/// on a server refusal.
pub async fn call_revoke_key_rpc(
    peer_addr: &str,
    key: Option<String>,
    key_hash: Option<String>,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<bool, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "RevokeKey").await?;
    let response = client
        .revoke_key(RevokeKeyRequest { key, key_hash })
        .await
        .map_err(|e| TransportError::Rpc(format!("RevokeKey RPC failed: {e}")))?
        .into_inner();
    if response.success {
        Ok(Ok(response.removed))
    } else {
        Ok(Err(response.error.unwrap_or_default()))
    }
}

/// List `sk-` credential records `(key_hash, opaque_record)` from a peer's live
/// daemon (`ListKeys`) — a read of that node's LOCAL control-zone replica.
/// `Ok(Ok(records))` on success; `Ok(Err(msg))` on a server refusal (e.g.
/// auth-off, or the caller is not a node). The CLI decodes + renders the records.
pub async fn call_list_keys_rpc(
    peer_addr: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<Vec<(String, Vec<u8>)>, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "ListKeys").await?;
    list_keys(&mut client).await
}

async fn list_keys(
    client: &mut ZoneApiServiceClient<Channel>,
) -> Result<std::result::Result<Vec<(String, Vec<u8>)>, String>> {
    let response = client
        .list_keys(ListKeysRequest {})
        .await
        .map_err(|e| TransportError::Rpc(format!("ListKeys RPC failed: {e}")))?
        .into_inner();
    if response.success {
        Ok(Ok(response
            .keys
            .into_iter()
            .map(|k| (k.key_hash, k.record))
            .collect()))
    } else {
        Ok(Err(response.error.unwrap_or_default()))
    }
}

/// Register a cross-org CA anchor through a peer's live daemon (`RegisterForeignCa`);
/// the write forwards to the control-zone leader. `Ok(Ok(fingerprint))` on
/// success; `Ok(Err(msg))` on a server refusal (bad PEM, fingerprint mismatch,
/// already registered, not a node). mTLS presents this node's cert.
pub async fn call_register_foreign_ca_rpc(
    peer_addr: &str,
    trust_domain_id: &str,
    ca_cert_pem: &[u8],
    expected_fingerprint: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<String, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "RegisterForeignCa").await?;
    let response = client
        .register_foreign_ca(RegisterForeignCaRequest {
            trust_domain_id: trust_domain_id.to_string(),
            ca_cert_pem: ca_cert_pem.to_vec(),
            expected_fingerprint: expected_fingerprint.to_string(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("RegisterForeignCa RPC failed: {e}")))?
        .into_inner();
    if response.success {
        Ok(Ok(response.fingerprint))
    } else {
        Ok(Err(response.error.unwrap_or_default()))
    }
}

/// Unregister a foreign CA anchor by fingerprint (`UnregisterForeignCa`).
/// `Ok(Ok(removed))` on success; `Ok(Err(msg))` on a server refusal.
pub async fn call_unregister_foreign_ca_rpc(
    peer_addr: &str,
    fingerprint: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<bool, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "UnregisterForeignCa").await?;
    let response = client
        .unregister_foreign_ca(UnregisterForeignCaRequest {
            fingerprint: fingerprint.to_string(),
        })
        .await
        .map_err(|e| TransportError::Rpc(format!("UnregisterForeignCa RPC failed: {e}")))?
        .into_inner();
    if response.success {
        Ok(Ok(response.removed))
    } else {
        Ok(Err(response.error.unwrap_or_default()))
    }
}

/// List registered foreign-CA anchors from a peer's local replica
/// (`ListForeignCas`). `Ok(Ok(vec[(trust_domain_id, fingerprint)]))` on success.
pub async fn call_list_foreign_cas_rpc(
    peer_addr: &str,
    tls: Option<super::TlsConfig>,
    timeout_secs: u64,
) -> Result<std::result::Result<Vec<(String, String)>, String>> {
    let mut client = connect_zone_api(peer_addr, tls, timeout_secs, "ListForeignCas").await?;
    let response = client
        .list_foreign_cas(ListForeignCasRequest {})
        .await
        .map_err(|e| TransportError::Rpc(format!("ListForeignCas RPC failed: {e}")))?
        .into_inner();
    if response.success {
        Ok(Ok(response
            .anchors
            .into_iter()
            .map(|a| (a.trust_domain_id, a.fingerprint))
            .collect()))
    } else {
        Ok(Err(response.error.unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_publication_has_distinct_wire_tags_from_released_lock_occupancy() {
        use crate::transport::proto::nexus::raft::{
            raft_query_response::Result as QueryValue, RaftQueryResponse,
        };
        use prost::Message;

        // rc.23 uses query 4 and result 6 for lock occupancy.
        let query = RaftQuery {
            query: Some(ProtoQueryVariant::GetFilePublication(Default::default())),
        };
        let reply = RaftQueryResponse {
            result: Some(QueryValue::FilePublication(Default::default())),
            ..Default::default()
        };
        assert_eq!(query.encode_to_vec(), [0x2a, 0]); // query 5
        assert_eq!(reply.encode_to_vec(), [0x3a, 0]); // result 7
    }

    /// A round that no endpoint admits reports what each endpoint answered,
    /// in the order asked. A member that does not hold the zone can be asked
    /// last, and its answer does not stand for the others.
    #[tokio::test]
    async fn a_refused_join_round_reports_every_endpoint() {
        let closed = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let endpoints = closed
            .each_ref()
            .map(|listener| format!("http://{}", listener.local_addr().unwrap()));
        drop(closed);

        let credentials = lib::transport_primitives::SharedTlsConfig::new(None);
        let round = join_zone_round(
            endpoints.clone(),
            "library",
            7,
            "127.0.0.1:1",
            true,
            &credentials,
            5,
        )
        .await;
        let JoinRound::Refused {
            refusals,
            catching_up,
        } = round
        else {
            panic!("an endpoint that is closed admitted a member");
        };
        assert!(catching_up.is_none());
        let asked = endpoints.each_ref().map(|endpoint| refusals.find(endpoint));
        assert!(asked[0].is_some() && asked[0] < asked[1], "{refusals}");
    }

    /// The dial `held` holds, when it is the one listed for `key`.
    fn listed(pool: &RaftClientPool, key: &DialKey, held: &Hold<'_>) -> Option<usize> {
        let dials = pool.dials.lock();
        let listed = dials.get(key)?;
        Arc::ptr_eq(&listed.dial, &held.dial).then_some(listed.callers)
    }

    #[test]
    fn a_dial_is_listed_while_a_caller_holds_it_and_it_has_not_ended() {
        let pool = RaftClientPool::new();
        let tls = pool.config.tls.snapshot();
        let key: DialKey = (7, PeerRole::Node, "http://127.0.0.1:1".into());

        // Callers under the same credentials hold one dial; the last to
        // leave takes it off the list.
        let first = pool.hold(key.clone(), tls.clone());
        let second = pool.hold(key.clone(), tls.clone());
        assert!(Arc::ptr_eq(&first.dial, &second.dial));
        assert_eq!(listed(&pool, &key, &first), Some(2));
        drop(first);
        assert_eq!(listed(&pool, &key, &second), Some(1));
        drop(second);
        assert!(pool.dials.lock().is_empty());

        // The first caller to leave a dial that has ended takes it off the
        // list, with a caller still holding it.
        let ended = pool.hold(key.clone(), tls.clone());
        let waiting = pool.hold(key.clone(), tls.clone());
        assert!(ended
            .dial
            .set(Err(TransportError::ServerNotRunning))
            .is_ok());
        drop(ended);
        assert!(pool.dials.lock().is_empty());
        drop(waiting);
        assert!(pool.dials.lock().is_empty());

        // A dial that has ended and is still listed is not joined.
        let ended = pool.hold(key.clone(), tls.clone());
        assert!(ended
            .dial
            .set(Err(TransportError::ServerNotRunning))
            .is_ok());
        let next = pool.hold(key.clone(), tls.clone());
        assert!(!Arc::ptr_eq(&ended.dial, &next.dial));
        drop(ended);
        assert_eq!(listed(&pool, &key, &next), Some(1));

        // A caller under replaced credentials lists its own dial, and the
        // callers of the one before leave that listing as it is.
        pool.config
            .tls
            .replace(lib::transport_primitives::TlsPolicy::Plaintext);
        let replaced = pool.hold(key.clone(), pool.config.tls.snapshot());
        assert!(!Arc::ptr_eq(&next.dial, &replaced.dial));
        drop(next);
        assert_eq!(listed(&pool, &key, &replaced), Some(1));
        drop(replaced);
        assert!(pool.dials.lock().is_empty());
    }

    #[tokio::test]
    async fn test_client_pool() {
        let pool = RaftClientPool::new();
        assert_eq!(pool.connection_count().await, 0);
    }

    #[test]
    fn test_client_config_default() {
        // Industry-standard gRPC defaults (etcd / TiKV / Consul shape).
        // Recovery now lives in raft-rs Progress via the report_*
        // path, so transport-level keepalive can tolerate WAN
        // (Tailscale) jitter without tearing down healthy connections.
        let config = ClientConfig::default();
        assert_eq!(config.connect_timeout, Duration::from_secs(10));
        assert_eq!(config.request_timeout, Duration::from_secs(10));
        assert_eq!(config.keep_alive_interval, Duration::from_secs(30));
        assert_eq!(config.keep_alive_timeout, Duration::from_secs(10));
    }

    // ---------------------------------------------------------------
    // Client pool TTL eviction tests (Issue #3031 / 12A)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn test_pool_ttl_fresh_client_reused() {
        // A client within TTL should be reused (same instance)
        let pool =
            RaftClientPool::with_config_and_ttl(ClientConfig::default(), Duration::from_secs(300));

        // We can't create real gRPC clients without a server, but we can
        // verify the pool structure: insert a CachedClient directly
        {
            let mut clients = pool.clients.write().await;
            clients.insert(
                (42, PeerRole::Replication),
                CachedClient {
                    client: create_dummy_client(),
                    created_at: Instant::now(),
                },
            );
        }

        // The cached entry should still be present (within TTL)
        let clients = pool.clients.read().await;
        let cached = clients.get(&(42, PeerRole::Replication)).unwrap();
        assert!(cached.created_at.elapsed() < pool.client_ttl);
    }

    #[tokio::test]
    async fn test_pool_ttl_stale_client_detected() {
        let pool = RaftClientPool::with_config_and_ttl(
            ClientConfig::default(),
            Duration::from_millis(1), // 1ms TTL — will be stale immediately
        );

        // Insert a client that will be immediately stale
        {
            let mut clients = pool.clients.write().await;
            clients.insert(
                (99, PeerRole::Replication),
                CachedClient {
                    client: create_dummy_client(),
                    created_at: Instant::now() - Duration::from_secs(10),
                },
            );
        }

        // Verify the entry is stale
        let clients = pool.clients.read().await;
        let cached = clients.get(&(99, PeerRole::Replication)).unwrap();
        assert!(cached.created_at.elapsed() >= pool.client_ttl);
    }

    #[tokio::test]
    async fn test_pool_ttl_mixed_ages() {
        let ttl = Duration::from_secs(60);
        let pool = RaftClientPool::with_config_and_ttl(ClientConfig::default(), ttl);

        let now = Instant::now();
        {
            let mut clients = pool.clients.write().await;
            // Fresh client (10s old)
            clients.insert(
                (1, PeerRole::Replication),
                CachedClient {
                    client: create_dummy_client(),
                    created_at: now - Duration::from_secs(10),
                },
            );
            // Stale client (120s old, past 60s TTL)
            clients.insert(
                (2, PeerRole::Replication),
                CachedClient {
                    client: create_dummy_client(),
                    created_at: now - Duration::from_secs(120),
                },
            );
            // Fresh client (59s old, just under TTL)
            clients.insert(
                (3, PeerRole::Replication),
                CachedClient {
                    client: create_dummy_client(),
                    created_at: now - Duration::from_secs(59),
                },
            );
        }

        let clients = pool.clients.read().await;

        // Client 1: fresh (10s < 60s TTL)
        assert!(
            clients
                .get(&(1, PeerRole::Replication))
                .unwrap()
                .created_at
                .elapsed()
                < ttl
        );
        // Client 2: stale (120s > 60s TTL)
        assert!(
            clients
                .get(&(2, PeerRole::Replication))
                .unwrap()
                .created_at
                .elapsed()
                >= ttl
        );
        // Client 3: fresh (59s < 60s TTL)
        assert!(
            clients
                .get(&(3, PeerRole::Replication))
                .unwrap()
                .created_at
                .elapsed()
                < ttl
        );
    }

    /// Create a dummy RaftClient for testing pool management.
    /// Cannot actually connect, but sufficient for testing TTL/eviction logic.
    fn create_dummy_client() -> RaftClient {
        // Create a channel pointing to a non-existent endpoint
        let channel = Channel::from_static("http://[::1]:1").connect_lazy();
        let config = ClientConfig::default();
        RaftClient {
            endpoint: "http://[::1]:1".to_string(),
            tls_snapshot: config.tls.snapshot(),
            config,
            inner: bounded!(ZoneTransportServiceClient::new(channel.clone())),
            authenticated_peer: None,
            channel,
        }
    }
}
