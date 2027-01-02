//! Real mTLS and gRPC federation. Static membership only; no Raft claim.

use super::*;
use auth::ApiKeyAuthProvider;
use contracts::lock_state::Locks;
use contracts::runtime_status::{AgentPresenceState, ZonePresence};
use kernel::abc::meta_store::MetaStore;
use kernel::core::agents::host_cleanup::ManagedHostCleanup;
use kernel::core::agents::registry::AgentState;
use kernel::hal::distributed_coordinator::*;
use managed_agent::{SpawnHandle, SpawnOptions, SpawnTask};
use nexus_raft::transport::{
    generate_node_cert, generate_session_agent_cert, generate_zone_ca, TlsConfig,
};
use tonic::transport::{Certificate, ClientTlsConfig, Identity, ServerTlsConfig};
use transport::federation::{runtime_directory, FederationClient};

const PEER_NAMESPACE: &str = "/runtime-observation-peers";
const PEER_ZONE: &str = "runtime-collaboration";

/// The peers each reading of the membership finds; the last one stays.
struct Membership(Mutex<Vec<Roster>>);

#[derive(Clone)]
struct Roster {
    peers: Vec<String>,
    complete: bool,
}

impl Membership {
    fn of(peers: &[&str]) -> Arc<Self> {
        Self::readings(&[(peers, true)])
    }

    fn readings(readings: &[(&[&str], bool)]) -> Arc<Self> {
        let rosters = readings.iter().rev().map(|(peers, complete)| Roster {
            peers: peers.iter().map(|peer| (*peer).to_owned()).collect(),
            complete: *complete,
        });
        Arc::new(Self(Mutex::new(rosters.collect())))
    }

    fn read(&self) -> Roster {
        let mut readings = self.0.lock().unwrap();
        if readings.len() > 1 {
            readings.pop().unwrap()
        } else {
            readings[0].clone()
        }
    }
}

// Membership is an input fixture. Production dispatch, authorization, TLS,
// peer pool, scope filters and registries are exercised without substitution.
impl DistributedCoordinator for Membership {
    fn list_zones(&self, _: &Kernel) -> Vec<String> {
        vec!["root".into()]
    }
    fn zone_peers(&self, _: &Kernel, zone: &str) -> Vec<String> {
        if zone == PEER_ZONE {
            self.read().peers
        } else {
            Vec::new()
        }
    }
    fn complete_zone_peers(&self, _: &Kernel, zone: &str) -> CoordinatorResult<Vec<String>> {
        let complete = zone == PEER_ZONE && self.0.lock().unwrap().last().unwrap().complete;
        if complete {
            Ok(self.read().peers)
        } else {
            Err("a member has no route".into())
        }
    }
    fn cluster_info(&self, _: &Kernel, _: &str) -> CoordinatorResult<ClusterInfo> {
        Err("unused".into())
    }
    fn create_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<()> {
        Err("unused".into())
    }
    fn remove_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
        Err("unused".into())
    }
    fn join_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
        Err("unused".into())
    }
    fn wire_mount(&self, _: &Kernel, _: &str, _: &str, _: &str) -> CoordinatorResult<()> {
        Err("unused".into())
    }
    fn unwire_mount(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<()> {
        Err("unused".into())
    }
    fn share_zone(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<ShareInfo> {
        Err("unused".into())
    }
    fn lookup_share(&self, _: &Kernel, _: &str) -> CoordinatorResult<Option<ShareInfo>> {
        Err("unused".into())
    }
    fn metastore_for_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<Arc<dyn MetaStore>> {
        Err("unused".into())
    }
    fn locks_for_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<Arc<dyn Locks>> {
        Err("unused".into())
    }
}

struct TlsNode {
    node: Node,
    endpoint: String,
}

impl TlsNode {
    async fn start(ca: &[u8], key: &[u8], node_id: u64, owner: &str, agent: &str) -> Self {
        lib::transport_primitives::ensure_crypto_provider();
        let (cert, private) =
            generate_node_cert(node_id, "root", ca, key, &[], None).expect("node cert");
        let kernel = Arc::new(Kernel::new());
        kernel.vfs_router_arc().add(
            PEER_NAMESPACE,
            "root",
            kernel::core::vfs_router::MountEntry::new(None).with_target_zone(PEER_ZONE),
        );
        let routes = build_vfs_routes(
            Arc::clone(&kernel),
            Arc::new(ApiKeyAuthProvider::cert_identity_only()),
            Arc::new(OnceLock::new()),
            DataPlaneReady::open(),
            MAX_GRPC_MESSAGE_BYTES,
            "runtime-directory-mtls",
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let endpoint = format!("https://{}", listener.local_addr().expect("endpoint"));
        let configured = Server::builder()
            .tls_config(
                ServerTlsConfig::new()
                    .identity(Identity::from_pem(&cert, &private))
                    .client_ca_root(Certificate::from_pem(ca)),
            )
            .expect("server TLS")
            .add_routes(routes);
        let server = tokio::spawn(async move {
            configured
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .expect("serve");
        });
        let (client_cert, client_key) =
            generate_session_agent_cert(agent, owner, 60, ca, key).expect("owner cert");
        let channel = Endpoint::from_shared(endpoint.clone())
            .expect("endpoint")
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .tls_config(
                ClientTlsConfig::new()
                    .domain_name(TlsConfig::CLUSTER_SERVER_NAME)
                    .ca_certificate(Certificate::from_pem(ca))
                    .identity(Identity::from_pem(client_cert, client_key)),
            )
            .expect("client TLS")
            .connect()
            .await
            .expect("connect");
        let tls = TlsConfig {
            cert_pem: cert,
            key_pem: private,
            ca_pem: ca.to_vec(),
        };
        let pool = Arc::new(FederationClient::new(
            kernel.runtime().handle().clone(),
            Some(tls.clone()),
        ));
        runtime_directory::install(&kernel, pool, PEER_NAMESPACE).expect("install same pool");
        assert_eq!(
            Arc::strong_count(kernel.runtime()),
            1,
            "a directory/peer pool must not become an async runtime shutdown owner"
        );
        Self {
            node: Node {
                kernel,
                client: NexusVfsServiceClient::new(channel),
                server,
                is_certificate_auth: true,
            },
            endpoint,
        }
    }

    async fn ok(&mut self, method: &str, payload: Value) {
        let response = self.node.call("", method, payload).await;
        assert!(
            !response.is_error,
            "{method}: {}",
            String::from_utf8_lossy(&response.payload)
        );
    }

    async fn presence(&mut self, payload: Value) -> ZonePresence {
        let response = self
            .node
            .call("", "runtime_directory.presence_v2", payload)
            .await;
        assert!(
            !response.is_error,
            "{}",
            String::from_utf8_lossy(&response.payload)
        );
        serde_json::from_slice(&response.payload).expect("raw service response")
    }
}

/// The states of an answer, and whether it is complete.
fn states(presence: &ZonePresence) -> (Vec<(&str, AgentPresenceState)>, bool) {
    let agents = presence.agents.iter();
    (
        agents
            .map(|agent| (agent.name.as_str(), agent.state))
            .collect(),
        presence.complete,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zone_presence_gives_every_owners_agents_one_state() {
    use AgentPresenceState::{Online, Running, Unknown, WaitingForUser};
    let (ca, key) = generate_zone_ca("root").expect("CA");
    let mut first = TlsNode::start(&ca, &key, 1, "alice", "agent-a").await;
    let mut second = TlsNode::start(&ca, &key, 2, "bob", "agent-b").await;
    let mut third = TlsNode::start(&ca, &key, 3, "mallory", "agent-c").await;
    let one = first
        .node
        .register_as("agent-a", &uuid::Uuid::new_v4().to_string())
        .await;
    let two = second
        .node
        .register_as("agent-b", &uuid::Uuid::new_v4().to_string())
        .await;
    let gone = third
        .node
        .register_as("agent-c", &uuid::Uuid::new_v4().to_string())
        .await;
    third
        .ok("agent_runtime_unregister_v1", json!({"instance": gone}))
        .await;
    let coordinator = Membership::of(&[&second.endpoint, &third.endpoint]);
    first.node.kernel.set_distributed_coordinator(coordinator);

    // Every member of the zone sees every owner's Agents, and no more of
    // them than a word. An Agent that left is absent from a complete answer.
    second
        .ok(
            "agent_runtime_publish_v1",
            json!({"instance": two, "update": update(1, ForegroundState::Running)}),
        )
        .await;
    assert_eq!(
        serde_json::to_value(first.presence(json!({})).await).unwrap(),
        json!({
            "version": 2,
            "zone_id": "root",
            "complete": true,
            "agents": [
                {"name": "agent-a", "state": "online"},
                {"name": "agent-b", "state": "running"},
            ],
        })
    );
    second
        .ok(
            "agent_runtime_publish_v1",
            json!({
                "instance": two,
                "update": update(2, ForegroundState::AwaitingInput(InputReason::Permission)),
            }),
        )
        .await;
    assert_eq!(
        states(&first.presence(json!({})).await).0,
        [("agent-a", Online), ("agent-b", WaitingForUser)]
    );
    for refused in [
        ("runtime_directory.presence_v1", json!({})),
        (
            "runtime_directory.presence_v2",
            json!({"require_complete":true}),
        ),
        (
            "runtime_directory.presence_v2",
            json!({"require_complete":"true"}),
        ),
        ("runtime_directory.presence_v2", json!({"zone_id": "other"})),
        (
            "runtime_directory.presence_v2",
            json!({"peers": [third.endpoint]}),
        ),
        ("runtime_directory.list_v1", json!({})),
    ] {
        assert!(
            first
                .node
                .call("", refused.0, refused.1.clone())
                .await
                .is_error,
            "{refused:?}"
        );
    }

    // What was heard stands when the membership is not fully known, changes
    // while it is asked, or names one node twice; only `complete` goes.
    let addresses = [&first, &second, &third].map(|node| node.endpoint.clone());
    let [own, other, last] = addresses.each_ref().map(String::as_str);
    let both = [other, last];
    let only_second = [other];
    let itself = [other, own];
    let twice = [other, other];
    let unnamed = [other, ""];
    for (readings, why) in [
        (vec![(&both[..], false)], "a member without a route"),
        (
            vec![(&only_second[..], true), (&both[..], true)],
            "a member that joined meanwhile",
        ),
        (vec![(&itself[..], true)], "one registry, two members"),
        (vec![(&twice[..], true)], "one address, two members"),
        (vec![(&unnamed[..], true)], "a member without an address"),
    ] {
        first
            .node
            .kernel
            .set_distributed_coordinator(Membership::readings(&readings));
        let presence = first.presence(json!({})).await;
        let (agents, complete) = states(&presence);
        assert!(!complete, "{why}");
        let names: Vec<_> = agents.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["agent-a", "agent-b"], "{why}");
    }

    // A bound socket that never serves HTTP/2 holds the whole deadline. The
    // peer that answers is heard all the same.
    let silent_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("silent peer");
    let silent = format!(
        "https://{}",
        silent_listener.local_addr().expect("silent address")
    );
    first
        .node
        .kernel
        .set_distributed_coordinator(Membership::of(&[&silent, &second.endpoint]));
    first
        .ok("agent_runtime_heartbeat_v1", json!({"instance": one}))
        .await;
    second
        .ok(
            "agent_runtime_publish_v1",
            json!({"instance": two, "update": update(3, ForegroundState::Running)}),
        )
        .await;
    let started = std::time::Instant::now();
    let partial = first.presence(json!({})).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "one bounded deadline includes connection and queue time"
    );
    assert_eq!(
        states(&partial),
        (vec![("agent-a", Online), ("agent-b", Running)], false)
    );

    // Nobody has reported for longer than an attendance lasts.
    first
        .node
        .kernel
        .set_distributed_coordinator(Membership::of(&[&second.endpoint, &third.endpoint]));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        states(&first.presence(json!({})).await),
        (vec![("agent-a", Unknown), ("agent-b", Unknown)], true),
        "silence is not an exit"
    );

    // A pool without node identity reads this node alone, which is the whole
    // zone only when it has no other member.
    let no_identity = Arc::new(FederationClient::new(
        first.node.kernel.runtime().handle().clone(),
        None,
    ));
    assert!(first.node.kernel.unregister_service("runtime_directory"));
    runtime_directory::install(&first.node.kernel, no_identity, PEER_NAMESPACE)
        .expect("replace service");
    first
        .ok("agent_runtime_heartbeat_v1", json!({"instance": one}))
        .await;
    assert_eq!(
        states(&first.presence(json!({})).await),
        (vec![("agent-a", Online)], false)
    );
    first
        .node
        .kernel
        .set_distributed_coordinator(Membership::of(&[]));
    assert_eq!(
        states(&first.presence(json!({})).await),
        (vec![("agent-a", Online)], true)
    );
}

/// Capture the real observation binding handed to an embedded engine. The
/// fixture owns no engine workers, so its startup is also its last local work.
#[derive(Default)]
struct DirectoryHost(Mutex<Option<Arc<dyn RuntimeObservationHost>>>);

struct DirectorySession(Option<a2a::session::SessionEndpoint>);

impl SpawnHandle for DirectorySession {
    fn abort(&self) {}

    fn session_endpoint(&self) -> Option<&a2a::session::SessionEndpoint> {
        self.0.as_ref()
    }
}

impl SpawnTask<Kernel> for DirectoryHost {
    fn spawn(
        &self,
        _: Arc<Kernel>,
        _: AgentDescriptor,
        _: Arc<dyn Fn(AgentState, Option<String>) + Send + Sync>,
    ) -> Result<Box<dyn SpawnHandle>, String> {
        panic!("the service must supply a managed instance binding")
    }

    fn spawn_with_cleanup(
        &self,
        _: Arc<Kernel>,
        _: AgentDescriptor,
        options: SpawnOptions,
        cleanup: ManagedHostCleanup,
        _: Arc<dyn Fn(AgentState, Option<String>) + Send + Sync>,
    ) -> Result<Box<dyn SpawnHandle>, String> {
        *self.0.lock().unwrap() = options.runtime_observation;
        assert!(cleanup.complete(Ok(())));
        let endpoint = options.session_transport.map(|t| t.endpoint().clone());
        Ok(Box::new(DirectorySession(endpoint)))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cohost_directory_reports_partial_presence_and_recovers() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let mut first = TlsNode::start(&ca, &key, 1, "alice", "controller").await;
    let mut second = TlsNode::start(&ca, &key, 2, "bob", "agent-b").await;
    let host = Arc::new(DirectoryHost::default());
    let kernel = Arc::clone(&first.node.kernel);
    managed_agent::install_managed_agent_with_spawn(&kernel, host.clone()).unwrap();
    let opened = first
        .node
        .call(
            "",
            "managed_agent.start_session_v1",
            json!({"agent_id":"directory-reader"}),
        )
        .await;
    let detail = String::from_utf8_lossy(&opened.payload);
    assert!(!opened.is_error, "{detail}");
    let session: Value = serde_json::from_slice(&opened.payload).unwrap();
    let directory = host.0.lock().unwrap().take().unwrap();
    let route = |endpoint: &str| {
        kernel.set_distributed_coordinator(Membership::of(&[endpoint]));
    };
    route(&second.endpoint);
    let remote = second
        .node
        .register_as("agent-b", &uuid::Uuid::new_v4().to_string())
        .await;
    let observed = || {
        let presence = directory.zone_presence().unwrap();
        assert_eq!(presence.version, ZonePresence::VERSION);
        assert_eq!(presence.zone_id, "root");
        let peer = presence.agents.iter().find(|row| row.name == "agent-b");
        (presence.complete, peer.map(|row| row.state))
    };
    assert_eq!(observed(), (true, Some(AgentPresenceState::Online)));

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    route(&format!("https://{}", silent.local_addr().unwrap()));
    assert_eq!(observed(), (false, None));
    route(&second.endpoint);
    second
        .ok("agent_runtime_heartbeat_v1", json!({"instance": remote}))
        .await;
    assert_eq!(observed(), (true, Some(AgentPresenceState::Online)));
    let closed = first
        .node
        .call(
            "",
            "managed_agent.cancel_v1",
            json!({"session_id":session["session_id"],"mode":"session"}),
        )
        .await;
    assert!(!closed.is_error);
    assert!(directory.zone_presence().is_err());
}
