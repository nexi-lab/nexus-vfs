//! An earlier empty preparation reply cannot qualify the required transport.

use super::reader_preparation::{node_tls, pool, reopened};
use super::*;
use nexus_raft::{
    raft::{FullStateMachine, ZoneConsensus},
    transport::{
        proto::{PrepareReplicaControlReaderRequest, PrepareReplicaControlReaderResponse},
        NodeAddress, TransportError,
    },
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tonic::{
    body::Body,
    codegen::{http, BoxFuture, Service},
    server::NamedService,
    Status,
};

/// The previous preparation method persists through the real driver and emits
/// its original empty protobuf reply. No newer capability is advertised.
#[derive(Clone)]
struct ReaderOnly {
    node: ZoneConsensus<FullStateMachine>,
    calls: Arc<AtomicUsize>,
}

impl NamedService for ReaderOnly {
    const NAME: &'static str = "nexus.raft.ZoneTransportService";
}

impl Service<http::Request<Body>> for ReaderOnly {
    type Response = http::Response<Body>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        if request.uri().path() != "/nexus.raft.ZoneTransportService/PrepareReplicaControlReaderV1"
        {
            return Box::pin(async {
                Ok(Status::unimplemented("reader-only method table").into_http())
            });
        }
        struct Prepare(ReaderOnly);
        impl tonic::server::UnaryService<PrepareReplicaControlReaderRequest> for Prepare {
            type Response = PrepareReplicaControlReaderResponse;
            type Future = BoxFuture<tonic::Response<Self::Response>, Status>;

            fn call(
                &mut self,
                request: tonic::Request<PrepareReplicaControlReaderRequest>,
            ) -> Self::Future {
                let service = self.0.clone();
                Box::pin(async move {
                    if request.get_ref().zone_id != "root" {
                        return Err(Status::not_found("reader-only fixture hosts root"));
                    }
                    service
                        .node
                        .prepare_replica_control_reader()
                        .await
                        .map_err(|error| Status::internal(error.to_string()))?;
                    service.calls.fetch_add(1, Ordering::SeqCst);
                    let response = PrepareReplicaControlReaderResponse {
                        replica_control_transport_v1: false,
                    };
                    assert_eq!(prost::Message::encoded_len(&response), 0);
                    Ok(tonic::Response::new(response))
                })
            }
        }
        let service = Prepare(self.clone());
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::default();
            Ok(tonic::server::Grpc::new(codec)
                .unary(service, request)
                .await)
        })
    }
}

async fn serve_reader_only(
    service: ReaderOnly,
    tls: &TlsConfig,
) -> (
    String,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let address = common::node_bind_addr();
    let incoming = lib::transport_primitives::federated_mtls_incoming(
        address.parse().unwrap(),
        common::cluster_server_identity(tls),
    )
    .await
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    listener_ready(&address).await;
    (address, stop, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_durable_reader_reply_cannot_qualify_transport_on_the_same_node_channel() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let directory = tempfile::tempdir().unwrap();
    let registry = Arc::new(ZoneRaftRegistry::new(directory.path().to_path_buf(), 7));
    let node = registry
        .create_zone("root", &tokio::runtime::Handle::current())
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let service = ReaderOnly {
        node: node.clone(),
        calls: calls.clone(),
    };
    let (address, stop, task) = serve_reader_only(service, &node_tls(&ca, &key, 7)).await;
    let clients = pool(node_tls(&ca, &key, 2));
    let peer = NodeAddress::new(7, format!("http://{address}"));
    for attempt in 1..=2 {
        let mut client = clients.get_node(&peer).await.unwrap();
        client.prepare_replica_control_reader("root").await.unwrap();
        let error = client
            .prepare_replica_control_transport("root")
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::Rpc(ref reason)
            if reason == "peer did not acknowledge replica-control transport v1"));
        assert_eq!(calls.load(Ordering::SeqCst), attempt * 2);
        assert_eq!(clients.connection_count().await, 1);
    }
    assert!(node
        .with_state_machine(
            |state| nexus_raft::raft::StateMachine::replica_control_activation(state).unwrap()
        )
        .await
        .is_none());
    drop(clients);
    stop.send(()).unwrap();
    task.await.unwrap();
    registry.shutdown().released().await;
    drop(node);
    drop(registry);
    assert!(reopened(directory.path())
        .replica_control_reader_required()
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_member_preparation_refuses_an_old_member_even_when_the_quorum_is_current() {
    use super::replica_transport::RunningNode;
    use nexus_raft::{raft::ReplicaPreparationError, transport::PeerMap};

    let (ca, key) = generate_zone_ca("root").unwrap();
    let first = RunningNode::start(1, node_tls(&ca, &key, 1)).await;
    let directory = tempfile::tempdir().unwrap();
    let registry = Arc::new(ZoneRaftRegistry::new(directory.path().to_path_buf(), 7));
    let old_node = registry
        .create_zone("root", &tokio::runtime::Handle::current())
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let service = ReaderOnly {
        node: old_node.clone(),
        calls: calls.clone(),
    };
    let (address, stop, task) = serve_reader_only(service, &node_tls(&ca, &key, 7)).await;
    let mut leader = first.registry.get_node("root").unwrap();
    leader
        .propose_conf_change(raft::eraftpb::ConfChangeType::AddLearnerNode, 7, Vec::new())
        .await
        .unwrap();
    let mut routes = PeerMap::new(1);
    routes.observe(7, NodeAddress::new(7, format!("http://{address}")));
    let clients = pool(node_tls(&ca, &key, 1));
    leader.set_forward_ctx(
        clients.clone(),
        Arc::new(std::sync::RwLock::new(routes)),
        "root".into(),
    );
    let last = leader.last_index();
    // The sole voter already provides a current majority. The old learner must
    // still prevent a complete member observation from being returned.
    let error = leader.prepare_replica_control_members().await.unwrap_err();
    assert!(
        matches!(error, ReplicaPreparationError::Member { member: 7, error }
        if matches!(*error, TransportError::Rpc(ref reason)
            if reason == "peer did not acknowledge replica-control transport v1"))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(leader.last_index(), last);
    assert!(leader
        .with_state_machine(
            |state| nexus_raft::raft::StateMachine::replica_control_activation(state).unwrap()
        )
        .await
        .is_none());
    drop((leader, clients));
    first.stop().await;
    stop.send(()).unwrap();
    task.await.unwrap();
    registry.shutdown().released().await;
    drop((old_node, registry));
    assert!(reopened(directory.path())
        .replica_control_reader_required()
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_membership_refuses_old_node_and_prepares_new_voter_on_its_own_disk() {
    use super::replica_transport::RunningNode;
    use nexus_raft::transport::{call_join_zone_rpc, NodeAddress};
    let (ca, key) = generate_zone_ca("root").unwrap();
    let first = RunningNode::start(1, node_tls(&ca, &key, 1)).await;
    let second = RunningNode::start(2, node_tls(&ca, &key, 2)).await;
    let zone = "file-membership";
    let leader = first
        .registry
        .create_zone(zone, &tokio::runtime::Handle::current())
        .unwrap();
    leader.campaign().await.unwrap();
    let clients = pool(node_tls(&ca, &key, 2));
    let mut control = clients
        .get_node(&NodeAddress::new(1, format!("https://{}", first.address)))
        .await
        .unwrap();
    control.prepare_file_reader(zone).await.unwrap();
    let service = ReaderOnly {
        node: first.registry.get_node("root").unwrap(),
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let (old_address, stop, task) = serve_reader_only(service, &node_tls(&ca, &key, 7)).await;
    let leader_address = format!("https://{}", first.address);
    let before = leader.membership().await.unwrap();
    let first_refusal = leader.last_index() + 1;
    for as_learner in [true, false] {
        if !as_learner {
            // The zone can commit unrelated work while refusing a membership change.
            leader
                .propose(nexus_raft::raft::Command::Noop)
                .await
                .unwrap();
        }
        let refused = call_join_zone_rpc(
            &leader_address,
            zone,
            7,
            &old_address,
            as_learner,
            Some(node_tls(&ca, &key, 7)),
            3,
        )
        .await
        .unwrap();
        assert!(!refused.success && !refused.catching_up, "{refused:?}");
        assert!(refused.error.unwrap().contains("reader-only method table"));
        let roster = leader.membership().await.unwrap();
        assert_eq!(roster.voters, before.voters);
        assert_eq!(roster.learners, before.learners);
        let registered = leader
            .with_state_machine(nexus_raft::raft::StateMachine::member_addresses)
            .await
            .unwrap()
            .unwrap();
        assert!(registered.iter().all(|(member, _)| *member != 7));
    }
    let after_refusals = leader.last_index() + 1;
    stop.send(()).unwrap();
    task.await.unwrap();

    let learner = second
        .registry
        .join_zone(zone, true, &tokio::runtime::Handle::current())
        .unwrap();
    let tls = node_tls(&ca, &key, 2);
    let joined = call_join_zone_rpc(
        &leader_address,
        zone,
        2,
        &second.address,
        true,
        Some(tls.clone()),
        4,
    )
    .await
    .unwrap();
    assert!(joined.success, "{joined:?}");
    assert!(leader.membership().await.unwrap().is_learner(2));
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let response = call_join_zone_rpc(
                &leader_address,
                zone,
                2,
                &second.address,
                false,
                Some(tls.clone()),
                4,
            )
            .await
            .unwrap();
            if response.success {
                break;
            }
            assert!(response.catching_up, "{response:?}");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    assert!(leader.membership().await.unwrap().is_voter(2));
    drop((control, clients, learner, leader));
    let founder = first.stop().await;
    let follower = second.stop().await;
    for dir in [&founder, &follower] {
        let store =
            nexus_raft::raft::RaftStorage::open(dir.path().join(zone).join("raft")).unwrap();
        assert!(store.file_reader_required().unwrap());
        assert!(!store.replica_control_reader_required().unwrap());
    }
    let log = nexus_raft::raft::RaftStorage::open(founder.path().join(zone).join("raft")).unwrap();
    let entries = raft::Storage::entries(
        &log,
        first_refusal,
        after_refusals,
        None,
        raft::GetEntriesContext::empty(false),
    )
    .unwrap();
    assert!(!entries.is_empty(), "the unrelated proposal committed");
    for entry in entries {
        assert_eq!(
            entry.get_entry_type(),
            raft::eraftpb::EntryType::EntryNormal,
            "a refused join appended a configuration change at {}",
            entry.index
        );
    }
}
