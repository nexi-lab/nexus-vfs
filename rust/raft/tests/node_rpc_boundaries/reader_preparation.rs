//! Reader preparation crosses real mTLS and the original persistent Raft driver.
use super::*;
use nexus_raft::{
    raft::RaftStorage,
    transport::{
        proto::{GetClusterInfoRequest, PrepareReplicaControlReaderRequest},
        ClientConfig, NodeAddress, RaftClientPool, TransportError,
    },
};

pub(super) fn node_tls(ca: &[u8], key: &[u8], id: u64) -> TlsConfig {
    let (cert_pem, key_pem) = generate_node_cert(id, "root", ca, key, &[], None).unwrap();
    TlsConfig {
        ca_pem: ca.to_vec(),
        cert_pem,
        key_pem,
    }
}

pub(super) fn pool(tls: TlsConfig) -> RaftClientPool {
    RaftClientPool::with_config(ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(tls)),
        ..Default::default()
    })
}

/// The root zone's raft storage, reopened after its registry shut down —
/// which released it.
pub(super) fn reopened(directory: &std::path::Path) -> RaftStorage {
    RaftStorage::open(directory.join("root/raft")).expect("a shut-down zone releases its store")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reader_preparation_acknowledges_durable_original_full_node_store() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let server = PeerServer::start(node_tls(&ca, &key, 7)).await;
    let clients = pool(node_tls(&ca, &key, 2));
    let address = NodeAddress::new(7, server.endpoint.clone());
    let mut general = clients.get(&address).await.unwrap();
    let refusal = general
        .prepare_replica_control_reader("root")
        .await
        .unwrap_err();
    assert!(matches!(refusal, TransportError::Connection(ref text)
        if text == "storage reader preparation requires an exact cluster Node channel"));

    assert!(matches!(
        general.prepare_mount_reference_reader("root").await,
        Err(TransportError::Connection(_))
    ));
    let mut control = clients.get_node(&address).await.unwrap();
    assert_eq!(clients.connection_count().await, 2);
    let node = server.registry.get_node("root").unwrap();
    let last = node.last_index();
    for _ in 0..2 {
        control
            .prepare_replica_control_reader("root")
            .await
            .unwrap();
    }
    assert_eq!(
        node.last_index(),
        last,
        "preparation must not append a Raft command"
    );
    let identities = nexus_raft::replica_binding_store::RaftReplicaBindingStore::new(
        node.clone(),
        tokio::runtime::Handle::current(),
    );
    let error = identities
        .reserve_node(&contracts::node_identity::NodeIdentityRequest {
            operation_id: "reader-is-not-activation".into(),
            identity: contracts::node_identity::NodeIdentity {
                node_id: 99,
                subject_public_key_sha256: [9; 32],
            },
        })
        .unwrap_err();
    assert!(matches!(
        error,
        nexus_raft::replica_binding_store::ReplicaBindingError::Unsupported
    ));
    drop(identities);
    assert_eq!(node.last_index(), last);

    let error = control
        .prepare_replica_control_reader("absent")
        .await
        .unwrap_err();
    assert!(
        matches!(error, TransportError::Status(ref status) if status.code() == tonic::Code::NotFound)
    );
    assert!(server.registry.get_node("absent").is_none());
    assert!(!server._directory.path().join("absent").exists());
    use nexus_raft::transport::proto::{
        JoiningStorageMember, PrepareStorageReaderRequest, StorageReader,
    };
    let identity = node_tls(&ca, &key, 2);
    let address = server.endpoint.strip_prefix("http://").unwrap();
    let mut client = ZoneTransportServiceClient::new(
        connect(address, &ca, identity.cert_pem, identity.key_pem).await,
    );
    for (recipient, reader, code) in [
        (
            8,
            StorageReader::ManagedMountTargetV1 as i32,
            tonic::Code::FailedPrecondition,
        ),
        (7, i32::MAX, tonic::Code::InvalidArgument),
    ] {
        let error = client
            .prepare_storage_reader(PrepareStorageReaderRequest {
                zone_id: "absent".into(),
                reader,
                joining: Some(JoiningStorageMember {
                    member_id: recipient,
                    learner: true,
                }),
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), code);
        assert!(!server._directory.path().join("absent").exists());
    }
    drop(client);
    drop(node);
    drop(general);
    drop(control);
    clients.remove(7).await;
    assert_eq!(clients.connection_count().await, 0);
    drop(clients);
    let directory = server.shutdown_preserving_storage().await;
    let store = reopened(directory.path());
    assert!(store.replica_control_reader_required().unwrap());
    assert_eq!(store.last_index_impl().unwrap(), last);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reader_preparation_refuses_agent_replica_and_plaintext_without_durable_effects() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let server = PeerServer::start(node_tls(&ca, &key, 7)).await;
    let address = server.endpoint.strip_prefix("http://").unwrap();
    for (cert, client_key) in [
        generate_agent_cert("agent", &ca, &key).unwrap(),
        generate_user_replica_cert("replica", "alice", 2, 300, &ca, &key).unwrap(),
    ] {
        let mut client =
            ZoneTransportServiceClient::new(connect(address, &ca, cert, client_key).await);
        for zone in ["root", "absent"] {
            let error = client
                .prepare_replica_control_reader_v1(PrepareReplicaControlReaderRequest {
                    zone_id: zone.into(),
                })
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::PermissionDenied);
            for joining in [
                None,
                Some(nexus_raft::transport::proto::JoiningStorageMember {
                    member_id: 7,
                    learner: true,
                }),
            ] {
                let error = client
                    .prepare_storage_reader(
                        nexus_raft::transport::proto::PrepareStorageReaderRequest {
                            joining,
                            zone_id: zone.into(),
                            reader:
                                nexus_raft::transport::proto::StorageReader::ManagedMountTargetV1
                                    as i32,
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), tonic::Code::PermissionDenied);
            }
        }
        assert!(server.registry.get_node("absent").is_none());
    }
    let directory = server.shutdown_preserving_storage().await;
    assert!(!reopened(directory.path())
        .replica_control_reader_required()
        .unwrap());

    let plain_directory = tempfile::tempdir().unwrap();
    let registry = Arc::new(ZoneRaftRegistry::new(
        plain_directory.path().to_path_buf(),
        7,
    ));
    registry.allow_storage_upgrade();
    let root = registry
        .create_zone("root", &tokio::runtime::Handle::current())
        .unwrap();
    root.campaign().await.unwrap();
    let address = common::node_bind_addr();
    let server = RaftGrpcServer::new(
        registry.clone(),
        ServerConfig {
            bind_address: address.parse().unwrap(),
            ..Default::default()
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    listener_ready(&address).await;
    let endpoint = format!("http://{address}");
    let channel = Endpoint::from_shared(endpoint.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut ordinary = ZoneApiServiceClient::new(channel.clone());
    let observation = ordinary
        .get_cluster_info(GetClusterInfoRequest {
            zone_id: "root".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(observation.node_id, 7);
    assert!(observation.storage_readers.unwrap().prepared.is_empty());
    let mut raw = ZoneTransportServiceClient::new(channel);
    let error = raw
        .prepare_replica_control_reader_v1(PrepareReplicaControlReaderRequest {
            zone_id: "root".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    let plain_pool = RaftClientPool::new();
    let error = plain_pool
        .get_node(&NodeAddress::new(7, endpoint))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(error, TransportError::Connection(ref text) if text == "authenticated peer channels require TLS")
    );
    drop(raw);
    drop(ordinary);
    stop.send(()).unwrap();
    task.await.unwrap();
    registry.shutdown().released().await;
    drop(root);
    drop(registry);
    assert!(!reopened(plain_directory.path())
        .replica_control_reader_required()
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_pool_refuses_cached_replica_role_and_changed_node_identity() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let (cert_pem, key_pem) =
        generate_user_replica_cert("replica", "alice", 7, 300, &ca, &key).unwrap();
    let server = PeerServer::start(TlsConfig {
        ca_pem: ca.clone(),
        cert_pem,
        key_pem,
    })
    .await;
    let clients = pool(node_tls(&ca, &key, 2));
    let address = NodeAddress::new(7, server.endpoint.clone());
    let general = clients.get(&address).await.unwrap();
    let error = clients
        .get_node(&address)
        .await
        .err()
        .expect("a cached replica cannot become a Node");
    assert_peer_refusal(
        &error,
        PeerRefusal::Identity("server certificate must name a cluster Node"),
    );
    assert_eq!(clients.connection_count().await, 1);
    drop(general);
    clients.remove(7).await;
    server.shutdown().await;

    let correct = PeerServer::start(node_tls(&ca, &key, 7)).await;
    let wrong = PeerServer::start(node_tls(&ca, &key, 8)).await;
    drop(
        clients
            .get_node(&NodeAddress::new(7, correct.endpoint.clone()))
            .await
            .unwrap(),
    );
    let error = clients
        .get_node(&NodeAddress::new(7, wrong.endpoint.clone()))
        .await
        .err()
        .unwrap();
    assert_peer_refusal(
        &error,
        PeerRefusal::Identity("server certificate does not name the expected replication peer"),
    );
    drop(clients);
    correct.shutdown().await;
    wrong.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reader_preparation_acknowledges_original_witness_store_without_leadership() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let tls = node_tls(&ca, &key, 7);
    let directory = tempfile::tempdir().unwrap();
    let registry = Arc::new(WitnessZoneRegistry::new(
        directory.path().to_path_buf(),
        7,
        Some(tls.clone()),
    ));
    registry.allow_storage_upgrade();
    let node = registry
        .auto_join_zone("root", &tokio::runtime::Handle::current())
        .unwrap();
    assert!(!node.is_leader());
    let last = node.last_index();
    let address = common::node_bind_addr();
    let server = RaftWitnessServer::new(
        registry.clone(),
        ServerConfig {
            bind_address: address.parse().unwrap(),
            tls: Some(tls),
            ..Default::default()
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    listener_ready(&address).await;
    let clients = pool(node_tls(&ca, &key, 2));
    let mut client = clients
        .get_node(&NodeAddress::new(7, format!("http://{address}")))
        .await
        .unwrap();
    let refusal = client
        .prepare_mount_reference_reader("root")
        .await
        .unwrap_err();
    assert!(
        matches!(refusal, TransportError::Status(ref status) if status.code() == tonic::Code::FailedPrecondition && status.message().contains("full members")),
        "{refusal}"
    );
    client.prepare_replica_control_reader("root").await.unwrap();
    assert!(!node.is_leader());
    assert_eq!(node.last_index(), last);
    let error = client
        .prepare_replica_control_reader("absent")
        .await
        .unwrap_err();
    assert!(
        matches!(error, TransportError::Status(ref status) if status.code() == tonic::Code::NotFound)
    );
    assert!(registry.get_node("absent").is_none());
    assert!(!directory.path().join("absent").exists());
    drop(client);
    drop(clients);
    stop.send(()).unwrap();
    task.await.unwrap();
    registry.shutdown().released().await;
    drop(node);
    drop(registry);
    let store = reopened(directory.path());
    assert!(!store.mount_reference_reader_required().unwrap());
    assert!(store.replica_control_reader_required().unwrap());
    assert_eq!(store.last_index_impl().unwrap(), last);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_info_observes_the_requested_store_across_restart_and_replacement() {
    use nexus_raft::transport::proto::{PrepareStorageReaderRequest, StorageReader};

    async fn observe(
        client: &mut ZoneApiServiceClient<Channel>,
        zone: &str,
    ) -> Result<(u64, Vec<i32>), tonic::Status> {
        let info = client
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: zone.into(),
            })
            .await?
            .into_inner();
        Ok((
            info.node_id,
            info.storage_readers
                .expect("this node reports its own store")
                .prepared,
        ))
    }

    let (ca, key) = generate_zone_ca("root").unwrap();
    let identity = node_tls(&ca, &key, 7);
    let address = common::node_bind_addr();
    let dial = || {
        connect(
            &address,
            &ca,
            identity.cert_pem.clone(),
            identity.key_pem.clone(),
        )
    };
    let start = |directory| PeerServer::start_at(identity.clone(), directory, address.clone());
    let server = start(tempfile::tempdir().unwrap()).await;
    let mut info = ZoneApiServiceClient::new(dial().await);
    assert_eq!(observe(&mut info, "root").await.unwrap(), (7, vec![]));
    assert_eq!(
        observe(&mut info, "absent").await.unwrap_err().code(),
        tonic::Code::NotFound
    );
    assert!(!server._directory.path().join("absent").exists());

    server
        .registry
        .create_zone("other", &tokio::runtime::Handle::current())
        .unwrap();
    let mut control = ZoneTransportServiceClient::new(dial().await);
    // An in-flight request can still carry the reserved wire value after an upgrade.
    let reserved = PrepareStorageReaderRequest {
        zone_id: "other".into(),
        reader: 1,
        joining: None,
    };
    let old = control
        .prepare_storage_reader(reserved.clone())
        .await
        .unwrap_err();
    let local = control
        .prepare_local_storage_reader(reserved)
        .await
        .unwrap_err();
    assert_eq!(old.code(), tonic::Code::InvalidArgument);
    assert_eq!(local.code(), tonic::Code::InvalidArgument);
    let required = vec![
        StorageReader::ManagedMountTargetV1 as i32,
        StorageReader::MountReceipts as i32,
    ];
    for &requested in &required {
        let receipt = control
            .prepare_storage_reader(PrepareStorageReaderRequest {
                zone_id: "root".into(),
                reader: requested,
                joining: None,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(receipt.prepared, requested);
    }
    let root = server.registry.get_node("root").unwrap();
    assert!(root.wait_for_leader(Duration::from_secs(5)));
    let last = root.last_index();
    assert_eq!(
        observe(&mut info, "root").await.unwrap(),
        (7, required.clone())
    );
    assert_eq!(observe(&mut info, "other").await.unwrap(), (7, vec![]));
    assert_eq!(root.last_index(), last);
    drop((root, control, info));

    let directory = server.shutdown_preserving_storage().await;
    let restarted = start(directory).await;
    let mut info = ZoneApiServiceClient::new(dial().await);
    assert_eq!(observe(&mut info, "root").await.unwrap(), (7, required));
    drop(info);
    let original = restarted.shutdown_preserving_storage().await;

    let replacement = start(tempfile::tempdir().unwrap()).await;
    let mut info = ZoneApiServiceClient::new(dial().await);
    assert_eq!(observe(&mut info, "root").await.unwrap(), (7, vec![]));
    drop(info);
    replacement.shutdown().await;
    let other = RaftStorage::open(original.path().join("other/raft")).unwrap();
    assert_eq!(other.initial_state_impl().unwrap().conf_state.voters, [7]);
    assert!(!other.mount_reference_reader_required().unwrap());
    assert!(reopened(original.path())
        .mount_reference_reader_required()
        .unwrap());
}
