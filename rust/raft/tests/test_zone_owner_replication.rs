//! Ownership survives a zone's native replication and restart, including when
//! its home and linked session are exposed through separate subtree mounts.
//! Local-root boot also exercises signed replica identity and Node-only control.
//! Cold blob retention, runtime handoff and daemon discovery have separate tests.
#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "test_zone_owner_replication/replica_join_flow.rs"]
mod replica_join_flow;

use kernel::meta_store::{ConditionalMetadataResult, FileMetadata, MetaStore};
use nexus_raft::distributed_coordinator::bootstrap_or_join_zone;
use nexus_raft::transport::proto::{
    zone_api_service_client::ZoneApiServiceClient,
    zone_transport_service_client::ZoneTransportServiceClient, GetClusterInfoRequest,
    StepMessageRequest,
};
use nexus_raft::transport::NodeAddress;
use nexus_raft::zone_meta_store::ZoneMetaStore;
use nexus_raft::ZoneManager;
use std::sync::Arc;
use std::time::Duration;

const AGENT_ZONE: &str = "agent-alice-data";
const OTHER_ZONE: &str = "agent-bob-data";
const HOME: &str = "/agents/alice";
const SESSION: &str = "/sessions/sid-a";
const LINK: &str = "/agents/alice/sessions/sid-a";
const STREAM: &str = "__wal_stream__/sessions/sid-a/transcript.jsonl/";
const ROOT_PRIVATE: &str = "/__managed_content_v1__/private-root";

#[test]
fn prepared_local_root_reserves_and_releases_its_original_socket() {
    use lib::transport_primitives::{SharedTlsConfig, TlsConfig};
    use nexus_raft::transport::{generate_user_replica_cert, generate_zone_ca};

    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_replica_cert("runtime", "alice", 31, 300, &ca, &ca_key).unwrap();
    let identity = SharedTlsConfig::new(Some(TlsConfig {
        ca_pem: ca,
        cert_pem: cert,
        key_pem: key,
    }));
    let address = common::node_bind_addr();
    let prepare = || {
        ZoneManager::prepare_local_root_shared(
            "runtime",
            31,
            Vec::new(),
            &address,
            identity.clone(),
            Some(address.clone()),
        )
        .unwrap()
        .allowing_storage_upgrade(true)
    };
    let prepared = prepare();
    assert!(!data.exists());
    assert!(
        std::net::TcpListener::bind(&address).is_err(),
        "prepared listener lost its socket"
    );
    drop(prepared);
    let released =
        std::net::TcpListener::bind(&address).expect("dropping preparation releases socket");
    drop(released);
    let prepared = prepare();
    let manager = prepared.open(data.to_str().unwrap(), None).unwrap();
    assert!(data.join(".node_id").is_file());
    assert!(
        std::net::TcpListener::bind(&address).is_err(),
        "opening lost its reserved socket"
    );
    manager.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_root_uses_the_owners_shared_credentials_on_retained_connections() {
    use lib::transport_primitives::{
        create_peer_channel, ClientConfig, SharedTlsConfig, TlsConfig, TlsPolicy,
    };
    use nexus_raft::transport::{generate_node_cert, generate_user_replica_cert, generate_zone_ca};

    let directory = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_replica_cert("runtime", "alice", 31, 300, &ca, &ca_key).unwrap();
    let material = TlsConfig {
        ca_pem: ca.clone(),
        cert_pem: cert,
        key_pem: key,
    };
    let source = SharedTlsConfig::new(Some(material.clone()));
    let address = common::node_bind_addr();
    let manager = ZoneManager::with_local_root_shared(
        "owner-runtime",
        31,
        directory.path().to_str().unwrap(),
        Vec::new(),
        &address,
        source.clone(),
        Some(format!("https://{address}")),
        None,
    )
    .unwrap();
    manager.allow_storage_upgrade();
    found(&manager, "root").await;
    let root_id = manager.cluster_status("root").node_id;

    let (node_cert, node_key) = generate_node_cert(19, "root", &ca, &ca_key, &[], None).unwrap();
    let client_config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca,
            cert_pem: node_cert,
            key_pem: node_key,
        }),
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if tokio::net::TcpStream::connect(&address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("shared local-root listener must bind");
    let endpoint = format!("https://{address}");
    let channel = create_peer_channel(&endpoint, &client_config, 31.try_into().unwrap())
        .await
        .unwrap();
    let mut api = ZoneApiServiceClient::new(channel);
    let query = || GetClusterInfoRequest {
        zone_id: "root".into(),
    };
    assert_eq!(
        api.get_cluster_info(query())
            .await
            .unwrap()
            .into_inner()
            .node_id,
        root_id
    );

    let original = source.snapshot();
    source.replace(TlsPolicy::Rejected("replica binding withdrawn"));
    let refusal = api.get_cluster_info(query()).await.unwrap_err();
    assert_eq!(refusal.code(), tonic::Code::Unavailable);
    assert_eq!(refusal.message(), "replica binding withdrawn");
    assert_eq!(manager.node_tls().unwrap_err(), "replica binding withdrawn");
    assert!(!manager.registry().shared_tls().is_current(&original));
    assert_eq!(
        manager.get_zone("root").unwrap().consensus_node().voters(),
        vec![root_id]
    );

    source.replace(TlsPolicy::Configured(material));
    assert!(manager
        .registry()
        .shared_tls()
        .is_current(&source.snapshot()));
    assert!(!manager.registry().shared_tls().is_current(&original));
    assert_eq!(
        api.get_cluster_info(query())
            .await
            .unwrap()
            .into_inner()
            .node_id,
        root_id
    );
    let fresh = create_peer_channel(&endpoint, &client_config, 31.try_into().unwrap())
        .await
        .unwrap();
    assert_eq!(
        ZoneApiServiceClient::new(fresh)
            .get_cluster_info(query())
            .await
            .unwrap()
            .into_inner()
            .node_id,
        root_id
    );
    tokio::task::spawn_blocking(move || manager.shutdown())
        .await
        .unwrap();
}

#[test]
fn shared_local_root_refuses_unavailable_or_wrong_identity_before_storage() {
    use lib::transport_primitives::{SharedTlsConfig, TlsConfig, TlsPolicy};
    use nexus_raft::transport::{generate_user_replica_cert, generate_zone_ca};

    let directory = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_replica_cert("runtime", "alice", 32, 300, &ca, &ca_key).unwrap();
    let wrong_identity = SharedTlsConfig::new(Some(TlsConfig {
        ca_pem: ca,
        cert_pem: cert,
        key_pem: key,
    }));
    let withdrawn = SharedTlsConfig::default();
    withdrawn.replace(TlsPolicy::Rejected("replica binding withdrawn"));
    for (name, source) in [("wrong-identity", wrong_identity), ("withdrawn", withdrawn)] {
        let data = directory.path().join(name);
        let result = ZoneManager::with_local_root_shared(
            "owner-runtime",
            31,
            data.to_str().unwrap(),
            Vec::new(),
            "127.0.0.1:0",
            source,
            None,
            None,
        );
        assert!(matches!(
            result,
            Err(nexus_raft::raft::RaftError::Config(_))
        ));
        assert!(
            !data.exists(),
            "{name} opened storage before credential validation"
        );
    }
}

fn dated_replica(
    material: &lib::transport_primitives::TlsConfig,
    ca_key: &[u8],
    future: bool,
) -> lib::transport_primitives::TlsConfig {
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    let der =
        lib::transport_primitives::first_certificate_der(&material.cert_pem, "fixture").unwrap();
    let (_, certificate) = X509Certificate::from_der(&der).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = certificate
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|name| match name {
            GeneralName::DNSName(name) => rcgen::SanType::DnsName((*name).try_into().unwrap()),
            GeneralName::URI(name) => rcgen::SanType::URI((*name).try_into().unwrap()),
            _ => panic!("unexpected replica fixture SAN"),
        })
        .collect();
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let year = if future { 2100 } else { 2000 };
    params.not_before = rcgen::date_time_ymd(year, 1, 1);
    params.not_after = params.not_before + time::Duration::seconds(120);
    let issuer = rcgen::Issuer::from_ca_cert_pem(
        std::str::from_utf8(&material.ca_pem).unwrap(),
        rcgen::KeyPair::from_pem(std::str::from_utf8(ca_key).unwrap()).unwrap(),
    )
    .unwrap();
    let key = rcgen::KeyPair::from_pem(std::str::from_utf8(&material.key_pem).unwrap()).unwrap();
    lib::transport_primitives::TlsConfig {
        cert_pem: params.signed_by(&key, &issuer).unwrap().pem().into_bytes(),
        ..material.clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_replica_boot_keeps_local_data_and_waits_for_shared_renewal() {
    use lib::transport_primitives::{
        create_peer_channel, ClientConfig, SharedTlsConfig, TlsConfig, TlsPolicy,
    };
    use nexus_raft::transport::{generate_node_cert, generate_user_replica_cert, generate_zone_ca};

    let directory = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert_pem, key_pem) =
        generate_user_replica_cert("runtime", "alice", 31, 300, &ca, &ca_key).unwrap();
    let material = TlsConfig {
        cert_pem,
        key_pem,
        ca_pem: ca.clone(),
    };
    let source = SharedTlsConfig::new(Some(dated_replica(&material, &ca_key, false)));
    let address = common::node_bind_addr();
    let manager = ZoneManager::with_local_root_shared(
        "owner-runtime",
        31,
        directory.path().to_str().unwrap(),
        Vec::new(),
        &address,
        source.clone(),
        None,
        None,
    )
    .expect("expired signed replica must prepare while awaiting renewal");
    manager.allow_storage_upgrade();
    found(&manager, "root").await;
    let root_id = manager.cluster_status("root").node_id;
    let retained = Arc::clone(&manager);
    tokio::task::spawn_blocking(move || {
        store(&retained, "root", "/")
            .put("/private", metadata("/private", 0, "root", "alice"))
            .unwrap();
    })
    .await
    .unwrap();
    let (node_cert, node_key) = generate_node_cert(19, "root", &ca, &ca_key, &[], None).unwrap();
    let config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca,
            cert_pem: node_cert,
            key_pem: node_key,
        }),
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let endpoint = format!("https://{address}");
    assert!(manager.node_tls().is_err());
    assert!(
        create_peer_channel(&endpoint, &config, 31.try_into().unwrap())
            .await
            .is_err(),
        "expired replica must not accept a TLS connection"
    );
    source.replace(TlsPolicy::Configured(material));
    let channel = create_peer_channel(&endpoint, &config, 31.try_into().unwrap())
        .await
        .expect("same listener must accept an authorized renewal");
    let info = ZoneApiServiceClient::new(channel)
        .get_cluster_info(GetClusterInfoRequest {
            zone_id: "root".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.node_id, root_id);
    let retained = Arc::clone(&manager);
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            store(&retained, "root", "/")
                .get("/private")
                .unwrap()
                .unwrap()
                .owner_id
                .as_deref(),
            Some("alice")
        );
    })
    .await
    .unwrap();
    tokio::task::spawn_blocking(move || manager.shutdown())
        .await
        .unwrap();
}

#[test]
fn local_root_prepares_key_validity_and_socket_before_storage() {
    use lib::transport_primitives::{SharedTlsConfig, TlsConfig};
    use nexus_raft::transport::{generate_user_replica_cert, generate_zone_ca};

    let directory = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert_pem, key_pem) =
        generate_user_replica_cert("runtime", "alice", 31, 300, &ca, &ca_key).unwrap();
    let material = TlsConfig {
        cert_pem,
        key_pem,
        ca_pem: ca,
    };
    let mut wrong_key = material.clone();
    wrong_key.key_pem = rcgen::KeyPair::generate()
        .unwrap()
        .serialize_pem()
        .into_bytes();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = occupied.local_addr().unwrap().to_string();
    for (name, tls, bind) in [
        ("wrong-key", wrong_key, "127.0.0.1:0"),
        (
            "future",
            dated_replica(&material, &ca_key, true),
            "127.0.0.1:0",
        ),
        ("taken-port", material, address.as_str()),
    ] {
        let data = directory.path().join(name);
        let result = ZoneManager::with_local_root_shared(
            "owner-runtime",
            31,
            data.to_str().unwrap(),
            Vec::new(),
            bind,
            SharedTlsConfig::new(Some(tls)),
            None,
            None,
        );
        if name == "taken-port" {
            assert!(matches!(result,
                Err(nexus_raft::raft::RaftError::ListenerAddressInUse(ref actual)) if actual == bind));
        } else {
            assert!(matches!(
                result,
                Err(nexus_raft::raft::RaftError::Config(_))
            ));
        }
        assert!(!data.exists(), "{name} opened storage before preparation");
    }
}

fn tls_files(
    directory: &std::path::Path,
    ca: &[u8],
    cert: &[u8],
    key: &[u8],
) -> nexus_raft::zone_manager::TlsFiles {
    let files = nexus_raft::zone_manager::TlsFiles {
        cert_path: directory.join("peer.pem"),
        key_path: directory.join("peer-key.pem"),
        ca_path: directory.join("ca.pem"),
        ca_key_path: None,
        join_token_hash: None,
    };
    std::fs::write(&files.cert_path, cert).unwrap();
    lib::transport_primitives::write_secret(&files.key_path, key).unwrap();
    std::fs::write(&files.ca_path, ca).unwrap();
    files
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_root_replica_tls_boot_and_restart_preserve_root_and_control_authority() {
    use lib::transport_primitives::{create_peer_channel, ClientConfig, TlsConfig};
    use nexus_raft::transport::{
        generate_node_cert, generate_user_replica_cert, generate_zone_ca,
        proto::PrepareReplicaControlReaderRequest,
    };
    use protobuf::Message as _;

    lib::transport_primitives::ensure_crypto_provider();
    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_replica_cert("runtime", "alice", 31, 300, &ca, &ca_key).unwrap();
    let files = tls_files(directory.path(), &ca, &cert, &key);
    let (node_cert, node_key) = generate_node_cert(19, "root", &ca, &ca_key, &[], None).unwrap();
    let node_client = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca.clone(),
            cert_pem: node_cert,
            key_pem: node_key,
        }),
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let replica_client = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca,
            cert_pem: cert,
            key_pem: key,
        }),
        ..node_client.clone()
    };
    let mut original_root = None;
    let mut stopped_manager = None;
    for round in 0..2 {
        let address = common::node_bind_addr();
        let manager = ZoneManager::with_local_root(
            "owner-runtime",
            31,
            data.to_str().unwrap(),
            Vec::new(),
            &address,
            Some(files.clone()),
            Some(format!("https://{address}")),
            None,
        )
        .expect("current matching replica must boot the local-root profile");
        manager.allow_storage_upgrade();
        drop(stopped_manager.take());
        found(&manager, "root").await;
        let root_id = manager.cluster_status("root").node_id;
        match original_root {
            None => original_root = Some(root_id),
            Some(original) => assert_eq!(root_id, original),
        }
        assert_eq!(
            manager.get_zone("root").unwrap().consensus_node().voters(),
            vec![root_id]
        );
        let retained = Arc::clone(&manager);
        tokio::task::spawn_blocking(move || {
            let root = store(&retained, "root", "/");
            if round == 0 {
                root.put("/private", metadata("/private", 0, "root", "alice"))
                    .unwrap();
            }
            assert_eq!(
                root.get("/private").unwrap().unwrap().owner_id.as_deref(),
                Some("alice")
            );
        })
        .await
        .unwrap();

        let endpoint = format!("https://{address}");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if tokio::net::TcpStream::connect(&address).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("local-root TLS listener must bind");
        let channel = create_peer_channel(&endpoint, &node_client, 31.try_into().unwrap())
            .await
            .expect("actual TLS must authenticate the replica server");
        let mut node_api = ZoneApiServiceClient::new(channel.clone());
        let mut node_transport = ZoneTransportServiceClient::new(channel);
        let info = node_api
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: "root".into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(info.node_id, root_id);
        let mut heartbeat = raft::eraftpb::Message {
            from: 19,
            to: 31,
            term: 1,
            ..Default::default()
        };
        heartbeat.set_msg_type(raft::eraftpb::MessageType::MsgHeartbeat);
        let unadmitted = node_transport
            .step_message(StepMessageRequest {
                zone_id: AGENT_ZONE.into(),
                sender_address: "https://127.0.0.1:2126".into(),
                message: heartbeat.write_to_bytes().unwrap(),
            })
            .await
            .unwrap_err();
        assert_eq!(unadmitted.code(), tonic::Code::NotFound);
        let channel = create_peer_channel(&endpoint, &replica_client, 31.try_into().unwrap())
            .await
            .expect("replica mTLS must connect before control refusal");
        let mut replica_api = ZoneApiServiceClient::new(channel.clone());
        let mut replica_transport = ZoneTransportServiceClient::new(channel);
        let probe = |zone: &str| nexus_raft::transport::proto::GetLogCodecsRequest {
            zone_id: zone.into(),
        };
        let denied = replica_transport
            .get_log_codecs(probe("root"))
            .await
            .unwrap_err();
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        let denied = replica_transport
            .get_log_codecs(probe(AGENT_ZONE))
            .await
            .unwrap_err();
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        let supported = node_transport
            .get_log_codecs(probe("root"))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(supported.node_id, root_id);
        assert!(supported
            .readers
            .contains(&(nexus_raft::transport::proto::StorageReader::MetadataPresence as i32)));

        let refusal = replica_api
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: "root".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
        let control = replica_transport
            .prepare_replica_control_reader_v1(PrepareReplicaControlReaderRequest {
                zone_id: "root".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(control.code(), tonic::Code::PermissionDenied);
        assert!(!manager.hosts_zone(AGENT_ZONE));
        assert!(!data.join(AGENT_ZONE).exists());
        let stopped = Arc::clone(&manager);
        tokio::task::spawn_blocking(move || manager.shutdown())
            .await
            .unwrap();
        assert!(stopped.get_zone("root").is_none());
        assert!(stopped
            .registry()
            .create_zone("after-shutdown", &tokio::runtime::Handle::current())
            .is_err());
        assert!(!data.join("after-shutdown").exists());
        // Retain the old runtime owner through the next actual constructor.
        // The completed shutdown itself must release the database handles.
        stopped_manager = Some(stopped);
    }
}

#[test]
fn local_root_tls_refuses_invalid_peer_before_storage_and_preserves_node_only_boot() {
    use nexus_raft::transport::{
        generate_user_replica_cert, generate_user_runtime_cert, generate_zone_ca,
    };
    let directory = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (foreign, foreign_key) = generate_zone_ca("root").unwrap();
    for (name, (cert, key), local_root) in [
        (
            "wrong-id",
            generate_user_replica_cert("runtime", "alice", 32, 300, &ca, &ca_key).unwrap(),
            true,
        ),
        (
            "ordinary-owner",
            generate_user_runtime_cert("runtime", "alice", 300, &ca, &ca_key).unwrap(),
            true,
        ),
        (
            "foreign-issuer",
            generate_user_replica_cert("runtime", "alice", 31, 300, &foreign, &foreign_key)
                .unwrap(),
            true,
        ),
        (
            "node-only",
            generate_user_replica_cert("runtime", "alice", 31, 300, &ca, &ca_key).unwrap(),
            false,
        ),
    ] {
        let tls_dir = directory.path().join(name);
        std::fs::create_dir(&tls_dir).unwrap();
        let files = tls_files(&tls_dir, &ca, &cert, &key);
        let data = tls_dir.join("data");
        let constructor = if local_root {
            ZoneManager::with_local_root
        } else {
            ZoneManager::with_node_id
        };
        let result = constructor(
            "owner-runtime",
            31,
            data.to_str().unwrap(),
            Vec::new(),
            "127.0.0.1:0",
            Some(files),
            None,
            None,
        );
        assert!(
            matches!(result, Err(nexus_raft::raft::RaftError::Config(_))),
            "{name} must refuse before runtime or storage"
        );
        assert!(!data.exists(), "{name} created storage before refusing");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_traffic_cannot_admit_an_unknown_zone_on_a_local_root_runtime() {
    use protobuf::Message as _;

    let directory = tempfile::tempdir().unwrap();
    let address = common::node_bind_addr();
    let manager = node(31, directory.path(), &address).unwrap();
    found(&manager, "root").await;
    let root_id = manager.cluster_status("root").node_id;
    let mut client = peer_client(&address).await;
    let mut heartbeat = raft::eraftpb::Message {
        from: 32,
        to: 31,
        term: 1,
        ..Default::default()
    };
    heartbeat.set_msg_type(raft::eraftpb::MessageType::MsgHeartbeat);
    let result = client
        .step_message(StepMessageRequest {
            zone_id: "unadmitted-zone".into(),
            sender_address: "http://127.0.0.1:2126".into(),
            message: heartbeat.write_to_bytes().unwrap(),
        })
        .await
        .unwrap_err();
    assert_eq!(result.code(), tonic::Code::NotFound);
    assert!(!manager.hosts_zone("unadmitted-zone"));
    assert!(!directory.path().join("unadmitted-zone").exists());
    assert_eq!(
        manager.get_zone("root").unwrap().consensus_node().voters(),
        vec![root_id]
    );
    manager.shutdown();
}

fn node(id: u64, dir: &std::path::Path, addr: &str) -> nexus_raft::raft::Result<Arc<ZoneManager>> {
    node_with_peers(id, dir, addr, Vec::new())
}

async fn peer_client(address: &str) -> ZoneTransportServiceClient<tonic::transport::Channel> {
    ZoneTransportServiceClient::new(peer_channel(address).await)
}

async fn peer_channel(address: &str) -> tonic::transport::Channel {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(channel) =
                tonic::transport::Endpoint::from_shared(format!("http://{address}"))
                    .unwrap()
                    .connect()
                    .await
            {
                break channel;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("local data-zone listener starts")
}

fn node_with_peers(
    id: u64,
    dir: &std::path::Path,
    addr: &str,
    peers: Vec<String>,
) -> nexus_raft::raft::Result<Arc<ZoneManager>> {
    ZoneManager::with_local_root(
        "agent-data-zone-probe",
        id,
        dir.to_str().unwrap(),
        peers,
        addr,
        None,
        Some(format!("http://{addr}")),
        None,
    )
    .inspect(|manager| manager.allow_storage_upgrade())
}

async fn found(manager: &Arc<ZoneManager>, zone: &str) {
    let zone = manager.create_zone_async(zone).await.unwrap();
    ready(zone.consensus_node()).await;
}

async fn ready(node: nexus_raft::raft::ZoneConsensus<nexus_raft::raft::FullStateMachine>) {
    node.campaign().await.unwrap();
    // Campaign acknowledges the request. A reopened node can still be replaying
    // its committed membership; only an elected leader can accept new writes.
    let observer = node.clone();
    assert!(
        tokio::task::spawn_blocking(move || observer.wait_for_leader(Duration::from_secs(5)))
            .await
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(5), node.read_linearizable(|_| ()))
        .await
        .unwrap()
        .unwrap();
}

fn store(manager: &ZoneManager, zone: &str, prefix: &str) -> ZoneMetaStore {
    let handle = manager.get_zone(zone).expect("resident zone");
    ZoneMetaStore::new_with_subtree(
        handle.consensus_node(),
        handle.runtime_handle(),
        prefix.into(),
        prefix.into(),
    )
}

fn metadata(path: &str, kind: u8, zone: &str, owner: &str) -> FileMetadata {
    FileMetadata {
        path: path.into(),
        zone_id: Some(zone.into()),
        owner_id: Some(owner.into()),
        entry_type: kind,
        ..Default::default()
    }
}

fn check_agent_state(manager: &ZoneManager, root_id: u64) {
    assert_eq!(
        manager
            .get_zone(AGENT_ZONE)
            .unwrap()
            .consensus_node()
            .voters(),
        vec![31]
    );
    let home = store(manager, AGENT_ZONE, HOME);
    let sessions = store(manager, AGENT_ZONE, SESSION);
    let link = home.get(LINK).unwrap().unwrap();
    assert_eq!(
        home.get(HOME).unwrap().unwrap().owner_id.as_deref(),
        Some("user-alice")
    );
    assert_eq!(link.path, LINK);
    assert_eq!(link.owner_id.as_deref(), Some("user-alice"));
    assert_eq!(link.entry_type, 6);
    assert_eq!(link.link_target.as_deref(), Some(SESSION));
    assert!(home
        .list(HOME)
        .unwrap()
        .iter()
        .all(|m| m.path.starts_with(HOME)));
    let session = sessions.get(SESSION).unwrap().unwrap();
    assert_eq!(session.path, SESSION);
    assert_eq!(session.owner_id.as_deref(), Some("user-alice"));
    assert_eq!(sessions.stream_tail(STREAM).unwrap(), 3);
    assert_eq!(sessions.stream_floor(STREAM).unwrap(), 2);
    assert_eq!(
        sessions.get_stream_entry(&format!("{STREAM}2")).unwrap(),
        Some(b"third-frame".to_vec()),
    );
    let segments = sessions.list_stream_segments(STREAM).unwrap();
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].base, 0);
    assert_eq!(segments[0].end, 2);
    assert_eq!(segments[0].content_id, "synthetic-cold-blob");
    assert_eq!(manager.list_zones().len(), 2);
    assert!(!manager.hosts_zone(OTHER_ZONE));
    let root = store(manager, "root", "/");
    assert_eq!(
        manager.get_zone("root").unwrap().consensus_node().voters(),
        vec![root_id]
    );
    assert_eq!(
        root.as_conditional_metadata()
            .unwrap()
            .read_versioned(ROOT_PRIVATE)
            .unwrap()
            .unwrap()
            .metadata
            .owner_id
            .as_deref(),
        Some("user-target")
    );
    let mounts = root.list("/").unwrap();
    for path in [HOME, SESSION] {
        let mount = mounts.iter().find(|m| m.path == path).unwrap();
        assert_eq!(mount.target_zone_id.as_deref(), Some(AGENT_ZONE));
        assert_eq!(mount.target_subtree.as_deref(), Some(path));
    }
    assert!(!mounts.iter().any(|m| m.path.contains("bob")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selected_zone_join_preserves_disjoint_paths_owner_link_and_wal_tables() {
    let source_dir = tempfile::tempdir().unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let source_addr = common::node_bind_addr();
    let target_addr = common::node_bind_addr();
    let source = node(31, source_dir.path(), &source_addr).unwrap();
    let target = node(32, target_dir.path(), &target_addr).unwrap();
    for zone in ["root", AGENT_ZONE, OTHER_ZONE] {
        found(&source, zone).await;
    }
    found(&target, "root").await;
    let target_root_id = target.cluster_status("root").node_id;
    for (manager, owner) in [(&source, "user-source"), (&target, "user-target")] {
        let root = store(manager, "root", "/");
        assert!(matches!(
            root.as_conditional_metadata()
                .unwrap()
                .replace_if_version(ROOT_PRIVATE, metadata(ROOT_PRIVATE, 0, "root", owner), None,)
                .unwrap(),
            ConditionalMetadataResult::Committed { .. }
        ));
        assert!(manager.join_zone("root", true).is_err());
    }
    assert!(store(&source, AGENT_ZONE, HOME)
        .as_conditional_metadata()
        .is_none());

    seed_selected_zone(&source, &source_addr).await;

    let joining = Arc::clone(&target);
    let target_endpoint = target_addr.clone();
    tokio::task::spawn_blocking(move || {
        bootstrap_or_join_zone(
            &joining,
            AGENT_ZONE,
            32,
            &target_endpoint,
            &[NodeAddress::parse(&format!("31@{source_addr}"), false).unwrap()],
            false,
            Some(3),
            true,
        )
        .unwrap();
    })
    .await
    .unwrap();
    for path in [HOME, SESSION] {
        target
            .mount_subtree_async("root", path, AGENT_ZONE, path, false)
            .await
            .unwrap();
    }
    check_agent_state(&target, target_root_id);

    // Local reads on the learner must remain complete when the sole voter stops.
    // This deliberately makes no claim about writes while that voter is offline.
    tokio::task::spawn_blocking(move || source.shutdown())
        .await
        .unwrap();
    check_agent_state(&target, target_root_id);
    tokio::task::spawn_blocking(move || target.shutdown())
        .await
        .unwrap();

    // shutdown signals the transport tasks; their storage handles are released
    // asynchronously. Only retry that specific lock condition, with a bound.
    let restart_addr = common::node_bind_addr();
    let restarted = restart_node(32, target_dir.path(), &restart_addr, Vec::new()).await;
    check_agent_state(&restarted, target_root_id);
    tokio::task::spawn_blocking(move || restarted.shutdown())
        .await
        .unwrap();
}

async fn seed_selected_zone(source: &Arc<ZoneManager>, source_addr: &str) {
    {
        let home = store(source, AGENT_ZONE, HOME);
        let sessions = store(source, AGENT_ZONE, SESSION);
        home.put(HOME, metadata(HOME, 1, AGENT_ZONE, "user-alice"))
            .unwrap();
        let mut link = metadata(LINK, 6, AGENT_ZONE, "user-alice");
        link.link_target = Some(SESSION.into());
        home.put(LINK, link).unwrap();
        sessions
            .put(SESSION, metadata(SESSION, 1, AGENT_ZONE, "user-alice"))
            .unwrap();
        for frame in [b"first-frame".as_slice(), b"second-frame", b"third-frame"] {
            sessions.append_stream_entry(STREAM, frame).unwrap();
        }
        // This models only the persisted cold-segment index, never a retained blob.
        sessions
            .seal_stream_segment(STREAM, 0, 2, "synthetic-cold-blob", source_addr, 23)
            .unwrap();
        let other = store(source, OTHER_ZONE, "/agents/bob");
        other
            .put(
                "/agents/bob",
                metadata("/agents/bob", 1, OTHER_ZONE, "user-bob"),
            )
            .unwrap();
    }
    for path in [HOME, SESSION] {
        source
            .mount_subtree_async("root", path, AGENT_ZONE, path, true)
            .await
            .unwrap();
    }
    source
        .mount_subtree_async("root", "/agents/bob", OTHER_ZONE, "/agents/bob", true)
        .await
        .unwrap();
}

async fn restart_node(
    id: u64,
    directory: &std::path::Path,
    address: &str,
    peers: Vec<String>,
) -> Arc<ZoneManager> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match node_with_peers(id, directory, address, peers.clone()) {
                Ok(manager) => break manager,
                Err(nexus_raft::raft::RaftError::DataDirLocked(_)) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => panic!("restart local-root runtime: {error}"),
            }
        }
    })
    .await
    .expect("local-root runtime released its data directory")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replica_adoption_preserves_local_root_identity_and_writes_across_restart() {
    let directory = tempfile::tempdir().unwrap();
    let initial = ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
    initial.allow_storage_upgrade();
    let local_id = initial.node_id();
    let replica_id = if local_id == 41 { 42 } else { 41 };
    found(&initial, "root").await;
    let identity_path = directory.path().join(".node_id");
    let identity_bytes = std::fs::read(&identity_path).unwrap();
    let root = store(&initial, "root", "/");
    assert!(matches!(
        root.as_conditional_metadata()
            .unwrap()
            .replace_if_version(
                ROOT_PRIVATE,
                metadata(ROOT_PRIVATE, 0, "root", "user-alice"),
                None,
            )
            .unwrap(),
        ConditionalMetadataResult::Committed { .. }
    ));
    let original_commit = initial.cluster_status("root").commit_index;
    drop(root);
    tokio::task::spawn_blocking(move || initial.shutdown())
        .await
        .unwrap();

    for round in 0..2 {
        let address = common::node_bind_addr();
        let manager = restart_node(
            replica_id,
            directory.path(),
            &address,
            vec![format!("{replica_id}@{address}")],
        )
        .await;
        let root_node = manager.get_zone("root").unwrap().consensus_node();
        ready(root_node.clone()).await;
        let root_status = manager.cluster_status("root");
        assert_eq!(manager.node_id(), replica_id);
        assert_eq!(root_status.node_id, local_id);
        assert_eq!(root_node.voters(), vec![local_id]);
        assert!(root_status.commit_index >= original_commit);
        assert!(manager.zone_peers("root").is_empty());
        assert_eq!(std::fs::read(&identity_path).unwrap(), identity_bytes);
        let root = store(&manager, "root", "/");
        assert_eq!(
            root.as_conditional_metadata()
                .unwrap()
                .read_versioned(ROOT_PRIVATE)
                .unwrap()
                .unwrap()
                .metadata
                .owner_id
                .as_deref(),
            Some("user-alice")
        );
        let path = format!("{ROOT_PRIVATE}-{round}");
        assert!(matches!(
            root.as_conditional_metadata()
                .unwrap()
                .replace_if_version(&path, metadata(&path, 0, "root", "user-alice"), None,)
                .unwrap(),
            ConditionalMetadataResult::Committed { .. }
        ));
        if round == 0 {
            found(&manager, AGENT_ZONE).await;
        }
        let data = manager.get_zone(AGENT_ZONE).unwrap().consensus_node();
        assert_eq!(data.id(), replica_id);
        assert_eq!(data.voters(), vec![replica_id]);
        assert_eq!(manager.cluster_status(AGENT_ZONE).node_id, replica_id);
        let mut client = ZoneApiServiceClient::new(peer_channel(&address).await);
        for (zone, expected) in [("root", local_id), (AGENT_ZONE, replica_id)] {
            let info = client
                .get_cluster_info(GetClusterInfoRequest {
                    zone_id: zone.into(),
                })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(info.node_id, expected);
            assert_eq!(info.config.unwrap().voters[0].id, expected);
        }
        drop(client);
        drop(data);
        drop(root);
        drop(root_node);
        tokio::task::spawn_blocking(move || manager.shutdown())
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_replica_removal_preserves_the_existing_route_map() {
    let directory = tempfile::tempdir().unwrap();
    let address = common::node_bind_addr();
    let manager = node(41, directory.path(), &address).unwrap();
    found(&manager, AGENT_ZONE).await;
    let registry = manager.registry();
    registry
        .get_node(AGENT_ZONE)
        .unwrap()
        .propose_conf_change(
            raft::eraftpb::ConfChangeType::AddLearnerNode,
            42,
            Vec::new(),
        )
        .await
        .unwrap();
    let endpoint = "http://127.0.0.1:2526";
    assert!(registry.learn_peer_address(AGENT_ZONE, 42, endpoint));
    assert_eq!(
        registry.get_peers(AGENT_ZONE).unwrap()[&42].endpoint,
        endpoint
    );
    let blocker = directory.path().join(AGENT_ZONE).join(".removed");
    std::fs::create_dir(&blocker).unwrap();
    let removal = registry.remove_zone(AGENT_ZONE).await;
    std::fs::remove_dir(&blocker).unwrap();
    assert!(removal.is_err());
    assert_eq!(
        registry.get_peers(AGENT_ZONE).unwrap()[&42].endpoint,
        endpoint
    );
    assert_eq!(registry.get_node(AGENT_ZONE).unwrap().id(), 41);
    assert!(manager.hosts_zone(AGENT_ZONE));
    tokio::task::spawn_blocking(move || manager.shutdown())
        .await
        .unwrap();
}
