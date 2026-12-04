//! A released learner participates in the original zone, then upgrades in place.

mod common;

use std::time::Duration;

use common::{free_port, Daemon};
use nexus_raft::raft::{RaftError, RaftStorage, StateMachine};
use nexus_raft::transport::{
    call_join_zone_rpc, generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
    ClientConfig, NodeAddress, RaftApiClient, RaftClientPool, TransportError,
};
use nexus_raft::zone_manager::TlsFiles;
use nexus_raft::ZoneManager;

const ZONE: &str = "rolling-files";
const KEY: &str = "/original";
const TIMEOUT: Duration = Duration::from_secs(45);

async fn client(address: &str, config: &ClientConfig) -> RaftApiClient {
    RaftApiClient::connect(address, config.clone())
        .await
        .unwrap()
        .with_zone_id(ZONE.into())
}

async fn await_local_marker(reader: &mut RaftApiClient, marker: &str) {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let result = reader
                .get_metadata(KEY, ZONE, false)
                .await
                .ok()
                .filter(|response| response.success)
                .and_then(|response| response.result)
                .and_then(|envelope| envelope.result);
            if matches!(result, Some(raft_query_response::Result::GetMetadataResult(row))
                if row.metadata.as_ref().is_some_and(|metadata| metadata.content_id == marker))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("learner did not apply {marker}"));
}

async fn write_marker(writer: &mut RaftApiClient, marker: &str) {
    let result = writer
        .put_metadata(FileMetadata {
            path: KEY.into(),
            zone_id: ZONE.into(),
            content_id: marker.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(result.success, "{result:?}");
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_learner_must_upgrade_before_file_format_publication() {
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let root = tempfile::tempdir().unwrap();
    let data = |name| root.path().join(name);
    let leader_dir = data("leader");
    let follower_dir = data("learner");
    let identity = data("learner-identity");
    let (ca, key) = generate_zone_ca("root").unwrap();
    common::write_tls_bundle(&leader_dir, 41, &ca, &key, "");
    common::write_tls_bundle(&follower_dir, 42, &ca, &key, "");
    let tls_dir = leader_dir.join("tls");
    let leader_addr = format!("127.0.0.1:{}", free_port());
    let peer_addr = format!("127.0.0.1:{}", free_port());
    let leader_url = format!("https://{leader_addr}");
    let peer_url = format!("https://{peer_addr}");
    let leader = ZoneManager::with_node_id(
        "leader",
        41,
        leader_dir.to_str().unwrap(),
        vec![],
        &leader_addr,
        Some(TlsFiles {
            cert_path: tls_dir.join("node.pem"),
            key_path: tls_dir.join("node-key.pem"),
            ca_path: tls_dir.join("ca.pem"),
            ca_key_path: None,
            join_token_hash: None,
        }),
        Some(leader_url.clone()),
        None,
    )
    .unwrap();
    let group = leader.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(TIMEOUT));
    let node = group.consensus_node();
    let rt = leader.runtime_handle();
    let config = ClientConfig {
        tls: leader.registry().shared_tls(),
        ..Default::default()
    };
    let peer_tls = follower_dir.join("tls");
    let member = nexus_raft::transport::TlsConfig {
        cert_pem: std::fs::read(peer_tls.join("node.pem")).unwrap(),
        key_pem: std::fs::read(peer_tls.join("node-key.pem")).unwrap(),
        ca_pem: ca,
    };
    let spawn = |binary| {
        Daemon::spawn_binary(
            binary,
            &["--bind-addr", &peer_addr],
            &[
                ("NEXUS_DATA_DIR", follower_dir.to_str().unwrap()),
                ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
                ("NEXUS_ADVERTISE_ADDR", &peer_addr),
                ("NEXUS_CLUSTER_INIT", "personal"),
                ("RUST_LOG", common::LOG_FILTER),
            ],
        )
    };
    let mut old = spawn(&previous);
    rt.block_on(async {
        old.wait_for_log("VFS data plane ready", TIMEOUT)
            .await
            .unwrap();
        let join = call_join_zone_rpc(&leader_url, ZONE, 42, &peer_addr, true, Some(member), 8)
            .await
            .unwrap();
        assert!(join.success, "{join:?}");
        let roster = node.membership().await.unwrap();
        assert!(roster.is_voter(41) && roster.is_learner(42));
        let mut writer = client(&leader_url, &config).await;
        let mut reader = client(&peer_url, &config).await;
        write_marker(&mut writer, "before-upgrade").await;
        await_local_marker(&mut reader, "before-upgrade").await;
        let peers = RaftClientPool::with_config(config.clone());
        let mut peer = peers
            .get_node(&NodeAddress::new(42, peer_url.clone()))
            .await
            .unwrap();
        assert!(matches!(peer.prepare_file_reader(ZONE).await,
            Err(TransportError::Status(status)) if status.code() == tonic::Code::Unimplemented));
        let error = node.enable_file_format().await.unwrap_err();
        assert!(
            matches!(error, RaftError::ProposalRejected(ref why) if why.contains("member 42")),
            "{error}"
        );
        assert!(!node
            .read_linearizable(|state| state.file_format_enabled())
            .await
            .unwrap()
            .unwrap());
        write_marker(&mut writer, "after-refusal").await;
        await_local_marker(&mut reader, "after-refusal").await;
    });
    drop(old);
    let mut current = spawn(common::bin());
    rt.block_on(async {
        current
            .wait_for_log("VFS data plane ready", TIMEOUT)
            .await
            .unwrap();
        let mut reader = client(&peer_url, &config).await;
        await_local_marker(&mut reader, "after-refusal").await;
        let mut writer = client(&leader_url, &config).await;
        write_marker(&mut writer, "restarted").await;
        await_local_marker(&mut reader, "restarted").await;
        let info = reader.get_cluster_info().await.unwrap();
        assert_eq!((info.node_id, info.leader_id), (42, 41));
        let roster = info.config.unwrap();
        assert!(roster.learners.iter().any(|node| node.id == 42));
        node.enable_file_format().await.unwrap();
        assert!(node
            .read_linearizable(|state| state.file_format_enabled())
            .await
            .unwrap()
            .unwrap());
        write_marker(&mut writer, "after-activation").await;
        await_local_marker(&mut reader, "after-activation").await;
    });
    drop(current);
    let store = RaftStorage::open(follower_dir.join(ZONE).join("raft")).unwrap();
    assert!(store.file_reader_required().unwrap());
    assert!(store
        .initial_state_impl()
        .unwrap()
        .conf_state
        .learners
        .contains(&42));
    leader.shutdown();
}
