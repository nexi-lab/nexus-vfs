//! Exercise file-format activation across an in-place upgrade of a live member.

mod common;
#[path = "common/raft_member.rs"]
mod raft_member;

use std::time::Duration;

use common::free_port;
use nexus_raft::raft::{RaftError, RaftStorage, StateMachine};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
    ClientConfig, NodeAddress, RaftApiClient, RaftClientPool, TransportError,
};
use nexus_raft::zone_manager::TlsFiles;
use nexus_raft::ZoneManager;
use raft_member::Member;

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
    .unwrap_or_else(|_| panic!("replica did not apply {marker}"));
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
    upgrade_member(false);
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_voter_must_upgrade_before_file_format_publication() {
    upgrade_member(true);
}

fn upgrade_member(voter: bool) {
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let root = tempfile::tempdir().unwrap();
    let leader_dir = root.path().join("leader");
    let (ca, key) = generate_zone_ca("root").unwrap();
    common::write_tls_bundle(&leader_dir, 41, &ca, &key, "");
    // Preparation visits replica IDs in order. The current follower prepares
    // its disk before the released voter refuses the new wire method.
    let rolling = Member::new(root.path(), 43, &ca, &key);
    let third = voter.then(|| Member::new(root.path(), 42, &ca, &key));
    let tls_dir = leader_dir.join("tls");
    let leader_addr = format!("127.0.0.1:{}", free_port());
    let leader_url = format!("https://{leader_addr}");
    let peer_url = rolling.endpoint();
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
    rt.block_on(async {
        let mut extra = if let Some(third) = &third {
            let daemon = third.start(common::bin(), "personal", TIMEOUT).await;
            third.join(&leader_url, ZONE, true, TIMEOUT).await;
            third.join(&leader_url, ZONE, false, TIMEOUT).await;
            Some(daemon)
        } else {
            None
        };
        let old = rolling.start(&previous, "personal", TIMEOUT).await;
        rolling.join(&leader_url, ZONE, true, TIMEOUT).await;
        if voter {
            rolling.join(&leader_url, ZONE, false, TIMEOUT).await;
        }
        let roster = node.membership().await.unwrap();
        assert!(roster.is_voter(41));
        assert_eq!(roster.is_learner(rolling.id), !voter);
        assert_eq!(roster.is_voter(rolling.id), voter);
        assert_eq!(roster.is_voter(42), voter);
        let mut writer = client(&leader_url, &config).await;
        let mut reader = client(&peer_url, &config).await;
        write_marker(&mut writer, "before-upgrade").await;
        await_local_marker(&mut reader, "before-upgrade").await;
        let peers = RaftClientPool::with_config(config.clone());
        let mut peer = peers
            .get_node(&NodeAddress::new(rolling.id, peer_url.clone()))
            .await
            .unwrap();
        assert!(matches!(peer.prepare_file_reader(ZONE).await,
            Err(TransportError::Status(status)) if status.code() == tonic::Code::Unimplemented));
        let error = node.enable_file_format().await.unwrap_err();
        assert!(
            matches!(error, RaftError::ProposalRejected(ref why) if why.contains(&format!("member {}", rolling.id))),
            "{error}"
        );
        assert!(!node
            .read_linearizable(|state| state.file_format_enabled())
            .await
            .unwrap()
            .unwrap());
        write_marker(&mut writer, "after-refusal").await;
        await_local_marker(&mut reader, "after-refusal").await;
        let mut expected = "after-refusal";
        if let Some(third) = &third {
            drop(extra.take());
            let disk = RaftStorage::open(third.data.join(ZONE).join("raft")).unwrap();
            assert!(disk.file_reader_required().unwrap());
            drop(disk);
            // Only the original voter and the current leader can acknowledge this entry.
            write_marker(&mut writer, "old-voter-majority").await;
            await_local_marker(&mut reader, "old-voter-majority").await;
            extra = Some(third.start(common::bin(), "personal", TIMEOUT).await);
            let mut recovered = client(&third.endpoint(), &config).await;
            await_local_marker(&mut recovered, "old-voter-majority").await;
        }
        drop(old);
        if let Some(third) = &third {
            expected = "current-voter-majority";
            write_marker(&mut writer, expected).await;
            let mut remaining = client(&third.endpoint(), &config).await;
            await_local_marker(&mut remaining, expected).await;
        }
        let current = rolling.start(common::bin(), "personal", TIMEOUT).await;
        let mut reader = client(&peer_url, &config).await;
        await_local_marker(&mut reader, expected).await;
        write_marker(&mut writer, "restarted").await;
        await_local_marker(&mut reader, "restarted").await;
        let info = reader.get_cluster_info().await.unwrap();
        assert_eq!((info.node_id, info.leader_id), (rolling.id, 41));
        let roster = info.config.unwrap();
        assert_eq!(roster.learners.iter().any(|node| node.id == rolling.id), !voter);
        assert_eq!(roster.voters.iter().any(|node| node.id == rolling.id), voter);
        node.enable_file_format().await.unwrap();
        assert!(node
            .read_linearizable(|state| state.file_format_enabled())
            .await
            .unwrap()
            .unwrap());
        write_marker(&mut writer, "after-activation").await;
        await_local_marker(&mut reader, "after-activation").await;
        drop((current, extra));
    });
    let store = RaftStorage::open(rolling.data.join(ZONE).join("raft")).unwrap();
    assert!(store.file_reader_required().unwrap());
    let roster = store.initial_state_impl().unwrap().conf_state;
    assert_eq!(roster.learners.contains(&rolling.id), !voter);
    assert_eq!(roster.voters.contains(&rolling.id), voter);
    leader.shutdown();
}
