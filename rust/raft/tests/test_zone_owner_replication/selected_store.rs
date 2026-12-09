//! The owner selects the disk and the controller observes it through the signed peer.
use super::*;
use nexus_raft::transport::proto::{
    JoiningStorageMember, PrepareStorageReaderRequest, StorageReader,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selected_owner_store_reports_its_reader_before_membership_and_after_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let founder_dir = tempfile::tempdir().unwrap();
    let home = founder_dir.path().join("founder");
    let founder_id = nexus_raft::raft::prepare_empty_node(&home, None).unwrap();
    let founder_address = common::node_bind_addr();
    let (ca, signing_key) = generate_zone_ca("root").unwrap();
    let (cert_pem, key_pem) =
        generate_node_cert(founder_id, "root", &ca, &signing_key, &[], None).unwrap();
    let controller = TlsConfig {
        ca_pem: ca.clone(),
        cert_pem,
        key_pem,
    };
    let (cert_pem, key_pem) =
        generate_user_replica_cert("runtime", "alice", 32, 300, &ca, &signing_key).unwrap();
    let owner = TlsConfig {
        ca_pem: ca,
        cert_pem,
        key_pem,
    };
    let founder = start(founder_id, &home, &founder_address, &controller).unwrap();
    let source = Arc::clone(&founder);
    let original = tokio::task::spawn_blocking(move || source.found_federation_zone(AGENT_ZONE))
        .await
        .unwrap()
        .unwrap();
    ready(original.consensus_node()).await;
    let marker = metadata("/before-join", 0, AGENT_ZONE, "user-alice");
    store(&founder, AGENT_ZONE, "/")
        .put("/before-join", marker.clone())
        .unwrap();
    let seeds = vec![format!("{founder_id}@{founder_address}")];
    let reader = StorageReader::ManagedMountTargetV1 as i32;
    let request = PrepareStorageReaderRequest {
        zone_id: AGENT_ZONE.into(),
        reader,
        joining: Some(JoiningStorageMember {
            member_id: 32,
            learner: true,
        }),
    };
    for cold_reopen in [false, true] {
        let address = common::node_bind_addr();
        let replica =
            start_with_peers(32, directory.path(), &address, &owner, seeds.clone()).unwrap();
        found(&replica, contracts::ROOT_ZONE_ID).await;
        let channel = signed_channel(&address, 32, &controller).await;
        let mut status = ZoneApiServiceClient::new(channel.clone());
        let mut transport = ZoneTransportServiceClient::new(channel);
        let info = || GetClusterInfoRequest {
            zone_id: AGENT_ZONE.into(),
        };
        if !cold_reopen {
            assert_eq!(
                status.get_cluster_info(info()).await.unwrap_err().code(),
                tonic::Code::NotFound
            );
            assert_eq!(
                transport
                    .prepare_local_storage_reader(request.clone())
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::NotFound
            );
            assert!(!replica.hosts_zone(AGENT_ZONE));
            let local = Arc::clone(&replica);
            tokio::task::spawn_blocking(move || local.join_zone(AGENT_ZONE, true))
                .await
                .unwrap()
                .unwrap();
        }
        let before = status.get_cluster_info(info()).await.unwrap().into_inner();
        assert_eq!(before.node_id, 32);
        let prepared = before.storage_readers.unwrap().prepared;
        if cold_reopen {
            assert_eq!(prepared, [reader]);
        } else {
            assert!(prepared.is_empty());
        }
        let group = replica.get_zone(AGENT_ZONE).unwrap();
        let last = group.last_log_index();
        let reply = transport
            .prepare_local_storage_reader(request.clone())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(reply.prepared, reader);
        let after = status.get_cluster_info(info()).await.unwrap().into_inner();
        assert_eq!(after.storage_readers.unwrap().prepared, [reader]);
        let config = after.config.unwrap();
        assert!(config.voters.is_empty() && config.learners.is_empty());
        assert_eq!(group.last_log_index(), last);
        assert!(!replica.hosts_zone(OTHER_ZONE));
        assert!(!replica.hosts_zone(contracts::CONTROL_ZONE_ID));
        if cold_reopen {
            let mut coordinator = api(&founder_address, founder_id, &controller).await;
            let join = JoinZoneRequest {
                zone_id: AGENT_ZONE.into(),
                node_id: 32,
                node_address: address.clone(),
                as_learner: true,
            };
            for _ in 0..2 {
                let reply = coordinator
                    .join_zone(join.clone())
                    .await
                    .unwrap()
                    .into_inner();
                assert!(reply.success, "reopened learner: {reply:?}");
                let roster = reply.config.unwrap();
                assert_eq!(
                    roster.voters.iter().map(|v| v.id).collect::<Vec<_>>(),
                    [founder_id]
                );
                assert_eq!(
                    roster.learners.iter().map(|v| v.id).collect::<Vec<_>>(),
                    [32]
                );
            }
            let owner = Arc::clone(&replica);
            tokio::task::spawn_blocking(move || {
                use kernel::kernel::vfs_proto::{ZoneJoinRequest, ZoneMutationHeader};
                let backend =
                    nexus_raft::zone_runtime::ZoneRuntimeBackend::for_local_root(owner).unwrap();
                let receipt = backend
                    .zone_join(&ZoneJoinRequest {
                        zone_id: AGENT_ZONE.into(),
                        learner: true,
                        mutation: Some(ZoneMutationHeader {
                            operation_id: "reopened-owner".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(receipt.outcome, "JOINED");
            })
            .await
            .unwrap();
            let replicated = store(&replica, AGENT_ZONE, "/")
                .get("/before-join")
                .unwrap()
                .unwrap();
            assert_eq!(replicated.owner_id, marker.owner_id);
            assert_eq!(replicated.path, marker.path);
        }
        drop((transport, status, group));
        tokio::task::spawn_blocking(move || replica.shutdown())
            .await
            .unwrap();
    }
    drop(original);
    tokio::task::spawn_blocking(move || founder.shutdown())
        .await
        .unwrap();
}
