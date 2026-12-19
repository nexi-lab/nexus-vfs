//! The target voter confirms a transfer with the private root that actually queued it.
use super::*;
use nexus_raft::raft::mount_parent::{Intent, Selection, Status};
use nexus_raft::transport::proto::{queued_mount_transfer, QueuedMountTransfer};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_private_roots_keep_separate_grants_after_owner_renewal() {
    let directory = tempfile::tempdir().unwrap();
    let host = directory.path().join("founder");
    let voter = nexus_raft::raft::prepare_empty_node(&host, None).unwrap();
    let address = common::node_bind_addr();
    let seeds = vec![format!("{voter}@{address}")];
    let (ca, signer) = generate_zone_ca("root").unwrap();
    let (cert_pem, key_pem) = generate_node_cert(voter, "root", &ca, &signer, &[], None).unwrap();
    let controller = TlsConfig {
        ca_pem: ca.clone(),
        cert_pem,
        key_pem,
    };
    let source = start(voter, &host, &address, &controller).unwrap();
    let manager = Arc::clone(&source);
    let group = tokio::task::spawn_blocking(move || manager.found_federation_zone(AGENT_ZONE))
        .await
        .unwrap()
        .unwrap();
    ready(group.consensus_node()).await;
    let target = group.ensure_mount_parent().await.unwrap().id;
    let template = directory.path().join("template");
    let manager = start(voter, &template, &common::node_bind_addr(), &controller).unwrap();
    found(&manager, contracts::ROOT_ZONE_ID).await;
    let root = manager.get_zone(contracts::ROOT_ZONE_ID).unwrap();
    let parent = root.ensure_mount_parent().await.unwrap();
    let selection = Selection {
        target,
        zone: AGENT_ZONE.into(),
        subtree: "/".into(),
        publication: None,
    };
    let original = root
        .accept_parent_mount(
            parent.id,
            "mount-shared".into(),
            Intent::Mount {
                path: "/shared".into(),
                selection,
            },
        )
        .await
        .unwrap();
    assert_eq!(original.status, Status::Pending);
    let generation = original.generation.expect("queued reservation");
    drop(root);
    tokio::task::spawn_blocking(move || manager.shutdown())
        .await
        .unwrap();
    let links = || {
        source
            .get_links_count_linearizable(AGENT_ZONE)
            .unwrap()
            .unwrap_or_default()
    };
    let original_links = links();
    let mut cluster = api(&address, voter, &controller).await;
    let mut owners = Vec::new();
    for (name, id) in [("alice", 32), ("bob", 33)] {
        let volume = directory.path().join(name);
        copy_stopped_volume(&template, &volume);
        let endpoint = common::node_bind_addr();
        let (cert_pem, key_pem) =
            generate_user_replica_cert("runtime", name, id, 300, &ca, &signer).unwrap();
        let identity = TlsConfig {
            ca_pem: ca.clone(),
            cert_pem,
            key_pem,
        };
        let manager = start_with_peers(id, &volume, &endpoint, &identity, seeds.clone()).unwrap();
        found(&manager, contracts::ROOT_ZONE_ID).await;
        let root = manager.get_zone(contracts::ROOT_ZONE_ID).unwrap();
        assert_eq!(root.ensure_mount_parent().await.unwrap(), parent);
        let me = Arc::clone(&manager);
        tokio::task::spawn_blocking(move || me.join_zone(AGENT_ZONE, true))
            .await
            .unwrap()
            .unwrap();
        let admitted = cluster
            .join_zone(JoinZoneRequest {
                zone_id: AGENT_ZONE.into(),
                node_id: id,
                node_address: endpoint.clone(),
                as_learner: true,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(admitted.success, "{admitted:?}");
        let node = manager.get_zone(AGENT_ZONE).unwrap().consensus_node();
        tokio::time::timeout(Duration::from_secs(10), async {
            while node.leader_id() != Some(voter)
                || !node.membership().await.unwrap().learners.contains(&id)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("owner applies its target membership");
        let peer =
            ZoneTransportServiceClient::new(signed_channel(&endpoint, id, &controller).await);
        owners.push((manager, root, peer, endpoint));
    }
    let work = QueuedMountTransfer {
        journal_operation_id: None,
        parent_zone: parent.zone.clone(),
        target_zone: AGENT_ZONE.into(),
        parent_id: parent.id.into(),
        target_id: target.into(),
        sequence: 1,
        generation,
        effect: Some(queued_mount_transfer::Effect::Grant(Vec::new())),
    };
    for selected in 0..owners.len() {
        for (index, (_, _, client, _)) in owners.iter_mut().enumerate() {
            let reply = client
                .confirm_queued_mount(work.clone())
                .await
                .unwrap()
                .into_inner();
            assert_eq!(reply.confirmed, index >= selected);
        }
        assert_eq!(links(), original_links + selected as i64);
        let (manager, root, _, _) = &owners[selected];
        let local = manager.get_zone(AGENT_ZONE).unwrap();
        let outcome = root
            .settle_next_mount(target, &local)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome.status, Status::Mounted);
    }
    assert_eq!(links(), original_links + 2);
    let (manager, root, client, endpoint) = owners.remove(0);
    let release = Intent::Unmount {
        path: "/shared".into(),
    };
    assert_eq!(
        root.accept_parent_mount(parent.id, "release-alice".into(), release.clone())
            .await
            .unwrap()
            .status,
        Status::Pending
    );
    let old_leaf = manager.node_tls().unwrap().unwrap();
    let mut voter_client =
        ZoneTransportServiceClient::new(signed_channel(&address, voter, &old_leaf).await);
    // The target commits the release. The parent stops before consuming its reply.
    let release_work = QueuedMountTransfer {
        sequence: 2,
        effect: Some(queued_mount_transfer::Effect::Release(true)),
        ..work
    };
    assert!(
        voter_client
            .apply_private_root_mount(release_work)
            .await
            .unwrap()
            .into_inner()
            .confirmed
    );
    assert_eq!(links(), original_links + 1);
    drop(voter_client);
    drop(client);
    drop(root);
    tokio::task::spawn_blocking(move || manager.shutdown())
        .await
        .unwrap();
    let (cert_pem, key_pem) =
        generate_user_replica_cert("runtime", "alice", 32, 300, &ca, &signer).unwrap();
    let renewal = TlsConfig {
        ca_pem: ca.clone(),
        cert_pem,
        key_pem,
    };
    let manager = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match start_with_peers(
                32,
                &directory.path().join("alice"),
                &endpoint,
                &renewal,
                seeds.clone(),
            ) {
                Ok(manager) => break manager,
                Err(
                    nexus_raft::raft::RaftError::DataDirLocked(_)
                    | nexus_raft::raft::RaftError::ListenerAddressInUse(_),
                ) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(error) => panic!("cold owner reopen: {error}"),
            }
        }
    })
    .await
    .unwrap();
    found(&manager, contracts::ROOT_ZONE_ID).await;
    let root = manager.get_zone(contracts::ROOT_ZONE_ID).unwrap();
    let local = manager.get_zone(AGENT_ZONE).unwrap();
    let local_node = local.consensus_node();
    tokio::time::timeout(Duration::from_secs(10), async {
        while local_node.leader_id() != Some(voter) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(root.ensure_mount_parent().await.unwrap(), parent);
    assert_eq!(
        root.accept_parent_mount(parent.id, "release-alice".into(), release)
            .await
            .unwrap()
            .status,
        Status::Pending
    );
    assert_eq!(
        root.settle_next_mount(target, &local)
            .await
            .unwrap()
            .unwrap()
            .status,
        Status::Unmounted
    );
    assert_eq!(links(), original_links + 1);
    assert_eq!(
        store(&manager, contracts::ROOT_ZONE_ID, "/")
            .get("/shared")
            .unwrap()
            .unwrap()
            .entry_type,
        kernel::abc::meta_store::DT_DIR
    );
    assert_eq!(
        store(&owners[0].0, contracts::ROOT_ZONE_ID, "/")
            .get("/shared")
            .unwrap()
            .unwrap()
            .entry_type,
        kernel::abc::meta_store::DT_MOUNT
    );
    drop(local_node);
    drop(local);
    drop(root);
    tokio::task::spawn_blocking(move || manager.shutdown())
        .await
        .unwrap();
    drop(group);
    drop(cluster);
    tokio::task::spawn_blocking(move || {
        for (manager, root, client, _) in owners {
            drop(client);
            drop(root);
            manager.shutdown();
        }
        source.shutdown();
    })
    .await
    .unwrap();
}

fn copy_stopped_volume(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_stopped_volume(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}
