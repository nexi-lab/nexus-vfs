//! Exercise the operation journal and the addressed zone across a binary rollback.
use super::*;
use nexus_raft::transport::proto::nexus::{core::FileMetadata, raft::raft_query_response};

async fn committed_metadata(group: &mut RaftApiClient, zone: &str, path: &str) -> FileMetadata {
    let reply = group.get_metadata(path, zone, true).await.unwrap();
    assert!(reply.success, "read {zone}:{path}: {reply:?}");
    let Some(raft_query_response::Result::GetMetadataResult(row)) = reply.result.unwrap().result
    else {
        panic!("missing metadata reply for {zone}:{path}");
    };
    row.metadata
        .unwrap_or_else(|| panic!("missing {zone}:{path}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn released_root_replays_a_fresh_receipt_without_creating_another_zone() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    let mut saved = None;
    for (stage, binary) in [released.as_str(), common::bin(), released.as_str()]
        .into_iter()
        .enumerate()
    {
        let mut daemon = Daemon::spawn_binary(binary, &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        if stage == 0 {
            let created = operator
                .zone_create("existing-zone", "original-create", "")
                .await
                .unwrap();
            assert_eq!(created.outcome, "CREATED");
            continue;
        }
        let mut receipt = operator
            .zone_create("existing-zone", "fresh-on-upgrade", "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "ALREADY_PRESENT");
        assert_eq!(receipt.replayed, stage == 2);
        receipt.replayed = false;
        if let Some(original) = &saved {
            assert_eq!(&receipt, original);
        } else {
            saved = Some(receipt);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_released_leader_refuses_the_new_create_only_proposal_and_keeps_the_inode() {
    use nexus_raft::raft::Command;
    use nexus_raft::transport::proto::{
        zone_api_service_client::ZoneApiServiceClient, ProposeRequest,
    };
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    let mut daemon = Daemon::spawn_binary(&released, &args, &env);
    daemon
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
    assert_eq!(
        operator.zone_create(ZONE, OP, "").await.unwrap().outcome,
        "CREATED"
    );
    let endpoint = format!("http://{address}");
    let mut group = RaftApiClient::connect(&endpoint, ClientConfig::default())
        .await
        .unwrap()
        .with_zone_id(ZONE.into());
    tokio::time::timeout(BUDGET, async {
        while !group.get_cluster_info().await.unwrap().is_leader {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let original = FileMetadata {
        path: "/kept".into(),
        zone_id: ZONE.into(),
        content_id: "original".into(),
        ..Default::default()
    };
    assert!(group.put_metadata(original.clone()).await.unwrap().success);
    let mut rpc = ZoneApiServiceClient::connect(endpoint).await.unwrap();
    let create = Command::CreateMetadata {
        key: original.path.clone(),
        value: b"replacement".to_vec(),
    };
    let response = rpc
        .propose(ProposeRequest {
            raw_command: bincode::serialize(&create).unwrap(),
            zone_id: ZONE.into(),
            forwarded: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!response.success);
    assert_eq!(
        committed_metadata(&mut group, ZONE, "/kept").await,
        original
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn unmounted_flat_zones_serve_acknowledged_writes_after_rollback() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    let mut history = std::collections::BTreeMap::new();
    let zones = [("prior-zone", "prior-create"), ("new-zone", "new-create")];

    for (stage, binary, zones) in [
        ("installed", released.as_str(), &zones[..1]),
        ("upgraded", common::bin(), &zones[..]),
        ("rolled-back", released.as_str(), &zones[..]),
        ("reopened", common::bin(), &zones[..]),
    ] {
        let mut daemon = Daemon::spawn_binary(binary, &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        for &(zone, operation) in zones {
            let mut receipt = operator.zone_create(zone, operation, "").await.unwrap();
            let prior = history.get(zone);
            assert_eq!(receipt.outcome, "CREATED");
            assert_eq!(receipt.replayed, prior.is_some());
            receipt.replayed = false;
            if let Some((original, _)) = prior {
                assert_eq!(&receipt, original);
            }

            let mut group =
                RaftApiClient::connect(&format!("http://{address}"), ClientConfig::default())
                    .await
                    .unwrap()
                    .with_zone_id(zone.into());
            tokio::time::timeout(BUDGET, async {
                while !group
                    .get_cluster_info()
                    .await
                    .unwrap_or_else(|e| panic!("{stage}: open {zone}: {e}"))
                    .is_leader
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the reopened group elects its sole voter");

            if let Some((_, expected)) = prior {
                let row = committed_metadata(&mut group, zone, "/marker").await;
                assert_eq!(
                    (row.zone_id.as_str(), row.content_id.as_str()),
                    (zone, *expected)
                );
            }
            let write = group
                .put_metadata(FileMetadata {
                    path: "/marker".into(),
                    zone_id: zone.into(),
                    content_id: stage.into(),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(write.success, "{stage}: write {zone}: {write:?}");
            history.insert(zone, (receipt, stage));
        }
        drop(operator);
        daemon.stop().await;
    }
    let (ok, out, err) = common::cli(
        &env,
        &["doctor", "--data-dir", data.to_str().unwrap(), "--mounts"],
    );
    assert!(ok, "{out} {err}");
    let images: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
    let image = |zone| images.iter().find(|row| row["zone"] == zone).unwrap();
    assert_eq!(
        image("prior-zone").get("volume"),
        Some(&serde_json::Value::Null)
    );
    let new = &image("new-zone")["volume"];
    let id = uuid::Uuid::parse_str(new["id"].as_str().unwrap()).unwrap();
    assert_eq!(new["retired"], false);
    assert!(history["new-zone"]
        .0
        .evidence
        .contains(&format!("physical volume {id}")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_new_mount_preserves_an_existing_flat_alias_to_the_same_file() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let data = scratch.path().join("data");
    let identity = scratch.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    const OLD: &str = "/original/ledger";
    const NEW: &str = "/gateway/new/ledger";
    let original = b"file written by the released daemon";
    let updated = b"new version written through the second alias";
    let (saved_mounts, original_row) = {
        let mut daemon = Daemon::spawn_binary(&released, &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        let mut saved_mounts = Vec::new();
        for (id, path) in [("parent-zone", "/gateway"), ("target-zone", "/original")] {
            operator
                .zone_create(id, &format!("create-{id}"), "")
                .await
                .unwrap();
            let receipt = operator
                .zone_mount("root", path, id, &format!("mount-{id}"), "")
                .await
                .unwrap();
            assert_eq!(receipt.outcome, "MOUNTED");
            assert!(!receipt.replayed);
            saved_mounts.push((id, path, receipt));
        }
        let mut root =
            RaftApiClient::connect(&format!("http://{address}"), ClientConfig::default())
                .await
                .unwrap()
                .with_zone_id("root".into());
        let mut original_row = committed_metadata(&mut root, "root", "/original").await;
        original_row.created_at = "2020-04-11T01:02:03Z".into();
        let put = root.put_metadata(original_row.clone()).await.unwrap();
        assert!(put.success, "{put:?}");
        assert_eq!(
            committed_metadata(&mut root, "root", "/original").await,
            original_row
        );
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        fs.write_file(OLD, original, "").await.unwrap();
        assert_eq!(fs.read_file(OLD, "").await.unwrap(), original);
        (saved_mounts, original_row)
    };
    let mut first_grant = None;
    for reopened in [false, true] {
        let mut daemon = Daemon::spawn_binary(common::bin(), &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        let before: &[u8] = if reopened { updated } else { original };
        assert_eq!(fs.read_file(OLD, "").await.unwrap(), before);
        let mut grant = operator
            .zone_mount("parent-zone", "/new", "target-zone", "second-alias", "")
            .await
            .unwrap();
        assert_eq!(grant.outcome, "MOUNTED");
        assert_eq!(grant.replayed, reopened);
        grant.replayed = false;
        assert_eq!(fs.read_file(NEW, "").await.unwrap(), before);
        if let Some(previous) = &first_grant {
            assert_eq!(&grant, previous);
            let released = operator
                .zone_unmount("parent-zone", "/new", "release-second-alias", "")
                .await
                .unwrap();
            assert_eq!(released.outcome, "UNMOUNTED");
        } else {
            fs.write_file(NEW, updated, "").await.unwrap();
            first_grant = Some(grant);
        }
        assert_eq!(
            fs.read_file(OLD, "")
                .await
                .expect("the original flat alias must still serve the acknowledged file"),
            updated
        );
        for (id, path, saved) in &saved_mounts {
            let mut replay = operator
                .zone_mount("root", path, id, &saved.operation_id, "")
                .await
                .unwrap();
            assert!(replay.replayed);
            replay.replayed = false;
            assert_eq!(&replay, saved);
        }
        let mut root =
            RaftApiClient::connect(&format!("http://{address}"), ClientConfig::default())
                .await
                .unwrap()
                .with_zone_id("root".into());
        assert_eq!(
            committed_metadata(&mut root, "root", "/original").await,
            original_row
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn an_alias_published_during_rollback_remains_readable_after_upgrade() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let restored = tmp.path().join("restored");
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    let contents = b"file written through the released mount";
    let path = "/published/ledger";
    let mut original = None;
    let mut founding = None;
    let mut create_receipt = None;
    for (stage, bin, data) in [
        ("found", common::bin(), &data),
        ("rollback", released.as_str(), &data),
        ("upgrade", common::bin(), &data),
        ("restore", common::bin(), &restored),
    ] {
        let mut env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
        if stage == "rollback" {
            env.push(("NEXUS_SC_SNAPSHOT_THRESHOLD", "3"));
        }
        let mut daemon = Daemon::spawn_binary(bin, &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        let mut create = operator
            .zone_create("library", "create-library", "")
            .await
            .unwrap();
        assert_eq!(create.outcome, "CREATED");
        assert_eq!(create.replayed, stage != "found");
        create.replayed = false;
        if stage == "found" {
            let mut group =
                RaftApiClient::connect(&format!("http://{address}"), ClientConfig::default())
                    .await
                    .unwrap()
                    .with_zone_id("library".into());
            tokio::time::timeout(BUDGET, async {
                while !group.get_cluster_info().await.unwrap().is_leader {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            assert!(group.get_mount_target().await.unwrap().is_none());
            drop((group, operator));
            daemon.stop().await;
            let physical = stopped_library_id(data);
            assert!(create
                .evidence
                .contains(&format!("physical volume {physical}")));
            founding = Some(physical);
            create_receipt = Some(create);
            continue;
        }
        assert_eq!(Some(&create), create_receipt.as_ref());
        let mut grant = operator
            .zone_mount("root", "/published", "library", "published-on-rollback", "")
            .await
            .unwrap();
        assert_eq!(grant.outcome, "MOUNTED");
        assert_eq!(grant.replayed, stage != "rollback");
        grant.replayed = false;
        let mut files = common::Vfs::dial_ready(port, BUDGET).await;
        if let Some(previous) = &original {
            assert_eq!(&grant, previous);
        } else {
            files.write_file(path, contents, "").await.unwrap();
            original = Some(grant);
        }
        assert_eq!(files.stat(path, "").await.unwrap().zone_id, "library");
        assert_eq!(files.read_file(path, "").await.unwrap(), contents);
        if stage == "rollback" {
            let cut = operator
                .zone_status("library", "")
                .await
                .unwrap()
                .cluster
                .unwrap()
                .commit_index;
            for revision in 0u8..8 {
                files
                    .write_file("/published/revision", &[revision], "")
                    .await
                    .unwrap();
            }
            drop((files, operator));
            daemon.stop().await;
            let group = nexus_raft::raft::ZonePersistence::open(data, "library").unwrap();
            let log = nexus_raft::raft::RaftStorage::open(group.raft_path()).unwrap();
            assert!(
                cut > 2 && log.first_index_impl().unwrap() > cut,
                "the released snapshot must cover the acknowledged file and founding entry"
            );
            drop(log);
            common::copy_stopped_data(data, &restored);
            let copy = nexus_raft::raft::ZonePersistence::open(&restored, "library").unwrap();
            std::fs::rename(copy.sm_path(), tmp.path().join("withheld-state")).unwrap();
        } else {
            assert_eq!(
                files.read_file("/published/revision", "").await.unwrap(),
                [7]
            );
            // Publish a new grant from an independent parent after old code mounted this volume.
            operator
                .zone_create("catalog", "create-catalog", "")
                .await
                .unwrap();
            let next = operator
                .zone_mount("catalog", "/books", "library", "new-grant", "")
                .await
                .unwrap();
            assert_eq!(next.outcome, "MOUNTED");
            assert_eq!(
                next.mount.unwrap().i_links_count,
                original
                    .as_ref()
                    .unwrap()
                    .mount
                    .as_ref()
                    .unwrap()
                    .i_links_count
                    + 1
            );
            assert_eq!(files.read_file(path, "").await.unwrap(), contents);
            drop((files, operator));
            daemon.stop().await;
        }
        assert_eq!(Some(stopped_library_id(data)), founding);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_receipts_identify_each_flat_namesake_at_either_member() {
    use super::raft_member::Member;
    use nexus_raft::transport::generate_zone_ca;

    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b] = [41, 42].map(|id| Member::new(temp.path(), id, &ca, &key));
    std::fs::remove_file(b.data.join("tls/ca-key.pem")).unwrap();
    let founder = a.start(common::bin(), "discovery", BUDGET).await;
    let first = a
        .operator(BUDGET)
        .await
        .zone_create("library", "first-volume", "")
        .await
        .unwrap();
    let peer = b.discover(common::bin(), &a, BUDGET).await;
    let mut remote = b.operator(BUDGET).await;
    assert_eq!(
        remote
            .get_zone_operation("first-volume", "")
            .await
            .unwrap()
            .receipt
            .as_ref(),
        Some(&first)
    );
    let second = remote
        .zone_create("library", "second-volume", "")
        .await
        .unwrap();
    assert_eq!(
        a.operator(BUDGET)
            .await
            .get_zone_operation("second-volume", "")
            .await
            .unwrap()
            .receipt
            .as_ref(),
        Some(&second)
    );
    drop(remote);
    peer.stop().await;
    founder.stop().await;

    // A member that stopped on request has applied all it committed.
    let [original, namesake] = [(&a, first), (&b, second)].map(|(member, receipt)| {
        use nexus_raft::prelude::{FullStateMachine, RedbStore, StateMachine};
        use nexus_raft::raft::{RaftStorage, ZonePersistence};
        let disk = ZonePersistence::open(&member.data, "library").unwrap();
        let log = RaftStorage::inspect(&disk.raft_path()).unwrap();
        let db = RedbStore::open(disk.sm_path()).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        let applied = state.last_applied_index();
        let confirmed = receipt.cluster.as_ref().unwrap().applied_index;
        assert!(confirmed >= 2 && applied >= confirmed && applied == log.state.hard_state.commit);
        let row = state
            .get_control_state("zone-volume", "id")
            .unwrap()
            .unwrap();
        let id = uuid::Uuid::from_slice(&row).unwrap();
        assert!(receipt.evidence.contains(&format!("physical volume {id}")));
        id
    });
    assert_ne!(original, namesake);
}

fn stopped_library_id(data: &std::path::Path) -> uuid::Uuid {
    use nexus_raft::raft::{mount_parent::VerifiedMountReplica, RaftStorage, ZonePersistence};
    use ring::digest::{digest, SHA256};
    let disk = ZonePersistence::open(data, "library").unwrap();
    let hash = |path| {
        digest(&SHA256, &std::fs::read(path).unwrap())
            .as_ref()
            .try_into()
            .unwrap()
    };
    let saved = VerifiedMountReplica::read(
        &disk,
        hash(RaftStorage::database_path(&disk.raft_path())),
        hash(disk.sm_path()),
    )
    .unwrap();
    saved
        .original_mount_target()
        .unwrap()
        .physical_target
        .expect("the stopped original retains its founding UUID")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn original_file_and_operator_receipts_after_a_plaintext_founder_enables_tls() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let data = home.path().join("data");
    let identity = home.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let plain = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let path = "/original/ledger";
    let body = b"acknowledged before TLS enrollment";
    let (created, mounted) = {
        let mut daemon =
            Daemon::spawn_binary(&released, &["--bind-addr", &address, "--no-tls"], &plain);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        let created = operator
            .zone_create("library", "create-library", "")
            .await
            .unwrap();
        let mounted = operator
            .zone_mount("root", "/original", "library", "mount-library", "")
            .await
            .unwrap();
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        fs.write_file(path, body, "").await.unwrap();
        assert_eq!(fs.read_file(path, "").await.unwrap(), body);
        for receipt in [&created, &mounted] {
            assert_eq!(
                operator
                    .get_zone_operation(&receipt.operation_id, "")
                    .await
                    .unwrap()
                    .receipt
                    .as_ref(),
                Some(receipt)
            );
        }
        (created, mounted)
    };
    let original_id = nexus_raft::distributed_coordinator::read_node_id(&data)
        .unwrap()
        .unwrap();
    assert!(!data.join("tls/node.pem").exists());
    let secure = [
        ("NEXUS_DATA_DIR", data.to_str().unwrap()),
        ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
        ("NEXUS_ADVERTISE_ADDR", address.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut daemon = Daemon::spawn(&["--bind-addr", &address], &secure);
    daemon
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    assert_eq!(
        nexus_raft::distributed_coordinator::read_node_id(&data).unwrap(),
        Some(original_id)
    );
    let tls = data.join("tls");
    let ca = std::fs::read(tls.join("ca.pem")).unwrap();
    let cert = std::fs::read(tls.join("node.pem")).unwrap();
    let key = std::fs::read(tls.join("node-key.pem")).unwrap();
    let mut fs = common::Vfs::connect_mtls(port, &ca, &cert, &key, BUDGET).await;
    assert_eq!(fs.read_file(path, "").await.unwrap(), body);
    let mut operator = ZoneRuntime::dial_tls(port, &ca, &cert, &key, BUDGET).await;
    let original_receipts = [&created, &mounted];
    let mut missing = Vec::new();
    for receipt in original_receipts {
        match operator.get_zone_operation(&receipt.operation_id, "").await {
            Ok(stored) => assert_eq!(stored.receipt.as_ref(), Some(receipt)),
            Err(err) => missing.push((
                receipt.operation_id.clone(),
                err.code(),
                err.message().to_owned(),
            )),
        }
    }
    drop((fs, operator, daemon));

    // The released daemon keys a plaintext start with `tls/api-key-secret`
    // whenever the file is there, and the TLS start above provisioned it. Set
    // aside, it leaves the released daemon serving its plaintext start open,
    // the way this build serves one.
    std::fs::rename(
        tls.join("api-key-secret"),
        home.path().join("tls-api-key-secret"),
    )
    .unwrap();

    // Check the custody of the original records without replaying a mutation.
    let mut plain_again =
        Daemon::spawn_binary(&released, &["--bind-addr", &address, "--no-tls"], &plain);
    plain_again
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    let mut prior_operator = ZoneRuntime::dial_ready(port, BUDGET).await;
    for receipt in original_receipts {
        let stored = prior_operator
            .get_zone_operation(&receipt.operation_id, "")
            .await
            .unwrap();
        assert_eq!(stored.receipt.as_ref(), Some(receipt));
    }
    let mut files = common::Vfs::dial_ready(port, BUDGET).await;
    assert_eq!(files.read_file(path, "").await.unwrap(), body);
    assert!(
        missing.is_empty(),
        "receipts from the original founder: {missing:?}"
    );
}

/// Read `path`, retrying until the daemon behind `fs` serves it.
async fn served(fs: &mut common::Vfs, path: &str) -> Vec<u8> {
    tokio::time::timeout(BUDGET, async {
        loop {
            if let Ok(bytes) = fs.read_file(path, "").await {
                break bytes;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{path} is not served"))
}

/// Wait until the daemon at `address` leads `zone`.
async fn leads(address: &str, zone: &str) {
    let mut group = RaftApiClient::connect(&format!("http://{address}"), ClientConfig::default())
        .await
        .unwrap()
        .with_zone_id(zone.into());
    tokio::time::timeout(BUDGET, async {
        while !group
            .get_cluster_info()
            .await
            .is_ok_and(|info| info.is_leader)
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{zone} has no leader"));
}

/// Ordinary work on this build, by an operator who has not allowed a storage
/// upgrade, leaves a home that the released daemon opens and serves.
///
/// The released daemon keeps the files of every zone mounted at run time in
/// one directory, under their path inside the zone, and so does this build
/// until the upgrade is allowed. Each zone here therefore uses its own names.
async fn ordinary_use_reopens_under_the_released_daemon(installed_by_released: bool) {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    let mut files: Vec<(&str, &[u8])> = Vec::new();
    let mut zones = vec!["root"];

    if installed_by_released {
        let mut daemon = Daemon::spawn_binary(&released, &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        operator
            .zone_create("prior-zone", "create-prior", "")
            .await
            .unwrap();
        let mounted = operator
            .zone_mount("root", "/prior", "prior-zone", "mount-prior", "")
            .await
            .unwrap();
        assert_eq!(mounted.outcome, "MOUNTED");
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        for (path, content) in [
            (
                "/installed",
                b"a root file from the released daemon".as_slice(),
            ),
            (
                "/prior/prior-ledger",
                b"a zone file from the released daemon".as_slice(),
            ),
        ] {
            fs.write_file(path, content, "").await.unwrap();
            files.push((path, content));
        }
        for (path, content) in &files {
            assert_eq!(&served(&mut fs, path).await, content, "{path} at install");
        }
        zones.push("prior-zone");
    }

    {
        let mut daemon = Daemon::spawn_binary(common::bin(), &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        for (path, content) in &files {
            assert_eq!(&served(&mut fs, path).await, content, "{path}");
        }
        fs.mkdir("/work", "").await.unwrap();
        for (zone, path) in [("new-zone", "/shared"), ("brief-zone", "/brief")] {
            let created = operator
                .zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap();
            assert_eq!(created.outcome, "CREATED");
            let mounted = operator
                .zone_mount("root", path, zone, &format!("mount-{zone}"), "")
                .await
                .unwrap();
            assert_eq!(mounted.outcome, "MOUNTED");
            zones.push(zone);
        }
        let mut written = vec![
            ("/work/ledger", b"a root file from this build".as_slice()),
            (
                "/shared/shared-ledger",
                b"a zone file from this build".as_slice(),
            ),
        ];
        if installed_by_released {
            written.push(("/prior/second", b"added to the released zone".as_slice()));
        }
        for (path, content) in written {
            fs.write_file(path, content, "").await.unwrap();
            files.push((path, content));
        }
        fs.write_file("/brief/brief-ledger", b"unmounted below", "")
            .await
            .unwrap();
        for (path, content) in &files {
            assert_eq!(
                &served(&mut fs, path).await,
                content,
                "{path} on this build"
            );
        }
        let unmounted = operator
            .zone_unmount("root", "/brief", "unmount-brief-zone", "")
            .await
            .unwrap();
        assert_eq!(unmounted.outcome, "UNMOUNTED");
    }

    let mut daemon = Daemon::spawn_binary(&released, &args, &env);
    daemon
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect("the released daemon opens a home this build worked on");
    for zone in zones {
        leads(&address, zone).await;
    }
    let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
    for (path, content) in &files {
        assert_eq!(&served(&mut fs, path).await, content, "{path}");
    }
    fs.write_file("/work/after", b"written after the rollback", "")
        .await
        .unwrap();
    assert_eq!(
        fs.read_file("/work/after", "").await.unwrap(),
        b"written after the rollback"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn ordinary_use_of_a_released_home_reopens_under_the_released_daemon() {
    ordinary_use_reopens_under_the_released_daemon(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn ordinary_use_of_a_new_home_reopens_under_the_released_daemon() {
    ordinary_use_reopens_under_the_released_daemon(false).await;
}

/// Two nodes without TLS form a zone with a declared mount on this build. The
/// second is admitted, and both homes reopen under the released daemon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_plaintext_zone_formed_on_this_build_reopens_under_the_released_daemon() {
    const SHARED: &str = "sharedzone";
    const FILE: &str = "/agents/ledger";
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let home = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let (fdata, fid, jdata, jid) = (home("f-data"), home("f-id"), home("j-data"), home("j-id"));
    let (fport, jport) = (free_port(), free_port());
    let (faddr, jaddr) = (format!("127.0.0.1:{fport}"), format!("127.0.0.1:{jport}"));
    let mut founder = env(&fdata, &fid, &faddr);
    founder.extend([
        ("NEXUS_CLUSTER_INIT", SHARED),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/agents=sharedzone"),
    ]);
    let mut joiner = env(&jdata, &jid, &jaddr);
    joiner.push(("NEXUS_PEERS", faddr.as_str()));
    let registered = format!("Zone '{SHARED}' registered");

    {
        let mut first = Daemon::spawn_binary(common::bin(), &["--bind-addr", &faddr], &founder);
        first.wait_for_log(&registered, BUDGET).await.unwrap();
        first
            .wait_for_log("Static topology applied", BUDGET)
            .await
            .unwrap();
        let mut second = Daemon::spawn_binary(common::bin(), &["--bind-addr", &jaddr], &joiner);
        second
            .wait_for_log(&registered, BUDGET)
            .await
            .expect("a node without TLS joins the zone");
        let mut fs = common::Vfs::dial_ready(fport, BUDGET).await;
        fs.write_file(FILE, b"written by the founder", "")
            .await
            .unwrap();
        let mut peer = common::Vfs::dial_ready(jport, BUDGET).await;
        assert_eq!(served(&mut peer, FILE).await, b"written by the founder");
    }

    let _first = Daemon::spawn_binary(&released, &["--bind-addr", &faddr], &founder);
    let _second = Daemon::spawn_binary(&released, &["--bind-addr", &jaddr], &joiner);
    for port in [fport, jport] {
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        assert_eq!(served(&mut fs, FILE).await, b"written by the founder");
        // Each released daemon opened its own replica of the zone.
        let status = ZoneRuntime::dial_ready(port, BUDGET)
            .await
            .zone_status(SHARED, "")
            .await
            .unwrap();
        assert_eq!(status.presence(), Presence::Resident, "{status:?}");
        let group = status.cluster.expect("a resident zone reports its group");
        assert!(
            group.has_store && group.applied_index > 0 && group.leader_id != 0,
            "{group:?}"
        );
    }
}

/// One member's operator allows the storage upgrade while the other's has
/// not. Their shared zone keeps the released format through ordinary use, so
/// the member that did not allow it goes back to the released daemon and
/// keeps following the member that stays on this build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_member_that_has_not_allowed_the_upgrade_keeps_its_way_back() {
    const SHARED: &str = "sharedzone";
    const FILES: [(&str, &[u8]); 3] = [
        ("/agents/before", b"before the founder allowed it"),
        ("/agents/dir/after", b"after the founder allowed it"),
        ("/agents/later/still", b"with a released member"),
    ];
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let home = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let (fdata, fid, jdata, jid) = (home("f-data"), home("f-id"), home("j-data"), home("j-id"));
    let (fport, jport) = (free_port(), free_port());
    let (faddr, jaddr) = (format!("127.0.0.1:{fport}"), format!("127.0.0.1:{jport}"));
    let mut founder = env(&fdata, &fid, &faddr);
    founder.extend([
        ("NEXUS_CLUSTER_INIT", SHARED),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/agents=sharedzone"),
    ]);
    let mut joiner = env(&jdata, &jid, &jaddr);
    joiner.push(("NEXUS_PEERS", faddr.as_str()));
    let registered = format!("Zone '{SHARED}' registered");
    let readers = |address: &str| {
        let endpoint = format!("http://{address}");
        async move {
            RaftApiClient::connect(&endpoint, ClientConfig::default())
                .await
                .unwrap()
                .with_zone_id(SHARED.into())
                .get_cluster_info()
                .await
                .unwrap()
                .storage_readers
                .expect("this build reports its durable readers")
                .prepared
        }
    };
    // Write through the founder, read through the other member.
    let replicates = |(path, bytes): (&'static str, &'static [u8])| async move {
        let mut fs = common::Vfs::dial_ready(fport, BUDGET).await;
        fs.write_file(path, bytes, "").await.unwrap();
        let mut peer = common::Vfs::dial_ready(jport, BUDGET).await;
        assert_eq!(served(&mut peer, path).await, bytes, "{path}");
    };

    let second = {
        let mut first = Daemon::spawn_binary(common::bin(), &["--bind-addr", &faddr], &founder);
        first
            .wait_for_log("Static topology applied", BUDGET)
            .await
            .unwrap();
        let mut second = Daemon::spawn_binary(common::bin(), &["--bind-addr", &jaddr], &joiner);
        second.wait_for_log(&registered, BUDGET).await.unwrap();
        replicates(FILES[0]).await;
        second
    };

    // The founder comes back allowed to upgrade. The other member is not.
    founder.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
    let mut first = Daemon::spawn_binary(common::bin(), &["--bind-addr", &faddr], &founder);
    first
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    replicates(FILES[1]).await;
    for address in [&faddr, &jaddr] {
        assert_eq!(readers(address).await, Vec::<i32>::new(), "{address}");
    }

    // The other member goes back to the released daemon.
    drop(second);
    let _second = Daemon::spawn_binary(&released, &["--bind-addr", &jaddr], &joiner);
    replicates(FILES[2]).await;
    let mut peer = common::Vfs::dial_ready(jport, BUDGET).await;
    for (path, bytes) in FILES {
        assert_eq!(served(&mut peer, path).await, bytes, "{path}");
    }
    assert_eq!(readers(&faddr).await, Vec::<i32>::new());
    applies_what_its_leader_committed(fport, jport, SHARED).await;
}

/// Wait until the replica of `zone` behind `member` has applied everything
/// the daemon behind `leader` has committed: it met no entry it could not
/// read.
async fn applies_what_its_leader_committed(leader: u16, member: u16, zone: &str) {
    let group = |port| async move {
        ZoneRuntime::dial_ready(port, BUDGET)
            .await
            .zone_status(zone, "")
            .await
            .unwrap()
            .cluster
            .expect("a resident zone reports its group")
    };
    let committed = group(leader).await.commit_index;
    assert!(committed > 0);
    tokio::time::timeout(BUDGET, async {
        while group(member).await.applied_index < committed {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the member of {zone} stays behind index {committed}"));
}

/// A cluster's upgrade starts with one member on this build under a leader on
/// the released daemon. The member forwards its writes in the form that
/// leader understands, and keeps its replica in the form that leader writes.
async fn a_member_on_this_build_follows_a_released_leader(allowed: bool) {
    const SHARED: &str = "sharedzone";
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let home = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let (fdata, fid, jdata, jid) = (home("f-data"), home("f-id"), home("j-data"), home("j-id"));
    let (fport, jport) = (free_port(), free_port());
    let (faddr, jaddr) = (format!("127.0.0.1:{fport}"), format!("127.0.0.1:{jport}"));
    let mut founder = env(&fdata, &fid, &faddr);
    founder.extend([
        ("NEXUS_CLUSTER_INIT", SHARED),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/agents=sharedzone"),
    ]);
    let mut joiner = env(&jdata, &jid, &jaddr);
    joiner.push(("NEXUS_PEERS", faddr.as_str()));

    let _first = Daemon::spawn_binary(&released, &["--bind-addr", &faddr], &founder);
    let mut fs = common::Vfs::dial_ready(fport, BUDGET).await;
    leads(&faddr, SHARED).await;
    if allowed {
        joiner.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
    }
    let mut second = Daemon::spawn_binary(common::bin(), &["--bind-addr", &jaddr], &joiner);
    second
        .wait_for_log(&format!("Zone '{SHARED}' registered"), BUDGET)
        .await
        .expect("this build joins a zone led by the released daemon");
    let mut peer = common::Vfs::dial_ready(jport, BUDGET).await;

    // A new directory and a new file through each daemon, read through the other.
    peer.write_file("/agents/here/made", b"through this build", "")
        .await
        .expect("the released leader takes a write forwarded by this build");
    assert_eq!(
        served(&mut fs, "/agents/here/made").await,
        b"through this build"
    );
    fs.write_file("/agents/there/made", b"through the released daemon", "")
        .await
        .unwrap();
    assert_eq!(
        served(&mut peer, "/agents/there/made").await,
        b"through the released daemon"
    );
    applies_what_its_leader_committed(fport, jport, SHARED).await;

    // This build's replica of the shared zone is still what the leader writes.
    let prepared = RaftApiClient::connect(&format!("http://{jaddr}"), ClientConfig::default())
        .await
        .unwrap()
        .with_zone_id(SHARED.into())
        .get_cluster_info()
        .await
        .unwrap()
        .storage_readers
        .expect("this build reports its durable readers")
        .prepared;
    assert_eq!(prepared, Vec::<i32>::new());
    if allowed {
        // Its own single-member stores were free to upgrade.
        return;
    }

    // Not allowed to upgrade, the member can go back to the released daemon.
    drop(second);
    let _second = Daemon::spawn_binary(&released, &["--bind-addr", &jaddr], &joiner);
    let mut peer = common::Vfs::dial_ready(jport, BUDGET).await;
    for (path, bytes) in [
        ("/agents/here/made", &b"through this build"[..]),
        ("/agents/there/made", &b"through the released daemon"[..]),
    ] {
        assert_eq!(served(&mut peer, path).await, bytes, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_member_on_this_build_follows_a_released_leader_and_can_go_back() {
    a_member_on_this_build_follows_a_released_leader(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_member_that_may_upgrade_still_follows_a_released_leader() {
    a_member_on_this_build_follows_a_released_leader(true).await;
}

/// A member that has not allowed a storage upgrade deletes a zone the way the
/// released daemon does. The zone holds a file and was mounted once. The
/// member records the deletion in the form that daemon reads, tells the other
/// member, which drops its replica while it runs, and drops its own. The
/// other release then opens the home that recorded the deletion: it reports
/// the zone as deleted, answers a retry of the request with the original
/// receipt, refuses to create the zone again and serves the zone that was
/// kept.
///
/// The member that deletes runs `deleter`. The other member, and the daemon
/// that reopens the deleting member's home, run `other`.
async fn a_deleted_zone_stays_deleted_under_the_other_release(deleter: &str, other: &str) {
    const KEPT: &str = "kept-zone";
    const GONE: &str = "gone-zone";
    const LEDGER: (&str, &[u8]) = ("/kept/kept-ledger", b"in the zone that stays");
    const DELETE: &str = "delete-gone-zone";
    let tmp = tempfile::tempdir().unwrap();
    let home = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let (fdata, fid, jdata, jid) = (home("f-data"), home("f-id"), home("j-data"), home("j-id"));
    let (fport, jport) = (free_port(), free_port());
    let (faddr, jaddr) = (format!("127.0.0.1:{fport}"), format!("127.0.0.1:{jport}"));
    let founder = env(&fdata, &fid, &faddr);
    let mut joiner = env(&jdata, &jid, &jaddr);
    joiner.push(("NEXUS_PEERS", faddr.as_str()));
    let [own, replica] =
        [&fdata, &jdata].map(|data| std::path::Path::new(data).join(GONE).join("raft"));
    let live = "ZoneRuntimeService live";

    let (receipt, epoch) = {
        let mut first = Daemon::spawn_binary(deleter, &["--bind-addr", &faddr], &founder);
        first.wait_for_log(live, BUDGET).await.unwrap();
        let mut operator = ZoneRuntime::dial_ready(fport, BUDGET).await;
        for zone in [KEPT, GONE] {
            let created = operator
                .zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap();
            assert_eq!(created.outcome, "CREATED");
        }
        let mounted = operator
            .zone_mount("root", "/kept", KEPT, "mount-kept-zone", "")
            .await
            .unwrap();
        assert_eq!(mounted.outcome, "MOUNTED");
        let mut fs = common::Vfs::dial_ready(fport, BUDGET).await;
        fs.write_file(LEDGER.0, LEDGER.1, "").await.unwrap();
        let mounted = operator
            .zone_mount("root", "/gone", GONE, "mount-gone-zone", "")
            .await
            .unwrap();
        assert_eq!(mounted.outcome, "MOUNTED");
        fs.write_file("/gone/gone-ledger", b"in the zone that goes", "")
            .await
            .unwrap();
        let released = operator
            .zone_unmount("root", "/gone", "unmount-gone-zone", "")
            .await
            .unwrap();
        assert_eq!(released.outcome, "UNMOUNTED");

        let mut second = Daemon::spawn_binary(other, &["--bind-addr", &jaddr], &joiner);
        second.wait_for_log(live, BUDGET).await.unwrap();
        let mut member = ZoneRuntime::dial_ready(jport, BUDGET).await;
        let joined = member
            .zone_join(GONE, false, "join-gone-zone", "")
            .await
            .expect("a member on the other release joins the zone");
        assert_eq!(joined.outcome, "JOINED");
        assert!(
            own.exists() && replica.exists(),
            "both members hold a replica"
        );

        let receipt = operator
            .zone_deprovision(GONE, DELETE, "")
            .await
            .expect("a zone with no mounts is deleted");
        assert_eq!(receipt.outcome, "DEPROVISIONED");
        for (replica, holder) in [(&own, "deleting"), (&replica, "running")] {
            tokio::time::timeout(BUDGET, async {
                while replica.exists() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("the {holder} member keeps its replica"));
        }
        let status = member.zone_status(GONE, "").await.unwrap();
        assert_ne!(status.presence(), Presence::Resident, "{status:?}");
        let status = operator.zone_status(GONE, "").await.unwrap();
        assert_eq!(status.presence(), Presence::Deleted, "{status:?}");
        let epoch = status.deletion.expect("the deletion").deletion_epoch;
        assert!(epoch > 0);
        (receipt, epoch)
    };

    let mut reopened = Daemon::spawn_binary(other, &["--bind-addr", &faddr], &founder);
    reopened
        .wait_for_log(live, BUDGET)
        .await
        .expect("the other release opens the home that recorded the deletion");
    let mut operator = ZoneRuntime::dial_ready(fport, BUDGET).await;
    let status = operator.zone_status(GONE, "").await.unwrap();
    assert_eq!(status.presence(), Presence::Deleted, "{status:?}");
    assert_eq!(status.deletion.expect("the deletion").deletion_epoch, epoch);
    let mut replay = operator
        .zone_deprovision(GONE, DELETE, "")
        .await
        .expect("the other release answers a retry of the deletion");
    assert!(replay.replayed, "{replay:?}");
    replay.replayed = false;
    assert_eq!(replay, receipt);
    let again = operator
        .zone_create(GONE, "create-gone-zone-again", "")
        .await
        .expect_err("a deleted zone is not created again");
    assert_eq!(
        again.code(),
        Code::FailedPrecondition,
        "{}",
        again.message()
    );
    let mut fs = common::Vfs::dial_ready(fport, BUDGET).await;
    assert_eq!(served(&mut fs, LEDGER.0).await, LEDGER.1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_zone_deleted_on_this_build_stays_deleted_under_the_released_daemon() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    a_deleted_zone_stays_deleted_under_the_other_release(common::bin(), &released).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_zone_deleted_by_the_released_daemon_stays_deleted_on_this_build() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    a_deleted_zone_stays_deleted_under_the_other_release(&released, common::bin()).await;
}

/// Allowing the storage upgrade changes how a zone is deleted: the deletion
/// then retires an enrolled target. A zone made before the upgrade was
/// allowed has none, so its deletion is refused and nothing is recorded. The
/// same request deletes the zone once the node runs without the permission
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_may_upgrade_refuses_to_delete_a_zone_it_has_not_enrolled() {
    const GONE: &str = "gone-zone";
    const DELETE: &str = "delete-gone-zone";
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let mut env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    let live = "ZoneRuntimeService live";
    {
        let mut daemon = Daemon::spawn_binary(common::bin(), &args, &env);
        daemon.wait_for_log(live, BUDGET).await.unwrap();
        let created = ZoneRuntime::dial_ready(port, BUDGET)
            .await
            .zone_create(GONE, "create-gone-zone", "")
            .await
            .unwrap();
        assert_eq!(created.outcome, "CREATED");
    }
    {
        env.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
        let mut daemon = Daemon::spawn_binary(common::bin(), &args, &env);
        daemon.wait_for_log(live, BUDGET).await.unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        let refused = common::after_election(BUDGET, async || {
            operator.zone_deprovision(GONE, DELETE, "").await
        })
        .await
        .expect_err("the zone has no enrolled target to retire");
        assert_eq!(refused.code(), Code::FailedPrecondition, "{refused:?}");
        assert!(
            refused
                .message()
                .contains("requires enrollment of its existing mount references"),
            "{}",
            refused.message()
        );
        let status = operator.zone_status(GONE, "").await.unwrap();
        assert_eq!(status.presence(), Presence::Resident, "{status:?}");
        let unrecorded = operator
            .get_zone_operation(DELETE, "")
            .await
            .expect_err("a refusal before the journal leaves no operation");
        assert_eq!(unrecorded.code(), Code::NotFound, "{unrecorded:?}");
        env.pop();
    }
    let mut daemon = Daemon::spawn_binary(common::bin(), &args, &env);
    daemon.wait_for_log(live, BUDGET).await.unwrap();
    let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
    let receipt = common::after_election(BUDGET, async || {
        operator.zone_deprovision(GONE, DELETE, "").await
    })
    .await
    .expect("the same request deletes the zone without the permission");
    assert_eq!(receipt.outcome, "DEPROVISIONED");
    assert!(!receipt.replayed, "{receipt:?}");
    let status = operator.zone_status(GONE, "").await.unwrap();
    assert_eq!(status.presence(), Presence::Deleted, "{status:?}");
}

/// An operator who allows the storage upgrade gives up the way back: once a
/// zone has left the released format, the released daemon refuses the home.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn an_allowed_upgrade_ends_the_way_back_to_the_released_daemon() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let mut env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &address);
    let args = ["--bind-addr", address.as_str(), "--no-tls"];
    {
        env.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
        let mut daemon = Daemon::spawn_binary(common::bin(), &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        operator
            .zone_create("new-zone", "create-new-zone", "")
            .await
            .unwrap();
        let mounted = operator
            .zone_mount("root", "/shared", "new-zone", "mount-new-zone", "")
            .await
            .unwrap();
        assert_eq!(mounted.outcome, "MOUNTED");
        env.pop();
    }
    let refused = Daemon::spawn_binary(&released, &args, &env)
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect_err("the released daemon opened a home whose root owns a mount namespace");
    assert!(
        refused.contains("unsupported Raft log-boundary format"),
        "{refused}"
    );
}

/// A zone that has left the released format needs TLS to prepare a new
/// member's store. Without TLS the join is refused, and the refusal says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgraded_zone_without_tls_tells_a_joining_node_that_it_needs_tls() {
    const SHARED: &str = "sharedzone";
    let tmp = tempfile::tempdir().unwrap();
    let home = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let (fdata, fid, jdata, jid) = (home("f-data"), home("f-id"), home("j-data"), home("j-id"));
    let (fport, jport) = (free_port(), free_port());
    let (faddr, jaddr) = (format!("127.0.0.1:{fport}"), format!("127.0.0.1:{jport}"));
    let mut founder = env(&fdata, &fid, &faddr);
    founder.extend([
        ("NEXUS_ALLOW_STORAGE_UPGRADE", "true"),
        ("NEXUS_CLUSTER_INIT", SHARED),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/agents=sharedzone"),
    ]);
    let mut joiner = env(&jdata, &jid, &jaddr);
    joiner.extend([
        ("NEXUS_ALLOW_STORAGE_UPGRADE", "true"),
        ("NEXUS_PEERS", faddr.as_str()),
    ]);

    let mut first = Daemon::spawn(&["--bind-addr", &faddr], &founder);
    first
        .wait_for_log("Static topology applied", BUDGET)
        .await
        .unwrap();
    let second = Daemon::spawn(&["--bind-addr", &jaddr], &joiner);
    tokio::time::timeout(BUDGET, async {
        while ![&first, &second]
            .iter()
            .any(|daemon| daemon.log_contains("can be prepared for it only over TLS"))
        {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "no node said why the join was refused:\n{}\n{}",
            first.drain(),
            second.drain()
        )
    });
    // The zone's membership is as it was: its founder, alone.
    let group = RaftApiClient::connect(&format!("http://{faddr}"), ClientConfig::default())
        .await
        .unwrap()
        .with_zone_id(SHARED.into())
        .get_cluster_info()
        .await
        .unwrap()
        .config
        .expect("the leader reports its membership");
    assert_eq!(
        (group.voters.len(), group.learners.len()),
        (1, 0),
        "{group:?}"
    );
}
