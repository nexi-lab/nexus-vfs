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
    }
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
