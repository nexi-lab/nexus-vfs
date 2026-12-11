//! Exercise the operation journal and the addressed zone across a binary rollback.
use super::*;
use nexus_raft::transport::proto::nexus::{core::FileMetadata, raft::raft_query_response};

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
                let reply = group.get_metadata("/marker", zone, true).await.unwrap();
                assert!(reply.success, "{stage}: read {zone}: {reply:?}");
                let Some(raft_query_response::Result::GetMetadataResult(row)) =
                    reply.result.unwrap().result
                else {
                    panic!("{stage}: missing metadata reply for {zone}");
                };
                let row = row.metadata.expect("the previously acknowledged marker");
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
    {
        let mut daemon = Daemon::spawn_binary(&released, &args, &env);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(port, BUDGET).await;
        for (id, path) in [("parent-zone", "/gateway"), ("target-zone", "/original")] {
            operator
                .zone_create(id, &format!("create-{id}"), "")
                .await
                .unwrap();
            operator
                .zone_mount("root", path, id, &format!("mount-{id}"), "")
                .await
                .unwrap();
        }
        let mut fs = common::Vfs::dial_ready(port, BUDGET).await;
        fs.write_file(OLD, original, "").await.unwrap();
        assert_eq!(fs.read_file(OLD, "").await.unwrap(), original);
    }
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
    }
}
