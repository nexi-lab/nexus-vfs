use super::{
    common, image, json, json_output,
    separate::{file_version, run},
};
use crate::{backup::BUDGET, raft_member::Member};
use nexus_raft::transport::generate_zone_ca;
use std::{collections::BTreeMap, fs, path::Path};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn recover_a_populated_volume_and_retry_the_original_second_alias() {
    let released = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let node = Member::new(home.path(), 41, &ca, &key);
    let original = "/original/ledger";
    let second = "/gateway/new/ledger";
    let operation = "second-alias";
    let before = b"original";
    let after = b"new-head";
    let daemon = node.start(&released, "discovery", BUDGET).await;
    let mut operator = node.operator(BUDGET).await;
    for (zone, path) in [("catalog", "/gateway"), ("library", "/original")] {
        operator
            .zone_create(zone, &format!("create-{zone}"), "")
            .await
            .unwrap();
        operator
            .zone_mount("root", path, zone, &format!("mount-{zone}"), "")
            .await
            .unwrap();
    }
    let mut files = node.files(BUDGET).await;
    files.write_file(original, before, "").await.unwrap();
    assert_eq!(files.read_file(original, "").await.unwrap(), before);
    let saved = file_version(&mut files, original).await;
    drop((files, operator, daemon));

    let daemon = node.start(common::bin(), "discovery", BUDGET).await;
    let mut operator = node.operator(BUDGET).await;
    let refused = operator
        .zone_mount("catalog", "/new", "library", operation, "")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        refused.metadata().get("nexus-zone-precondition").unwrap(),
        "recovery-required"
    );
    assert_eq!(
        operator
            .get_zone_operation(operation, "")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );
    let mut files = node.files(BUDGET).await;
    assert_eq!(files.read_file(original, "").await.unwrap(), before);
    assert_eq!(file_version(&mut files, original).await, saved);
    drop((files, operator));
    daemon.stop().await;

    recover_original_routes(&node, home.path()).await;

    let daemon = node.start(common::bin(), "discovery", BUDGET).await;
    let mut operator = node.operator(BUDGET).await;
    let receipt = operator
        .zone_mount("catalog", "/new", "library", operation, "")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, "MOUNTED");
    assert!(!receipt.replayed);
    assert_eq!(receipt.mount.as_ref().unwrap().i_links_count, 2);
    let mut files = node.files(BUDGET).await;
    for path in [original, second] {
        assert_eq!(file_version(&mut files, path).await, saved);
        assert_eq!(files.read_file(path, "").await.unwrap(), before);
    }
    files.write_file(second, after, "").await.unwrap();
    let updated = file_version(&mut files, second).await;
    assert_eq!(updated.1, saved.1 + 1);
    assert_eq!(files.read_file(original, "").await.unwrap(), after);
    drop((files, operator, daemon));

    let _daemon = node.start(common::bin(), "discovery", BUDGET).await;
    let mut operator = node.operator(BUDGET).await;
    let mut replay = operator
        .zone_mount("catalog", "/new", "library", operation, "")
        .await
        .unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, receipt);
    let mut files = node.files(BUDGET).await;
    for path in [original, second] {
        assert_eq!(file_version(&mut files, path).await, updated);
        assert_eq!(files.read_file(path, "").await.unwrap(), after);
    }
    let release = operator
        .zone_unmount("catalog", "/new", "release-second-alias", "")
        .await
        .unwrap();
    assert_eq!(release.outcome, "UNMOUNTED");
    assert_eq!(release.mount.unwrap().i_links_count, 1);
    let removed = files.stat(second, "").await.unwrap();
    assert!(!removed.found && !removed.is_error, "{removed:?}");
    assert_eq!(files.read_file(original, "").await.unwrap(), after);
    assert_eq!(file_version(&mut files, original).await, updated);
}

async fn recover_original_routes(node: &Member, home: &Path) {
    let inventory = json_output(super::inspect(&node.data, "root", &["--mounts"]));
    let mut routes: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for row in inventory["published_mounts"].as_array().unwrap() {
        assert!(row["grant"].is_null());
        routes
            .entry(row["target_zone"].as_str().unwrap())
            .or_default()
            .push(row["path"].as_str().unwrap());
    }
    assert_eq!(
        routes,
        BTreeMap::from([
            ("catalog", vec!["/gateway"]),
            ("discovery", vec!["/agents", "/conversations", "/sessions"]),
            ("library", vec!["/original"]),
        ])
    );

    // Each pairing was created on this one original voter. Keep one parent cut for all targets.
    let custody = home.join("originals");
    let prepared = home.join("prepared");
    fs::create_dir(&custody).unwrap();
    let mut images = BTreeMap::new();
    for zone in std::iter::once("root").chain(routes.keys().copied()) {
        images.insert(zone, image(&node.data, zone));
        fs::rename(node.data.join(zone), custody.join(zone)).unwrap();
    }
    let mut manifests = BTreeMap::new();
    for (target, paths) in &routes {
        let doc = home.join(format!("{target}.json"));
        let pair = json!({"parent": images["root"], "target":images[target], "paths":paths});
        fs::write(&doc, serde_json::to_vec(&pair).unwrap()).unwrap();
        manifests.insert(*target, doc);
    }
    let staged = json_output(
        common::nexusd()
            .arg("stage-mount-backup")
            .args(manifests.values())
            .arg("--backup-dir")
            .arg(&custody)
            .arg("--output")
            .arg(&prepared)
            .output()
            .unwrap(),
    );
    assert_eq!(staged["zones"], json!(images.keys().collect::<Vec<_>>()));
    for zone in images.keys() {
        fs::rename(prepared.join(zone), node.data.join(zone)).unwrap();
    }
    for (target, manifest) in manifests {
        let receipt = json_output(run(
            node,
            "recover-mounts",
            &manifest,
            &custody,
            uuid::Uuid::now_v7(),
        ));
        for path in &routes[target] {
            assert!(receipt["grants"][path].as_u64().unwrap() > 0);
        }
        if target == "catalog" {
            // A recovered root still has anonymous startup declarations for discovery.
            let mut partial = node.spawn(common::bin(), ("NEXUS_CLUSTER_INIT", "discovery"));
            partial
                .wait_for_log("qualified parent requires an enrolled mount target", BUDGET)
                .await
                .unwrap();
            assert!(partial.log_contains("/agents -> discovery"));
            assert!(!partial.log_contains("VFS data plane ready"));
            partial.stop().await;
        }
    }
    for (zone, expected) in images {
        assert_eq!(image(&custody, zone), expected);
    }
}
