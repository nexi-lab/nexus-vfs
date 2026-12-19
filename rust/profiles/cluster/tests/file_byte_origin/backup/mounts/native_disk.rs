use super::{
    common, image, json, json_output,
    separate::{run, stage},
};
use crate::{backup::BUDGET, raft_member::Member};
use nexus_raft::transport::generate_zone_ca;
use serde_json::Value;
use std::{fs, path::Path};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon and a built local connector or Nexus checkout"]
async fn recovered_namespace_detaches_one_disk_alias_and_acquires_one_new_volume() {
    let released = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let member = Member::new(home.path(), 41, &ca, &key);
    let disk = home.path().join("external");
    fs::create_dir(&disk).unwrap();
    let (plugins, trust) = common::plugins::signed_connector(home.path());
    let driver = format!(
        "local-connector:library:/vault/volumes/a:{}",
        json!({"local_root":disk})
    );
    let address = member.endpoint();
    let bind = address.strip_prefix("https://").unwrap();
    let start = |binary: &str, extra_target| {
        let mut args: Vec<&str> = vec![
            "--data-dir",
            member.data.to_str().unwrap(),
            "--identity-dir",
            member.identity.to_str().unwrap(),
            "--bind-addr",
            bind,
            "--advertise-addr",
            bind,
            "--plugin-dir",
            plugins.to_str().unwrap(),
            "--cluster-init",
            "library",
            "--cluster-init-mount",
            "/vault=library",
            "--mount-driver",
            &driver,
        ];
        if extra_target {
            args.extend(["--cluster-init-mount", "/archive=archive"]);
        }
        common::Daemon::spawn_binary(
            binary,
            &args,
            &[
                ("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()),
                ("RUST_LOG", common::LOG_FILTER),
            ],
        )
    };
    let content = b"original disk before enrollment";
    {
        let mut daemon = start(&released, false);
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        let mut operator = member.operator(BUDGET).await;
        let mounted = operator
            .zone_mount("root", "/shelf", "library", "original-shelf", "")
            .await
            .unwrap();
        assert_eq!(mounted.outcome, "MOUNTED");
        let mut fs = member.files(BUDGET).await;
        fs.write_file("/vault/volumes/a/ledger", content, "")
            .await
            .unwrap();
        assert_eq!(
            fs.read_file("/vault/volumes/a/ledger", "").await.unwrap(),
            content
        );
        assert_eq!(std::fs::read(disk.join("ledger")).unwrap(), content);
        drop((fs, operator));
        daemon.stop().await;
    }

    let inventoried = json_output(super::inspect(&member.data, "root", &["--mounts"]));
    let paths: Vec<_> = inventoried["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["target_zone"] == "library")
        .map(|row| {
            assert!(row["grant"].is_null(), "{row}");
            row["path"].as_str().unwrap()
        })
        .collect();
    assert!(paths.contains(&"/shelf") && paths.contains(&"/vault"));
    let before = target_inventory(&member.data, "library")["reference_count"]
        .as_i64()
        .unwrap();
    assert_eq!(before, paths.len() as i64);
    let manifest = home.path().join("original.json");
    let pair = json!({
        "parent": image(&member.data, "root"),
        "target": image(&member.data, "library"),
        "paths": paths,
    });
    fs::write(&manifest, pair.to_string()).unwrap();
    let custody = stage(&member, "root", &manifest, home.path());
    let target = stage(&member, "library", &manifest, home.path());
    fs::rename(target.join("library"), custody.join("library")).unwrap();
    let recovered = json_output(run(
        &member,
        "recover-mounts",
        &manifest,
        &custody,
        uuid::Uuid::now_v7(),
    ));
    assert_eq!(recovered["grants"].as_object().unwrap().len(), paths.len());
    assert_eq!(
        target_inventory(&member.data, "library")["reference_count"],
        before
    );

    {
        let mut daemon = start(common::bin(), false);
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        let mut files = member.files(BUDGET).await;
        for path in ["/shelf/volumes/a/ledger", "/vault/volumes/a/ledger"] {
            assert_eq!(files.read_file(path, "").await.unwrap(), content);
        }
        assert_eq!(
            files.delete("/shelf", false, "").await.unwrap().0,
            Some(true)
        );
        let removed = files.stat("/shelf", "").await.unwrap();
        assert!(
            !removed.is_error && !removed.found,
            "deleted mount is visible: {removed:?}"
        );
        assert_eq!(
            files
                .read_file("/vault/volumes/a/ledger", "")
                .await
                .unwrap(),
            content
        );
        assert_eq!(fs::read(disk.join("ledger")).unwrap(), content);
        member
            .operator(BUDGET)
            .await
            .zone_create("archive", "create-archive", "")
            .await
            .unwrap();
        drop(files);
        daemon.stop().await;
    }
    assert_eq!(
        target_inventory(&member.data, "library")["reference_count"],
        before - 1
    );
    let parent = nexus_raft::prelude::RedbStore::open(member.data.join("root/sm")).unwrap();
    let state = nexus_raft::raft::FullStateMachine::new(&parent).unwrap();
    assert!(state.get_metadata("/shelf").unwrap().is_none());
    drop((state, parent));
    let after = json_output(super::inspect(&member.data, "root", &["--mounts"]));
    let remaining: Vec<_> = after["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["target_zone"] == "library")
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        remaining,
        paths
            .into_iter()
            .filter(|p| *p != "/shelf")
            .collect::<Vec<_>>()
    );
    let mut first_grant = None;
    for _ in 0..2 {
        let mut daemon = start(common::bin(), true);
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        let mut files = member.files(BUDGET).await;
        let file = files.stat("/shelf", "").await.unwrap();
        assert!(!file.is_error && !file.found, "{file:?}");
        assert_eq!(
            files
                .read_file("/vault/volumes/a/ledger", "")
                .await
                .unwrap(),
            content
        );
        if first_grant.is_none() {
            files
                .write_file("/archive/marker", b"new volume", "")
                .await
                .unwrap();
        }
        assert_eq!(
            files.read_file("/archive/marker", "").await.unwrap(),
            b"new volume"
        );
        drop(files);
        daemon.stop().await;
        assert_eq!(
            target_inventory(&member.data, "library")["reference_count"],
            before - 1
        );
        let archive = target_inventory(&member.data, "archive");
        assert_eq!(archive["reference_count"], 1);
        let published = json_output(super::inspect(&member.data, "root", &["--mounts"]));
        let rows = published["published_mounts"].as_array().unwrap();
        let grant = &rows.iter().find(|row| row["path"] == "/archive").unwrap()["grant"];
        assert!(archive["physical_target"].is_string(), "{archive}");
        assert_eq!(grant["target_id"], archive["physical_target"]);
        assert!(grant["generation"].as_u64().is_some());
        assert_eq!(grant, first_grant.get_or_insert_with(|| grant.clone()));
    }
}

fn target_inventory(data: &Path, zone: &str) -> Value {
    let scratch = tempfile::tempdir().unwrap();
    let manifest = scratch.path().join("target.json");
    fs::write(&manifest, json!({"target": image(data, zone)}).to_string()).unwrap();
    let report = json_output(super::inspect(
        data,
        zone,
        &["--verify-mount-backup", manifest.to_str().unwrap()],
    ));
    report["observed"]["target"].clone()
}
