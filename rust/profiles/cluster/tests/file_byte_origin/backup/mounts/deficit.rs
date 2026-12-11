use super::*;
use crate::backup::{open_node_with_topology, BUDGET};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn backup_verification_detects_an_unaccounted_original_mount() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let data = root.join("data");
    let port = common::free_port_pair();
    let original_receipt = {
        let (_daemon, mut operator, _) = open_node(&prior, root, port).await;
        assert_eq!(
            operator
                .zone_create("library", "create-library", "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
        let receipt = operator
            .zone_mount("root", "/runtime", "library", "mount-runtime", "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "MOUNTED");
        receipt
    };
    {
        let (_daemon, _, mut files) = open_node_with_topology(
            &prior,
            root,
            port,
            &[
                "--cluster-init",
                "base,library",
                "--cluster-init-mount",
                "/declared=library",
            ],
        )
        .await;
        files.create_stream("/runtime/events", "").await.unwrap();
        files
            .stream_write("/runtime/events", b"same target", "")
            .await
            .unwrap();
        let read = files
            .stream_read_at("/declared/events", 0, "")
            .await
            .unwrap();
        assert!(!read.is_error && read.data == b"same target");
    }
    let parent = image(&data, "root");
    let target = image(&data, "library");
    let path = root.join("mounts.json");
    let verify = |routes: &[&str]| {
        fs::write(
            &path,
            serde_json::to_vec(&json!({"parent": parent, "target": target, "paths": routes}))
                .unwrap(),
        )
        .unwrap();
        inspect(
            &data,
            "root",
            &["--verify-mount-backup", path.to_str().unwrap()],
        )
    };
    let pair = verify(&["/runtime", "/declared"]);
    let error = String::from_utf8_lossy(&pair.stderr);
    assert!(
        !pair.status.success()
            && pair.stdout.is_empty()
            && error.contains("2 original routes")
            && error.contains("target records 1 mount reference"),
        "exit {}: {}; {}",
        pair.status,
        error,
        String::from_utf8_lossy(&pair.stdout)
    );
    let single = json_output(verify(&["/runtime"]));
    assert_eq!(single["observed"]["target"]["reference_count"], 1);
    assert_eq!(parent, image(&data, "root"));
    assert_eq!(target, image(&data, "library"));

    let restored = tempfile::tempdir().unwrap();
    let restored_root = restored.path().join("node");
    common::copy_stopped_data(root, &restored_root);
    let working = restored_root.join("data");
    let original_data = data.clone();
    let base = backup(&image(&data, "base"));
    let parent_cut = backup(&parent);
    let target_cut = backup(&target);
    let base_paths = released_base_paths(&data);
    tokio::task::spawn_blocking(move || {
        recover_underrecorded_mounts(
            &original_data,
            &working,
            parent_cut,
            target_cut,
            base,
            &base_paths,
        )
    })
    .await
    .unwrap();

    let (_daemon, mut operator, mut files) = open_node(common::bin(), &restored_root, port).await;
    for path in ["/declared/events", "/runtime/events"] {
        let read = files.stream_read_at(path, 0, "").await.unwrap();
        assert!(
            !read.is_error && read.data == b"same target",
            "{path}, error={}, bytes={:?}",
            read.is_error,
            read.data
        );
    }
    let mut replay = operator
        .zone_mount("root", "/runtime", "library", "mount-runtime", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, original_receipt);
    assert_eq!(parent, image(&data, "root"));
    assert_eq!(target, image(&data, "library"));
}

fn recover_underrecorded_mounts(
    source: &Path,
    data: &Path,
    parent_cut: MountBackup,
    target_cut: MountBackup,
    base_cut: MountBackup,
    base_paths: &[String],
) {
    let source_parent = || {
        VerifiedMountReplica::read(
            &ZonePersistence::open(source, "root").unwrap(),
            parent_cut.raft_sha256,
            parent_cut.state_sha256,
        )
        .unwrap()
    };
    let target_id = uuid::Uuid::now_v7();
    let first_generation = {
        let manager = recovery_manager(data, &[]);
        let rt = manager.runtime_handle();
        let registry = manager.registry();
        let target = registry
            .open_verified_mount_target("library", target_cut, &rt)
            .unwrap();
        let base = registry
            .open_verified_mount_target("base", base_cut, &rt)
            .unwrap();
        let parent = registry
            .open_verified_mount_parent(source_parent(), &rt)
            .unwrap();
        let library = manager.get_zone("library").unwrap();
        let base_group = manager.get_zone("base").unwrap();
        for zone in ["root", "library", "base"] {
            assert!(manager.get_zone(zone).unwrap().wait_for_leader(BUDGET));
        }
        let first = rt.block_on(async {
            assert_eq!(
                target.enroll(target_id).await.unwrap().decision,
                Decision::Accepted
            );
            let base_id = uuid::Uuid::now_v7();
            assert_eq!(
                base.enroll(base_id).await.unwrap().decision,
                Decision::Accepted
            );
            for path in base_paths {
                assert_eq!(
                    parent
                        .adopt(path, &base_group, base_id, base_cut)
                        .await
                        .unwrap()
                        .status,
                    Status::Mounted
                );
            }
            parent
                .adopt("/runtime", &library, target_id, target_cut)
                .await
                .unwrap()
        });
        assert_eq!(first.status, Status::Mounted);
        assert_eq!(
            manager.get_links_count_linearizable("library").unwrap(),
            Some(1)
        );
        manager.shutdown();
        first.generation
    };
    let manager = recovery_manager(data, &["root", "library"]);
    let root = manager.get_zone("root").unwrap();
    let library = manager.get_zone("library").unwrap();
    assert!(root.wait_for_leader(BUDGET) && library.wait_for_leader(BUDGET));
    manager.runtime_handle().block_on(async {
        let parent = VerifiedMountParent::resume(source_parent(), root, MountEnrollment::Parent)
            .await
            .unwrap();
        let repeat = parent
            .adopt("/runtime", &library, target_id, target_cut)
            .await
            .unwrap();
        assert_eq!(repeat.status, Status::Mounted);
        assert_eq!(repeat.generation, first_generation);
        let second = parent
            .adopt("/declared", &library, target_id, target_cut)
            .await
            .unwrap();
        assert_eq!(second.status, Status::Mounted);
        assert_ne!(second.generation, first_generation);
        let repeat = parent
            .adopt("/declared", &library, target_id, target_cut)
            .await
            .unwrap();
        assert_eq!(repeat.status, Status::Mounted);
        assert_eq!(repeat.generation, second.generation);
    });
    assert_eq!(
        manager.get_links_count_linearizable("library").unwrap(),
        Some(2)
    );
    manager.shutdown();
}
