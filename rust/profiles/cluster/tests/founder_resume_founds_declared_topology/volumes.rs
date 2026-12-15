use super::common::plugins::signed_connector;
use super::{base_env, common, free_port, Daemon, Vfs, BUDGET};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_subtree_reopens_its_files_when_the_founder_switches_volumes() {
    use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, StatRequest};
    use nexus_raft::transport::call_discover_zones_rpc;

    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let endpoint = format!("http://{addr}");
    let a = b"confirmed on the original";
    let b = b"from the replacement";
    let old =
        std::env::var("NEXUS_TEST_PREVIOUS_DAEMON").unwrap_or_else(|_| common::bin().to_owned());
    let env = base_env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    let original = [
        "--bind-addr",
        &addr,
        "--cluster-init",
        "library",
        "--cluster-init-mount",
        "/vault=library",
    ];
    let legacy = b"written via the whole-zone mount";
    {
        let mut daemon = Daemon::spawn_binary(&old, &original, &env);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        fs.write_file("/vault/volumes/a/legacy", legacy, "")
            .await
            .unwrap();
        fs.write_file("/vault/ledger", b"unassigned flat file", "")
            .await
            .unwrap();
    }
    for (boot, volume) in ["a", "b", "a"].into_iter().enumerate() {
        let subtree = format!("/volumes/{volume}");
        let mount = format!("/shelf=library:{subtree}");
        let mut daemon = Daemon::spawn(
            &[
                "--bind-addr",
                &addr,
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/vault=library",
                "--cluster-init-subtree",
                &mount,
            ],
            &env,
        );
        daemon.wait_ready(BUDGET).await.unwrap();
        let exports = call_discover_zones_rpc(&endpoint, None, 5).await.unwrap();
        assert!(
            exports.iter().any(|m| m.mount_path == "/shelf"
                && m.zone_id == "library"
                && m.target_subtree == subtree),
            "boot {boot} must publish {mount}: {exports:?}"
        );
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        let mut rpc = NexusVfsServiceClient::connect(endpoint.clone())
            .await
            .unwrap();
        let visible = "/shelf/ledger";
        if boot < 2 {
            let row = rpc
                .stat(StatRequest {
                    path: visible.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(
                !row.is_error && !row.found,
                "boot {boot} empty volume: {row:?}"
            );
            fs.write_file(visible, if boot == 0 { a } else { b }, "")
                .await
                .unwrap();
        }
        let mut expected = vec![
            (
                visible,
                if volume == "a" {
                    a.as_slice()
                } else {
                    b.as_slice()
                },
            ),
            ("/vault/volumes/a/ledger", a.as_slice()),
        ];
        expected.push(("/vault/ledger", b"unassigned flat file"));
        if volume == "a" {
            expected.push(("/shelf/legacy", legacy));
        }
        if boot >= 1 {
            expected.push(("/vault/volumes/b/ledger", b.as_slice()));
        }
        for (path, bytes) in expected {
            let row = rpc
                .stat(StatRequest {
                    path: path.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!row.is_error && row.found, "boot {boot} {path}: {row:?}");
            assert_eq!(row.size as usize, bytes.len(), "boot {boot} Stat({path})");
            assert_eq!(
                fs.read_file(path, "").await.unwrap(),
                bytes,
                "boot {boot} Read({path})"
            );
        }
    }
    let mut previous = Daemon::spawn_binary(&old, &original, &env);
    previous.wait_ready(BUDGET).await.unwrap();
    let mut fs = Vfs::dial_ready(port, BUDGET).await;
    for (path, bytes) in [
        ("/vault/ledger", b"unassigned flat file".as_slice()),
        ("/vault/volumes/a/legacy", legacy.as_slice()),
        ("/vault/volumes/a/ledger", a.as_slice()),
        ("/vault/volumes/b/ledger", b.as_slice()),
    ] {
        assert_eq!(
            fs.read_file(path, "").await.unwrap(),
            bytes,
            "rollback Read({path})"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn replacing_a_directory_at_an_unchanged_driver_path_exposes_the_current_disk() {
    use nexus_raft::prelude::{FullStateMachine, RedbStore};
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let tmp = tempfile::tempdir().unwrap();
    let (plugins, trust) = signed_connector(tmp.path());
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let mounted = tmp.path().join("mounted");
    let disks = [tmp.path().join("a"), tmp.path().join("b")];
    let contents: [&[u8]; 2] = [b"old contents", b"contents on the replacement disk"];
    for (disk, bytes) in disks.iter().zip(contents) {
        std::fs::create_dir(disk).unwrap();
        std::fs::write(disk.join("ledger"), bytes).unwrap();
    }

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let driver = format!(
        "local-connector:library:/shelf/files:{}",
        serde_json::json!({"local_root": mounted})
    );
    let args = [
        "--bind-addr",
        &addr,
        "--plugin-dir",
        plugins.to_str().unwrap(),
        "--cluster-init",
        "library",
        "--cluster-init-mount",
        "/shelf=library",
        "--mount-driver",
        &driver,
    ];
    let mut env = base_env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    env.push(("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()));
    let binary =
        std::env::var("NEXUS_TEST_PREVIOUS_DAEMON").unwrap_or_else(|_| common::bin().to_owned());
    let control = b"written through VFS";
    for (boot, disk) in [0, 1, 0].into_iter().enumerate() {
        std::fs::rename(&disks[disk], &mounted).unwrap();
        {
            let mut daemon = Daemon::spawn_binary(&binary, &args, &env);
            daemon.wait_ready(BUDGET).await.unwrap();
            let mut fs = Vfs::dial_ready(port, BUDGET).await;
            if boot == 0 {
                fs.write_file("/shelf/control", control, "").await.unwrap();
            }
            assert_eq!(fs.read_file("/shelf/control", "").await.unwrap(), control);
            let names = fs.readdir_names("/shelf/files", "").await.unwrap();
            assert_eq!(
                fs.read_file("/shelf/files/ledger", "").await.unwrap(),
                contents[disk]
            );
            assert!(
                names.iter().any(|name| name == "/shelf/files/ledger"),
                "boot {boot}: {names:?}"
            );
            let observed = fs.stat("/shelf/files/ledger", "").await.unwrap();
            assert!(observed.found && !observed.is_error);
            assert_eq!(observed.size, contents[disk].len() as i64, "boot {boot}");
        }
        let db = RedbStore::open(data.join("library").join("sm")).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        let size = |key| {
            state
                .get_metadata(key)
                .unwrap()
                .map(|raw| FileMetadata::decode(raw.as_slice()).unwrap().size)
        };
        assert_eq!(size("/control"), Some(control.len() as i64), "boot {boot}");
        assert_eq!(size("/files/ledger"), None, "external file at boot {boot}");
        std::fs::rename(&mounted, &disks[disk]).unwrap();
    }
}

/// Cross-repository acceptance with the local-connector built by Nexus.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn a_remounted_native_volume_recovers_its_discovered_and_written_files() {
    use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, StatRequest};
    let tmp = tempfile::tempdir().unwrap();
    let (plugins, trust) = signed_connector(tmp.path());
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let disks = [tmp.path().join("disk-a"), tmp.path().join("disk-b")];
    let originals: [&[u8]; 2] = [b"old contents", b"contents on the replacement disk"];
    let writes: [&[u8]; 2] = [b"first writer", b"replacement writer"];
    for (disk, original) in disks.iter().zip(originals) {
        std::fs::create_dir(disk).unwrap();
        std::fs::write(disk.join("ledger"), original).unwrap();
    }

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let endpoint = format!("http://{addr}");
    for (boot, slot) in [0, 1, 0].into_iter().enumerate() {
        let volume = ["a", "b"][slot];
        let mount = format!("/shelf=library:/volumes/{volume}");
        let driver = format!(
            "local-connector:library:/shelf/files:{}",
            serde_json::json!({"local_root": disks[slot]})
        );
        let mut env = base_env(data.to_str().unwrap(), id.to_str().unwrap(), &addr);
        env.push(("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()));
        let mut daemon = Daemon::spawn(
            &[
                "--bind-addr",
                &addr,
                "--plugin-dir",
                plugins.to_str().unwrap(),
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/vault=library",
                "--cluster-init-subtree",
                &mount,
                "--mount-driver",
                &driver,
            ],
            &env,
        );
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        let mut rpc = NexusVfsServiceClient::connect(endpoint.clone())
            .await
            .unwrap();
        if boot < 2 {
            fs.write_file("/shelf/files/stored", writes[slot], "")
                .await
                .unwrap();
        }
        for (file, expected) in [("ledger", originals[slot]), ("stored", writes[slot])] {
            assert_eq!(
                std::fs::read(disks[slot].join(file)).unwrap(),
                expected,
                "boot {boot} physical {file}"
            );
            for path in [
                format!("/shelf/files/{file}"),
                format!("/vault/volumes/{volume}/files/{file}"),
            ] {
                let row = rpc
                    .stat(StatRequest {
                        path: path.clone(),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner();
                assert!(
                    !row.is_error && row.found,
                    "boot {boot} Stat({path}): {row:?}"
                );
                assert_eq!(row.size, expected.len() as i64, "boot {boot} Stat({path})");
                assert_eq!(
                    fs.read_file(&path, "").await.unwrap(),
                    expected,
                    "boot {boot} Read({path})"
                );
            }
        }
    }

    use nexus_raft::prelude::{FullStateMachine, RedbStore};
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    let db = RedbStore::open(data.join("library").join("sm")).unwrap();
    let state = FullStateMachine::new(&db).unwrap();
    for (volume, slot) in [("a", 0), ("b", 1)] {
        let stored = format!("/volumes/{volume}/files/stored");
        let row = state.get_metadata(&stored).unwrap().expect("authored file");
        assert_eq!(
            FileMetadata::decode(row.as_slice()).unwrap().size,
            writes[slot].len() as i64
        );
        let external = format!("/volumes/{volume}/files/ledger");
        assert!(
            state.get_metadata(&external).unwrap().is_none(),
            "{external}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn a_cross_zone_disk_reopens_at_its_declared_subtree_after_daemon_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let (plugins, trust) = signed_connector(tmp.path());
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let disk = tmp.path().join("disk");
    // Earlier daemons wrote this cross-zone pointer into the boot filesystem.
    // Its old copy must not keep an unmounted public name alive.
    {
        use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, DT_MOUNT};
        std::fs::create_dir(&data).unwrap();
        let local = LocalMetaStore::open(&data.join("metastore.redb")).unwrap();
        local
            .put(
                "/shelf",
                FileMetadata {
                    path: "/shelf".into(),
                    entry_type: DT_MOUNT,
                    version: 1,
                    zone_id: Some("root".into()),
                    target_zone_id: Some("library".into()),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    std::fs::create_dir(&disk).unwrap();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let driver = format!(
        "local-connector:library:/shelf:{}",
        serde_json::json!({"local_root": disk})
    );
    let mut env = base_env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    env.push(("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()));
    // Removing a mounted name through the filesystem gives its reference back
    // only for an owned mount. The previous release, and a node that keeps
    // its format, delete the name and leave the target's count.
    env.push((common::STORAGE_UPGRADE, "true"));
    let content = b"written to the mounted disk through another alias";
    let mut observations = Vec::new();
    for boot in 0..2 {
        let mut daemon = Daemon::spawn(
            &[
                "--bind-addr",
                &addr,
                "--plugin-dir",
                plugins.to_str().unwrap(),
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/vault=library",
                "--cluster-init-subtree",
                "/shelf=library:/volumes/a",
                "--mount-driver",
                &driver,
            ],
            &env,
        );
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        if boot == 0 {
            fs.write_file("/local-only", b"boot disk", "")
                .await
                .unwrap();
            fs.write_file("/vault/volumes/a/entry", content, "")
                .await
                .unwrap();
        }
        for public in ["/shelf/entry", "/vault/volumes/a/entry"] {
            assert_eq!(
                fs.read_file(public, "").await.unwrap(),
                content,
                "boot {boot} on {public}"
            );
        }
        assert_eq!(std::fs::read(disk.join("entry")).unwrap(), content);
        assert_eq!(fs.read_file("/local-only", "").await.unwrap(), b"boot disk");
        if boot == 1 {
            assert_eq!(fs.delete("/shelf", false, "").await.unwrap().0, Some(true));
            use kernel::kernel::vfs_proto::{
                nexus_vfs_service_client::NexusVfsServiceClient, StatRequest,
            };
            let mut rpc = NexusVfsServiceClient::connect(format!("http://{addr}"))
                .await
                .unwrap();
            let stat = rpc
                .stat(StatRequest {
                    path: "/shelf".into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!stat.is_error && !stat.found, "{stat:?}");
        }
        drop((fs, daemon));
        observations.push(tokio::task::block_in_place(|| {
            stopped_library_references(&data)
        }));
    }
    use nexus_raft::prelude::{FullStateMachine, RedbStore};
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    {
        use kernel::meta_store::{LocalMetaStore, MetaStore};
        let local = LocalMetaStore::open(&data.join("metastore.redb")).unwrap();
        assert!(local.get("/shelf").unwrap().is_none());
        assert!(local.get("/local-only").unwrap().is_some());
    }
    let root = RedbStore::open(data.join("root").join("sm")).unwrap();
    let topology = FullStateMachine::new(&root).unwrap();
    assert!(topology.get_metadata("/shelf").unwrap().is_none());
    assert!(topology.get_metadata("/vault").unwrap().is_some());
    assert!(topology.get_metadata("/local-only").unwrap().is_none());
    let closed = RedbStore::open(data.join("library").join("sm")).unwrap();
    let state = FullStateMachine::new(&closed).unwrap();
    let row = state.get_metadata("/volumes/a/entry").unwrap().unwrap();
    assert_eq!(
        FileMetadata::decode(row.as_slice()).unwrap().size,
        content.len() as i64
    );
    let [(mut before, before_count), (after, after_count)] = observations.try_into().unwrap();
    assert!(before.remove("/shelf"));
    assert_eq!(before, after);
    assert_eq!(after_count, before_count - 1, "surviving aliases {after:?}");
}

fn stopped_library_references(data: &std::path::Path) -> (std::collections::BTreeSet<String>, i64) {
    use nexus_raft::raft::mount_parent::inspect_published_mounts;
    use nexus_raft::raft::{mount_parent::VerifiedMountReplica, ZonePersistence};
    // A killed process can have committed entries it never applied. Replay
    // a copy through the original voter before inspecting its stopped stores.
    let scratch = tempfile::tempdir().unwrap();
    let recovered = scratch.path().join("node");
    common::copy_stopped_data(data, &recovered);
    let data = recovered.as_path();
    let node_id = nexus_raft::node_storage::read_node_id(data)
        .unwrap()
        .unwrap();
    {
        let manager = nexus_raft::ZoneManager::with_node_id_opts(
            "disk-inspection",
            node_id,
            data.to_str().unwrap(),
            vec![],
            "127.0.0.1:0",
            None,
            None,
            None,
            nexus_raft::ZoneLoadPolicy::Only(vec!["root".into(), "library".into()]),
            false,
        )
        .unwrap();
        for zone in ["root", "library"] {
            let group = manager.get_zone(zone).unwrap();
            assert!(group.wait_for_leader(BUDGET));
            manager
                .runtime_handle()
                .block_on(group.consensus_node().read_linearizable(|_| ()))
                .unwrap();
        }
        manager.shutdown();
    }
    let library = ZonePersistence::open(data, "library").unwrap();
    let sha256 = |path| {
        let bytes = std::fs::read(path).unwrap();
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .try_into()
            .unwrap()
    };
    let original = VerifiedMountReplica::read(
        &library,
        sha256(library.raft_path().join("raft.redb")),
        sha256(library.sm_path()),
    )
    .unwrap();
    let target = serde_json::to_value(original.original_mount_target().unwrap()).unwrap();
    let root = ZonePersistence::open(data, "root").unwrap();
    let inventory = serde_json::to_value(inspect_published_mounts(&root).unwrap()).unwrap();
    let paths = inventory["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["target_zone"] == "library")
        .map(|row| row["path"].as_str().unwrap().to_owned())
        .collect();
    (paths, target["reference_count"].as_i64().unwrap())
}
