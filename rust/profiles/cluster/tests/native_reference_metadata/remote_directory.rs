use super::{common, observe_external_changes, start_host, wait_for_writer, DiskHost, Vfs, BUDGET};
use common::{free_port_pair, Daemon};
use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, ReaddirRequest};
use tonic::transport::Channel;

async fn listing_error_code(rpc: &mut NexusVfsServiceClient<Channel>, path: &str) -> i64 {
    let response = rpc
        .readdir(ReaddirRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        response.is_error && response.entries.is_empty(),
        "{path}: {response:?}"
    );
    let envelope: serde_json::Value = serde_json::from_slice(&response.error_payload).unwrap();
    envelope["code"].as_i64().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures a native export from a consumer without a local driver"]
async fn measure_native_catalog_from_a_consumer_without_a_disk() {
    let origin = DiskHost::new();
    let _provider = origin.boot().await;
    let addr = format!("127.0.0.1:{}", origin.port);
    let (_home, _consumer, port) = consumer_without_a_disk(&addr).await;
    observe_external_changes(&origin, port, &addr).await;
}

async fn consumer_without_a_disk(addr: &str) -> (tempfile::TempDir, Daemon, u16) {
    let clean_home = tempfile::tempdir().unwrap();
    let port = free_port_pair();
    let mut consumer = start_host(
        clean_home.path(),
        port,
        None,
        Some(addr),
        &[("NEXUS_NO_TLS", "true"), ("NEXUS_INSECURE_NO_AUTH", "true")],
    );
    consumer.wait_ready(BUDGET).await.unwrap();
    (clean_home, consumer, port)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a signed local connector on the provider"]
async fn a_remote_directory_requires_a_response_from_its_filesystem() {
    let origin = DiskHost::new();
    let _provider = origin.boot().await;
    let addr = format!("127.0.0.1:{}", origin.port);
    let (_home, _consumer, port) = consumer_without_a_disk(&addr).await;
    let mut writer = Vfs::dial_ready(origin.port, BUDGET).await;
    let mut reader = Vfs::dial_ready(port, BUDGET).await;
    let mut rpc = NexusVfsServiceClient::connect(format!("http://127.0.0.1:{port}"))
        .await
        .unwrap();
    let dir = "/agents/files";
    let control = "/agents/files/control";
    let external = "/agents/files/external";
    writer.write_file(control, b"authored", "").await.unwrap();
    wait_for_writer(&mut rpc, control, &addr).await;
    std::fs::write(origin.disk.join("external"), b"native").unwrap();
    let empty = "/agents/files/empty";
    std::fs::create_dir(origin.disk.join("empty")).unwrap();
    assert!(reader.readdir_names(empty, "").await.unwrap().is_empty());
    let missing = i64::from(contracts::constants::RPC_FILE_NOT_FOUND);
    assert_eq!(
        listing_error_code(&mut rpc, "/agents/files/missing").await,
        missing
    );
    let before = reader.readdir_names(dir, "").await.unwrap();
    assert!(
        before.iter().any(|p| p == control) && before.iter().any(|p| p == external),
        "{before:?}"
    );

    let local_probe = rpc
        .readdir(ReaddirRequest {
            path: dir.into(),
            from_peer: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        local_probe.is_error && local_probe.entries.is_empty(),
        "diskless peer supplied {local_probe:?}"
    );

    let saved = origin.root.path().join("saved");
    std::fs::rename(&origin.disk, &saved).unwrap();
    assert!(writer.readdir_names(dir, "").await.is_err());
    assert_ne!(listing_error_code(&mut rpc, dir).await, missing);
    assert_ne!(listing_error_code(&mut rpc, empty).await, missing);
    std::fs::rename(&saved, &origin.disk).unwrap();
    assert_eq!(reader.readdir_names(dir, "").await.unwrap(), before);
    assert!(reader.readdir_names(empty, "").await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "qualifies the peer-shared directory with two signed native exports"]
async fn both_exporters_can_list_and_read_distinct_files_at_the_same_mount() {
    let first = DiskHost::new();
    let second = DiskHost::new();
    let _provider = first.boot().await;
    let origin = format!("127.0.0.1:{}", first.port);
    let mut joiner = second.boot_with_peer(Some(&origin)).await;
    joiner
        .wait_for_log("mounted driver plugin", BUDGET)
        .await
        .unwrap();
    let mut left = Vfs::dial_ready(first.port, BUDGET).await;
    let mut right = Vfs::dial_ready(second.port, BUDGET).await;
    let mut rpc = NexusVfsServiceClient::connect(second.endpoint())
        .await
        .unwrap();
    let control = "/agents/files/control";
    left.write_file(control, b"joined", "").await.unwrap();
    wait_for_writer(&mut rpc, control, &origin).await;
    assert_eq!(right.read_file(control, "").await.unwrap(), b"joined");

    let root = "/agents/files";
    let left_dir = "/agents/files/left";
    let right_dir = "/agents/files/right";
    let left_file = format!("{left_dir}/note");
    let right_file = format!("{right_dir}/note");
    let left_bytes = b"left source";
    let right_bytes = b"right source";
    for (host, client, directory, path, bytes) in [
        (&first, &mut left, "left", left_dir, left_bytes.as_slice()),
        (
            &second,
            &mut right,
            "right",
            right_dir,
            right_bytes.as_slice(),
        ),
    ] {
        let native = host.disk.join(directory);
        std::fs::create_dir(&native).unwrap();
        std::fs::write(native.join("note"), bytes).unwrap();
        assert!(client
            .readdir_names(root, "")
            .await
            .unwrap()
            .iter()
            .any(|name| name == path));
        assert_eq!(
            client.readdir_names(path, "").await.unwrap(),
            vec![format!("{path}/note")]
        );
    }

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (a, b) = tokio::join!(left.readdir_names(root, ""), right.readdir_names(root, ""));
        let (from_right, from_left) = tokio::join!(
            left.read_file(&right_file, ""),
            right.read_file(&left_file, "")
        );
        let complete = |names: &Result<Vec<String>, String>| {
            names.as_ref().is_ok_and(|items| {
                [left_dir, right_dir]
                    .iter()
                    .all(|dir| items.iter().any(|name| name == dir))
            })
        };
        if complete(&a)
            && complete(&b)
            && from_right.as_deref() == Ok(right_bytes.as_slice())
            && from_left.as_deref() == Ok(left_bytes.as_slice())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "left list={a:?}, read={from_right:?}; right list={b:?}, read={from_left:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    assert!(!first.disk.join("right/note").exists());
    assert!(!second.disk.join("left/note").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "qualifies durable native-source registration through daemon startup"]
async fn a_configured_disk_has_a_committed_installation_before_and_after_restart() {
    use nexus_raft::prelude::{FullStateMachine, RedbStore, StateMachine};
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let host = DiskHost::new();
    let data = host.root.path().join("data");
    {
        let mut bootstrap = host.boot().await;
        bootstrap
            .wait_for_log("mounted driver plugin", BUDGET)
            .await
            .unwrap();
    }
    {
        let db = RedbStore::open(data.join("library/sm")).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        assert!(
            !state.file_format_enabled().unwrap(),
            "opening a disk cannot activate a reader format"
        );
    }
    let member = u64::from_be_bytes(
        std::fs::read(data.join(".node_id"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let directory = data.clone();
    tokio::task::spawn_blocking(move || {
        let manager = nexus_raft::ZoneManager::with_node_id(
            "export-test",
            member,
            directory.to_str().unwrap(),
            vec![],
            "127.0.0.1:0",
            None,
            None,
            None,
        )
        .unwrap();
        let group = manager.get_zone("library").unwrap();
        assert!(group.wait_for_leader(BUDGET));
        let result = manager
            .runtime_handle()
            .block_on(group.consensus_node().enable_file_format())
            .unwrap();
        assert!(matches!(result, nexus_raft::raft::CommandResult::Success));
        manager.shutdown();
    })
    .await
    .unwrap();
    let root = "/agents/files";
    let path = format!("{root}/control");
    let original = b"ordinary mounted write";
    let replacement = b"replacement disk bytes";
    let mut previous = None;
    for boot in 0..3 {
        if boot == 2 {
            std::fs::rename(&host.disk, host.root.path().join("first-disk")).unwrap();
            std::fs::create_dir(&host.disk).unwrap();
            std::fs::write(host.disk.join("control"), replacement).unwrap();
        }
        let expected = if boot == 2 {
            replacement.as_slice()
        } else {
            original.as_slice()
        };
        {
            let mut server = host.boot().await;
            let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
            if boot == 0 {
                fs.write_file(&path, original, "").await.unwrap();
            }
            assert_eq!(fs.read_file(&path, "").await.unwrap(), expected);
            server
                .wait_for_log("native mount registration confirmed", BUDGET)
                .await
                .unwrap();
        }
        let db = RedbStore::open(data.join("library/sm")).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        let row = state
            .get_metadata(&path)
            .unwrap()
            .expect("authored file in the library data zone");
        assert_eq!(
            FileMetadata::decode(row.as_slice()).unwrap().size,
            original.len() as i64
        );
        assert_eq!(std::fs::read(host.disk.join("control")).unwrap(), expected);
        assert!(state.file_format_enabled().unwrap());
        let sources = state.applied_native_sources(root).unwrap();
        assert_eq!(
            sources.len(),
            1,
            "only the configured member exports this root"
        );
        let revision = sources[&member];
        assert!(
            previous.is_none_or(|old| old < revision),
            "boot {boot}: {previous:?} -> {revision}"
        );
        previous = Some(revision);
    }
    {
        let mut diskless = start_host(
            host.root.path(),
            host.port,
            None,
            None,
            &[("NEXUS_NO_TLS", "true"), ("NEXUS_INSECURE_NO_AUTH", "true")],
        );
        diskless.wait_ready(BUDGET).await.unwrap();
    }
    let db = RedbStore::open(data.join("library/sm")).unwrap();
    let state = FullStateMachine::new(&db).unwrap();
    assert_eq!(
        state
            .applied_native_sources(root)
            .unwrap()
            .get(&member)
            .copied(),
        previous,
        "starting without the disk does not withdraw or replace an existing source"
    );
}
