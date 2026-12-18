use super::{common, observe_external_changes, start_host, wait_for_writer, DiskHost, Vfs, BUDGET};
use common::{free_port_pair, Daemon};
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, ReadRequest, ReaddirRequest,
};
use tonic::transport::Channel;

fn error_code(payload: &[u8]) -> i64 {
    let envelope: serde_json::Value = serde_json::from_slice(payload).unwrap();
    envelope["code"].as_i64().unwrap()
}

async fn read_error_code(rpc: &mut NexusVfsServiceClient<Channel>, path: &str) -> i64 {
    let response = rpc
        .read(ReadRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        response.is_error && response.content.is_empty(),
        "{path}: {response:?}"
    );
    error_code(&response.error_payload)
}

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
    error_code(&response.error_payload)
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
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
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
#[ignore = "requires a signed local connector on both exporters"]
async fn exporters_without_a_registered_disk_share_authored_files_and_serve_only_their_own() {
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
    let mut left_rpc = NexusVfsServiceClient::connect(first.endpoint())
        .await
        .unwrap();
    let mut right_rpc = NexusVfsServiceClient::connect(second.endpoint())
        .await
        .unwrap();
    // A file written through VFS is a row of the zone both members replicate.
    let control = "/agents/files/control";
    left.write_file(control, b"joined", "").await.unwrap();
    wait_for_writer(&mut right_rpc, control, &origin).await;
    assert_eq!(left.read_file(control, "").await.unwrap(), b"joined");
    assert_eq!(right.read_file(control, "").await.unwrap(), b"joined");

    // A file created on one exporter's disk is known to that exporter alone:
    // these nodes keep the released format, in which no disk is registered
    // with the zone, so each answers from the zone's rows and its own disk.
    let root = "/agents/files";
    let left_dir = "/agents/files/left";
    let right_dir = "/agents/files/right";
    let left_file = format!("{left_dir}/note");
    let right_file = format!("{right_dir}/note");
    std::fs::create_dir(first.disk.join("left")).unwrap();
    std::fs::write(first.disk.join("left/note"), b"left source").unwrap();
    std::fs::create_dir(second.disk.join("right")).unwrap();
    std::fs::write(second.disk.join("right/note"), b"right source").unwrap();
    let missing = i64::from(contracts::constants::RPC_FILE_NOT_FOUND);
    for (client, rpc, own_dir, own_file, own_bytes, other_file) in [
        (
            &mut left,
            &mut left_rpc,
            left_dir,
            &left_file,
            b"left source".as_slice(),
            &right_file,
        ),
        (
            &mut right,
            &mut right_rpc,
            right_dir,
            &right_file,
            b"right source".as_slice(),
            &left_file,
        ),
    ] {
        let mut listed = client.readdir_names(root, "").await.unwrap();
        listed.sort();
        assert_eq!(listed, [control, own_dir]);
        assert_eq!(
            client.readdir_names(own_dir, "").await.unwrap(),
            [own_file.as_str()]
        );
        assert_eq!(client.read_file(own_file, "").await.unwrap(), own_bytes);

        assert_eq!(read_error_code(rpc, other_file).await, missing);
        let other = client.stat(other_file, "").await.unwrap();
        assert!(!other.found && !other.is_error, "{other:?}");
    }
    assert!(!first.disk.join("right").exists());
    assert!(!second.disk.join("left").exists());
}

#[cfg(feature = "http-api")]
pub(super) async fn read_both_disks(
    left: &mut Vfs,
    right: &mut Vfs,
    root: &str,
    entries: [&str; 2],
    files: [(&str, &[u8]); 2],
) -> Result<(), String> {
    let [(left_file, left_bytes), (right_file, right_bytes)] = files;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (a, b) = tokio::join!(left.readdir_names(root, ""), right.readdir_names(root, ""));
        let (from_right, from_left) = tokio::join!(
            left.read_file(right_file, ""),
            right.read_file(left_file, "")
        );
        let complete = |names: &Result<Vec<String>, String>| {
            names.as_ref().is_ok_and(|items| {
                entries
                    .iter()
                    .all(|dir| items.iter().any(|name| name == dir))
            })
        };
        if complete(&a)
            && complete(&b)
            && from_right.as_deref() == Ok(right_bytes)
            && from_left.as_deref() == Ok(left_bytes)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "left list={a:?}, read={from_right:?}; right list={b:?}, read={from_left:?}"
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
}

/// A single batch contains one file from each disk. Responses retain input order.
#[cfg(feature = "http-api")]
pub(super) async fn check_point_observations(
    client: &mut Vfs,
    files: [(&str, &[u8]); 2],
) -> Result<(), String> {
    use kernel::kernel::vfs_proto::{BatchReadItemRequest, BatchReadRequest, BatchStatRequest};
    let mut failures = Vec::new();
    for (path, bytes) in files {
        let stat = client.stat(path, "").await.map_err(|e| e.to_string())?;
        if stat.is_error || !stat.found || stat.size != bytes.len() as i64 {
            failures.push(format!(
                "Stat {path}: found={}, size={}, error={}",
                stat.found, stat.size, stat.is_error
            ));
        }
    }
    let stats = client
        .rpc()
        .batch_stat(BatchStatRequest {
            paths: files.iter().map(|(path, _)| (*path).to_owned()).collect(),
            ..Default::default()
        })
        .await
        .map_err(|e| e.to_string())?
        .into_inner()
        .results;
    let reads = client
        .rpc()
        .batch_read(BatchReadRequest {
            items: files
                .iter()
                .map(|(path, _)| BatchReadItemRequest {
                    path: (*path).to_owned(),
                    offset: 1,
                    length: Some(3),
                })
                .collect(),
            ..Default::default()
        })
        .await
        .map_err(|e| e.to_string())?
        .into_inner()
        .results;
    if stats.len() != files.len() || reads.len() != files.len() {
        return Err(format!(
            "expected two batch items, got {} Stats and {} Reads",
            stats.len(),
            reads.len()
        ));
    }
    for ((path, bytes), (stat, read)) in files.into_iter().zip(stats.iter().zip(&reads)) {
        if !stat.found || stat.path != path || stat.size != bytes.len() as i64 {
            failures.push(format!(
                "BatchStat {path}: found={}, path={}, size={}",
                stat.found, stat.path, stat.size
            ));
        }
        if read.is_error || read.content != bytes[1..4] {
            failures.push(format!(
                "BatchRead {path} range 1..4: bytes={:?}, error={}",
                read.content,
                String::from_utf8_lossy(&read.error_payload)
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join(", "))
    }
}

/// An agent enters through its ordinary local endpoint on each side. The
/// two grants and the certificate are identical for direct and remote reads.
#[cfg(feature = "http-api")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two enrolled exporters and a signed native connector"]
async fn an_authorized_agent_reads_both_registered_native_disks_from_either_endpoint() {
    let root = "/agents/files";
    let left_path = "/agents/files/left-note";
    let right_path = "/agents/files/right-note";
    let [mut left, mut right] =
        super::authorized_reader::enroll_reader(true, &[root, left_path, right_path]).await;
    let left_bytes = b"left disk";
    let right_bytes = b"right disk";
    for (member, name, path, bytes) in [
        (&mut left, "left-note", left_path, left_bytes.as_slice()),
        (&mut right, "right-note", right_path, right_bytes.as_slice()),
    ] {
        std::fs::write(member.host.disk.join(name), bytes).unwrap();
        let deadline = tokio::time::Instant::now() + BUDGET;
        loop {
            let read = member.client.read_file(path, "").await;
            let names = member.client.readdir_names(root, "").await;
            if read.as_deref() == Ok(bytes)
                && names
                    .as_ref()
                    .is_ok_and(|names| names.iter().any(|name| name == path))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "direct {path}: {read:?}, {names:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    let observed = read_both_disks(
        &mut left.client,
        &mut right.client,
        root,
        [left_path, right_path],
        [(left_path, left_bytes), (right_path, right_bytes)],
    )
    .await;
    assert!(!left.host.disk.join("right-note").exists());
    assert!(!right.host.disk.join("left-note").exists());
    let (left_points, right_points) = tokio::join!(
        check_point_observations(
            &mut left.client,
            [(left_path, left_bytes), (right_path, right_bytes)]
        ),
        check_point_observations(
            &mut right.client,
            [(right_path, right_bytes), (left_path, left_bytes)]
        ),
    );
    super::authorized_reader::verify_registrations([left, right]).await;
    assert!(observed.is_ok() && left_points.is_ok() && right_points.is_ok(),
        "bilateral reads with confirmed registrations and direct grants: listing/full reads={observed:?}, left point/range={left_points:?}, right point/range={right_points:?}");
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
        bootstrap.stop().await;
    }
    {
        let db = RedbStore::open(data.join("library/sm")).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        assert!(
            !state.file_format_enabled().unwrap(),
            "opening a disk cannot activate a reader format"
        );
    }
    let member = host.enable_founder_file_format(None).await;
    let root = "/agents/files";
    let path = format!("{root}/control");
    let original = b"ordinary mounted write";
    let replacement = b"replacement disk bytes";
    let mut previous: Option<kernel::abc::meta_store::NativeMountReceipt> = None;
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
        let observed = {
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
            let listing = super::list(&mut fs, root, Some("")).await;
            assert!(!listing.is_error);
            drop(fs);
            server.stop().await;
            listing
                .native_directory
                .expect("local directory from the confirmed installation")
        };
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
        let selected = sources[&member];
        assert_eq!(observed.installation.as_slice(), selected.installation);
        assert_eq!(observed.revision, selected.revision.get());
        assert!(observed.present);
        assert!(
            previous
                .is_none_or(|old| old.revision < selected.revision
                    && old.installation != selected.installation),
            "boot {boot}: {previous:?} -> {selected:?}"
        );
        previous = Some(selected);
    }
    {
        let mut diskless = start_host(
            host.root.path(),
            host.address(),
            None,
            None,
            &[("NEXUS_NO_TLS", "true"), ("NEXUS_INSECURE_NO_AUTH", "true")],
        );
        diskless.wait_ready(BUDGET).await.unwrap();
        let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
        let listing = super::list(&mut fs, root, Some("")).await;
        assert!(
            listing.is_error && listing.native_directory.is_none(),
            "diskless restart returned an installation"
        );
        drop(fs);
        diskless.stop().await;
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
