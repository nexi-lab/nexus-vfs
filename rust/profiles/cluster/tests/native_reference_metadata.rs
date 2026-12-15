//! Verify native file attributes through the signed Nexus local-connector.
mod common;

use common::{free_port_pair, Daemon, Vfs, LOG_FILTER};
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, ReaddirRequest, ReaddirResponse, StatRequest,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use std::path::{Path, PathBuf};

const BUDGET: Duration = Duration::from_secs(60);

async fn list(client: &mut Vfs, path: &str, relative: Option<&str>) -> ReaddirResponse {
    client
        .rpc()
        .readdir(ReaddirRequest {
            path: path.to_owned(),
            from_peer: relative.is_some(),
            native_relative_path: relative.map(str::to_owned),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
}

struct DiskHost {
    root: tempfile::TempDir,
    disk: PathBuf,
    port: u16,
    ip: IpAddr,
}

impl DiskHost {
    fn new() -> Self {
        Self::on(Ipv4Addr::LOCALHOST.into())
    }

    fn on(ip: IpAddr) -> Self {
        let root = tempfile::tempdir().unwrap();
        let disk = root.path().join("disk");
        std::fs::create_dir(&disk).unwrap();
        common::plugins::signed_connector(root.path());
        Self {
            root,
            disk,
            port: free_port_pair(),
            ip,
        }
    }

    /// Qualify the sole voter on its original disk before adding peers.
    async fn enable_founder_file_format(
        &self,
        tls: Option<nexus_raft::zone_manager::TlsFiles>,
    ) -> u64 {
        let data = self.root.path().join("data");
        let member = nexus_raft::distributed_coordinator::read_node_id(&data)
            .unwrap()
            .expect("started founder has a Node ID");
        tokio::task::spawn_blocking(move || {
            // The file format is one the previous release cannot read.
            let manager = nexus_raft::ZoneManager::with_node_id_opts(
                "export-test",
                member,
                data.to_str().unwrap(),
                vec![],
                "127.0.0.1:0",
                tls,
                None,
                None,
                nexus_raft::ZoneLoadPolicy::OnDemand,
                true,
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
        member
    }

    async fn boot(&self) -> Daemon {
        self.boot_with_peer(None).await
    }

    async fn boot_with_peer(&self, founder: Option<&str>) -> Daemon {
        let mut daemon = self.start(
            founder,
            &[("NEXUS_NO_TLS", "true"), ("NEXUS_INSECURE_NO_AUTH", "true")],
        );
        daemon.wait_ready(BUDGET).await.unwrap();
        daemon
    }

    fn start(&self, founder: Option<&str>, settings: &[(&str, &str)]) -> Daemon {
        start_host(
            self.root.path(),
            self.address(),
            Some(&self.disk),
            founder,
            settings,
        )
    }

    fn address(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.address())
    }
}

fn with_host_env<T>(
    root: &Path,
    address: SocketAddr,
    action: impl FnOnce(&[(&str, &str)]) -> T,
) -> T {
    let data = root.join("data");
    let identity = root.join("identity");
    let address = address.to_string();
    action(&[
        ("NEXUS_DATA_DIR", data.to_str().unwrap()),
        ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
        ("NEXUS_BIND_ADDR", &address),
        ("NEXUS_ADVERTISE_ADDR", &address),
    ])
}

fn start_host(
    root: &Path,
    addr: SocketAddr,
    disk: Option<&Path>,
    founder: Option<&str>,
    settings: &[(&str, &str)],
) -> Daemon {
    let plugins = root.join("plugins");
    let trust = root.join("trust");
    let connector;
    let binary = std::env::var("NEXUS_TEST_DAEMON").unwrap_or_else(|_| common::bin().to_owned());
    let mut args = Vec::new();
    if let Some(disk) = disk {
        connector = format!(
            "local-connector:library:/agents/files:{}",
            serde_json::json!({"local_root": disk})
        );
        args.extend([
            "--plugin-dir",
            plugins.to_str().unwrap(),
            "--mount-driver",
            &connector,
        ]);
    }
    if founder.is_none() {
        args.extend([
            "--cluster-init",
            "library",
            "--cluster-init-mount",
            "/shared=library",
        ]);
    }
    with_host_env(root, addr, |base| {
        let mut env = base.to_vec();
        env.extend([
            ("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()),
            ("RUST_LOG", LOG_FILTER),
        ]);
        env.extend_from_slice(settings);
        if let Some(peer) = founder {
            env.push(("NEXUS_PEERS", peer));
        }
        // The authenticated hosts enroll members into zones that use newer
        // storage formats. A host without TLS keeps the released format: an
        // upgraded zone admits no member there.
        if !settings.contains(&("NEXUS_NO_TLS", "true")) {
            env.push((common::STORAGE_UPGRADE, "true"));
        }
        Daemon::spawn_binary(&binary, &args, &env)
    })
}

#[path = "native_reference_metadata/remote_directory.rs"]
mod remote_directory;

#[cfg(feature = "http-api")]
#[path = "native_reference_metadata/authorized_reader.rs"]
mod authorized_reader;

#[cfg(feature = "http-api")]
#[path = "native_reference_metadata/range_timing.rs"]
mod range_timing;

#[cfg(feature = "http-api")]
#[path = "native_reference_metadata/two_hosts.rs"]
mod two_hosts;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn stat_and_read_agree_after_replacing_an_offline_disk_at_the_same_location() {
    let host = DiskHost::new();
    let saved = host.root.path().join("saved");
    let replacement = host.root.path().join("replacement");
    std::fs::create_dir(&replacement).unwrap();
    let first = b"old contents";
    let second = b"contents on the replacement disk";
    std::fs::write(replacement.join("ledger"), second).unwrap();
    let path = "/agents/files/ledger";
    let mut observations = Vec::new();
    for (boot, expected) in [first.as_slice(), second.as_slice(), first.as_slice()]
        .into_iter()
        .enumerate()
    {
        match boot {
            1 => {
                std::fs::rename(&host.disk, &saved).unwrap();
                std::fs::rename(&replacement, &host.disk).unwrap();
            }
            2 => {
                std::fs::rename(&host.disk, &replacement).unwrap();
                std::fs::rename(&saved, &host.disk).unwrap();
            }
            _ => {}
        }
        let _daemon = host.boot().await;
        let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
        if boot == 0 {
            fs.write_file(path, first, "").await.unwrap();
        }
        let mut rpc = NexusVfsServiceClient::connect(host.endpoint())
            .await
            .unwrap();
        let stat = rpc
            .stat(StatRequest {
                path: path.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            !stat.is_error && stat.found,
            "boot {boot} Stat({path}): {stat:?}"
        );
        let body = fs.read_file(path, "").await.unwrap();
        assert_eq!(std::fs::read(host.disk.join("ledger")).unwrap(), expected);
        assert_eq!(body, expected, "boot {boot} Read({path})");
        observations.push((stat.size, body.len() as i64));
    }
    assert!(
        observations
            .iter()
            .all(|(advertised, read)| advertised == read),
        "Stat size and bytes read on A, B, A: {observations:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn point_batch_and_listing_observe_changes_to_the_referenced_file() {
    use kernel::kernel::vfs_proto::BatchStatRequest;

    let host = DiskHost::new();
    let path = "/agents/files/ledger";
    let disk = host.disk.join("ledger");
    let stored_row = || {
        use nexus_raft::prelude::{FullStateMachine, RedbStore};
        let db = RedbStore::open(host.root.path().join("data/library/sm")).unwrap();
        FullStateMachine::new(&db)
            .unwrap()
            .get_metadata(path)
            .unwrap()
            .expect("the prior VFS write committed a file row")
    };
    {
        let _daemon = host.boot().await;
        let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
        fs.write_file(path, b"before", "").await.unwrap();
    }
    let written_row = stored_row();
    let daemon = host.boot().await;
    let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
    let mut rpc = NexusVfsServiceClient::connect(host.endpoint())
        .await
        .unwrap();
    std::fs::write(&disk, b"after an external modification").unwrap();
    for phase in 0..3 {
        if phase == 1 {
            std::fs::remove_file(&disk).unwrap();
        }
        if phase == 2 {
            std::fs::create_dir(&disk).unwrap();
        }
        let stat = rpc
            .stat(StatRequest {
                path: path.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!stat.is_error, "phase {phase}: {stat:?}");
        let batch = rpc
            .batch_stat(BatchStatRequest {
                paths: vec![path.into(), "/agents/files/missing".into()],
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .results;
        assert_eq!(batch.len(), 2);
        let first = &batch[0];
        assert!(!batch[1].found);
        assert_eq!(
            (
                first.found,
                first.size,
                first.is_directory,
                first.modified_at_ms,
                first.mode
            ),
            (
                stat.found,
                stat.size,
                stat.is_directory,
                stat.modified_at_ms,
                stat.mode
            ),
            "phase {phase}"
        );
        assert_eq!(stat.found, phase != 1, "phase {phase}");
        let listing = fs.readdir_names("/agents/files", "").await.unwrap();
        assert_eq!(
            listing
                .iter()
                .any(|name| name.trim_end_matches('/').rsplit('/').next() == Some("ledger")),
            stat.found,
            "phase {phase}: {listing:?}"
        );
        if stat.found {
            let expected = kernel::abc::object_store::ReferenceMetadata::from(
                std::fs::metadata(&disk).unwrap(),
            );
            assert_eq!(
                (stat.size, stat.is_directory, stat.mode, stat.modified_at_ms),
                (
                    expected.size as i64,
                    expected.is_dir,
                    expected.mode,
                    expected.modified_at_ms
                )
            );
        }
        if phase == 0 {
            assert_eq!(
                fs.read_file(path, "").await.unwrap(),
                std::fs::read(&disk).unwrap()
            );
        }
    }
    drop(rpc);
    drop(fs);
    drop(daemon);
    assert_eq!(
        stored_row(),
        written_row,
        "observations changed the committed inode"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measure a signed local connector supplied as NEXUS_TEST_LOCAL_CONNECTOR"]
async fn measure_point_batch_and_directory_for_materialized_references() {
    use kernel::kernel::vfs_proto::BatchStatRequest;
    use std::time::Instant;

    let host = DiskHost::new();
    let _daemon = host.boot().await;
    let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
    let mut rpc = NexusVfsServiceClient::connect(host.endpoint())
        .await
        .unwrap();
    let paths: Vec<_> = (0..32)
        .map(|i| format!("/agents/files/entry-{i}"))
        .collect();
    for path in &paths {
        fs.write_file(path, b"x", "").await.unwrap();
    }
    let mut point = Vec::new();
    let mut batch = Vec::new();
    let mut directory = Vec::new();
    for i in 0..65 {
        let start = Instant::now();
        let row = rpc
            .stat(StatRequest {
                path: paths[i % paths.len()].clone(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(row.found && !row.is_error && row.size == 1);
        let observed_point = start.elapsed();
        let start = Instant::now();
        let rows = rpc
            .batch_stat(BatchStatRequest {
                paths: paths.clone(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .results;
        assert_eq!(rows.len(), paths.len());
        assert!(rows.iter().all(|row| row.found && row.size == 1));
        let observed_batch = start.elapsed();
        let start = Instant::now();
        let names = fs.readdir_names("/agents/files", "").await.unwrap();
        assert_eq!(names.len(), paths.len());
        if i > 0 {
            point.push(observed_point.as_micros());
            batch.push(observed_batch.as_micros());
            directory.push(start.elapsed().as_micros());
        }
    }
    for (operation, values) in [
        ("stat", &mut point),
        ("batch32", &mut batch),
        ("list32", &mut directory),
    ] {
        values.sort_unstable();
        eprintln!(
            "{operation} samples={} p50_us={} p95_us={}",
            values.len(),
            values[31],
            values[60]
        );
    }
}

/// Inspect the persisted authority a conditional publisher could have captured
/// before the node stopped. The two consecutive boots on A control for startup
/// changes that occur even when the physical directory is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "compare stopped native zone images with a supplied signed connector"]
async fn inspect_cold_mount_authority_across_an_external_disk_swap() {
    use nexus_raft::prelude::{FullStateMachine, RedbStore};
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let host = DiskHost::new();
    let saved = host.root.path().join("saved");
    let other = host.root.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("ledger"), b"replacement directory").unwrap();
    let mut images = Vec::new();
    for boot in 0..4 {
        if boot == 2 {
            std::fs::rename(&host.disk, &saved).unwrap();
            std::fs::rename(&other, &host.disk).unwrap();
        } else if boot == 3 {
            std::fs::rename(&host.disk, &other).unwrap();
            std::fs::rename(&saved, &host.disk).unwrap();
        }
        {
            let _daemon = host.boot().await;
            let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
            let file = "/agents/files/ledger";
            if boot == 0 {
                fs.write_file(file, b"first directory", "").await.unwrap();
            }
            let bytes = fs.read_file(file, "").await.unwrap();
            assert_eq!(bytes, std::fs::read(host.disk.join("ledger")).unwrap());
        }
        let mut image = Vec::new();
        for (zone, key) in [
            ("root", "/agents"),
            ("library", "/agents/files"),
            ("library", "/agents/files/ledger"),
        ] {
            let db = RedbStore::open(host.root.path().join("data").join(zone).join("sm")).unwrap();
            let state = FullStateMachine::new(&db).unwrap();
            let raw = state
                .get_metadata(key)
                .unwrap()
                .unwrap_or_else(|| panic!("missing {zone}:{key} after boot {boot}"));
            let inode = FileMetadata::decode(raw.as_slice()).unwrap();
            eprintln!(
                "boot={boot} {zone}:{key} kind={} zone={} subtree={} version={} content_id={}",
                inode.entry_type,
                inode.target_zone_id,
                inode.target_subtree,
                inode.version,
                inode.content_id
            );
            image.push(raw);
        }
        images.push(image);
    }
    for (i, key) in ["zone mount", "native mount", "file"]
        .into_iter()
        .enumerate()
    {
        eprintln!(
            "cold {key} raw row equality: A/A={} A/B={} A/returned-A={}",
            images[0][i] == images[1][i],
            images[1][i] == images[2][i],
            images[0][i] == images[3][i]
        );
    }
}

async fn wait_for_writer(
    rpc: &mut NexusVfsServiceClient<tonic::transport::Channel>,
    path: &str,
    writer: &str,
) {
    tokio::time::timeout(BUDGET, async {
        loop {
            let row = rpc
                .stat(StatRequest {
                    path: path.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            if row.found && row.last_writer_address == writer {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("replicated metadata names the expected byte host");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn a_peer_with_a_local_namesake_keeps_the_origin_of_a_confirmed_file() {
    let origin = DiskHost::new();
    let peer = DiskHost::new();
    let origin_daemon = origin.boot().await;
    let origin_addr = format!("127.0.0.1:{}", origin.port);
    let mut peer_daemon = peer.boot_with_peer(Some(&origin_addr)).await;
    peer_daemon
        .wait_for_log("mounted driver plugin", BUDGET)
        .await
        .unwrap();
    let mut writer = Vfs::dial_ready(origin.port, BUDGET).await;
    let mut reader = Vfs::dial_ready(peer.port, BUDGET).await;
    let mut rpc = NexusVfsServiceClient::connect(peer.endpoint())
        .await
        .unwrap();
    let path = "/agents/files/ledger";
    let body = b"origin bytes";
    let unrelated = b"different bytes in the peer's local directory";
    writer.write_file(path, body, "").await.unwrap();
    wait_for_writer(&mut rpc, path, &origin_addr).await;
    assert_eq!(reader.read_file(path, "").await.unwrap(), body);
    std::fs::write(peer.disk.join("ledger"), unrelated).unwrap();
    let row = rpc
        .stat(StatRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let after = reader.read_file(path, "").await;
    assert!(row.found && !row.is_error);
    assert_eq!(row.last_writer_address, origin_addr);
    assert_eq!(row.size, body.len() as i64);
    assert_eq!(after.expect("read confirmed file"), body);
    use kernel::kernel::vfs_proto::{BatchReadItemRequest, BatchReadRequest};
    let batch = rpc
        .batch_read(BatchReadRequest {
            items: vec![
                BatchReadItemRequest {
                    path: path.into(),
                    offset: 1,
                    length: Some(4),
                },
                BatchReadItemRequest {
                    path: path.into(),
                    offset: 7,
                    length: Some(4),
                },
            ],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .results;
    assert_eq!(batch.len(), 2);
    assert!(!batch[0].is_error && !batch[1].is_error);
    assert_eq!(batch[0].content, body[1..5]);
    assert_eq!(batch[1].content, body[7..11]);
    // A change of byte host leaves an already-read native object on its
    // previous host. Both values have the same size.
    let moving = "/agents/files/moving";
    let first = b"first copy";
    let second = b"other copy";
    writer.write_file(moving, first, "").await.unwrap();
    assert_eq!(writer.read_file(moving, "").await.unwrap(), first);
    wait_for_writer(&mut rpc, moving, &origin_addr).await;
    reader.write_file(moving, second, "").await.unwrap();
    let mut founder_rpc = NexusVfsServiceClient::connect(origin.endpoint())
        .await
        .unwrap();
    wait_for_writer(
        &mut founder_rpc,
        moving,
        &format!("127.0.0.1:{}", peer.port),
    )
    .await;
    assert_eq!(std::fs::read(origin.disk.join("moving")).unwrap(), first);
    assert_eq!(std::fs::read(peer.disk.join("moving")).unwrap(), second);
    assert_eq!(writer.read_file(moving, "").await.unwrap(), second);
    drop(origin_daemon);
    assert!(
        reader.read_file(path, "").await.is_err(),
        "an offline byte host must not expose the namesake"
    );
    assert_eq!(std::fs::read(peer.disk.join("ledger")).unwrap(), unrelated);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures externally discovered files through two signed connector daemons"]
async fn measure_native_catalog_on_an_online_peer() {
    let origin = DiskHost::new();
    let peer = DiskHost::new();
    let _origin_daemon = origin.boot().await;
    let origin_addr = format!("127.0.0.1:{}", origin.port);
    let mut peer_daemon = peer.boot_with_peer(Some(&origin_addr)).await;
    peer_daemon
        .wait_for_log("mounted driver plugin", BUDGET)
        .await
        .unwrap();
    observe_external_changes(&origin, peer.port, &origin_addr).await;
}

async fn observe_external_changes(origin: &DiskHost, peer_port: u16, origin_addr: &str) {
    let mut writer = Vfs::dial_ready(origin.port, BUDGET).await;
    let mut reader = Vfs::dial_ready(peer_port, BUDGET).await;
    let mut peer_rpc = NexusVfsServiceClient::connect(format!("http://127.0.0.1:{peer_port}"))
        .await
        .unwrap();
    let mut origin_rpc = NexusVfsServiceClient::connect(origin.endpoint())
        .await
        .unwrap();
    let dir = "/agents/files";
    let path = "/agents/files/external";
    let disk = origin.disk.join("external");

    for (phase, payload) in [Some(b"first".as_slice()), Some(b"external rewrite"), None]
        .into_iter()
        .enumerate()
    {
        if let Some(bytes) = payload {
            std::fs::write(&disk, bytes).unwrap();
        } else {
            std::fs::remove_file(&disk).unwrap();
        }
        let contains_file = |entries: Vec<String>| {
            entries
                .iter()
                .any(|entry| entry.rsplit('/').next() == Some("external"))
        };
        assert_eq!(
            contains_file(writer.readdir_names(dir, "").await.unwrap()),
            payload.is_some()
        );
        let source_stat = origin_rpc
            .stat(StatRequest {
                path: path.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!source_stat.is_error);
        assert_eq!(
            source_stat.found.then_some(source_stat.size),
            payload.map(|bytes| bytes.len() as i64)
        );
        let source_read = writer.read_file(path, "").await;
        assert_eq!(source_read.as_deref().ok(), payload);

        // A write through the same zone after the origin has listed and read
        // the disk provides a positive lower bound on the peer's applied state.
        let fence = format!("{dir}/control-{phase}");
        writer
            .write_file(&fence, b"through Nexus", "")
            .await
            .unwrap();
        wait_for_writer(&mut peer_rpc, &fence, origin_addr).await;
        assert_eq!(
            reader.read_file(&fence, "").await.unwrap(),
            b"through Nexus"
        );
        let listed = reader.readdir_names(dir, "").await.map(contains_file);
        let stat = peer_rpc
            .stat(StatRequest {
                path: path.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        let body = reader.read_file(path, "").await;
        println!(
            "NATIVE_PEER_TURNOVER phase={phase} listed={listed:?} stat_error={} found={} size={} read={:?}",
            stat.is_error, stat.found, stat.size, body.as_ref().map(Vec::len)
        );
        if let Ok(bytes) = body {
            assert_eq!(
                Some(bytes.as_slice()),
                payload,
                "peer served incorrect bytes in phase {phase}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn an_unreachable_native_disk_refuses_file_and_directory_lookups() {
    let origin = DiskHost::new();
    let _daemon = origin.boot().await;
    let mut writer = Vfs::dial_ready(origin.port, BUDGET).await;
    let dir = "/agents/files";
    let authored = format!("{dir}/control");
    writer
        .write_file(&authored, b"through Nexus", "")
        .await
        .unwrap();
    let virtual_dir = format!("{dir}/virtual");
    let stream = format!("{virtual_dir}/inbox");
    writer.create_stream(&stream, "").await.unwrap();
    assert!(!origin.disk.join("virtual").exists());
    assert!(writer
        .readdir_names(&virtual_dir, "")
        .await
        .unwrap()
        .contains(&stream));

    let saved = origin.root.path().join("detached");
    std::fs::rename(&origin.disk, &saved).unwrap();
    let stat = writer.stat(&authored, "").await.unwrap();
    let missing = writer.readdir_names(dir, "").await;
    let missing_nested = writer.readdir_names(&virtual_dir, "").await;
    std::fs::write(&origin.disk, b"inaccessible directory").unwrap();
    let unreadable = writer.readdir_names(dir, "").await;
    let unreadable_nested = writer.readdir_names(&virtual_dir, "").await;
    std::fs::remove_file(&origin.disk).unwrap();
    std::fs::rename(saved, &origin.disk).unwrap();
    assert_eq!(
        writer.read_file(&authored, "").await.unwrap(),
        b"through Nexus"
    );
    assert!(
        stat.is_error,
        "Stat of an acknowledged file while the disk root was absent returned found={} without an error",
        stat.found
    );
    assert!(writer
        .readdir_names(dir, "")
        .await
        .unwrap()
        .contains(&authored));
    assert!(
        missing.is_err() && unreadable.is_err(),
        "missing={missing:?}, unreadable={unreadable:?}"
    );
    assert!(
        missing_nested.is_err() && unreadable_nested.is_err(),
        "missing_nested={missing_nested:?}, unreadable_nested={unreadable_nested:?}"
    );
    assert!(writer
        .readdir_names(&virtual_dir, "")
        .await
        .unwrap()
        .contains(&stream));
    let control = origin.disk.join("control");
    let changed = b"external replacement contents";
    std::fs::write(&control, changed).unwrap();
    let observed = writer.stat(&authored, "").await.unwrap();
    assert!(observed.found && !observed.is_error);
    assert_eq!(observed.size, changed.len() as i64);
    std::fs::remove_file(control).unwrap();
    let deleted = writer.stat(&authored, "").await.unwrap();
    assert!(!deleted.found && !deleted.is_error);
    assert!(!writer
        .readdir_names(dir, "")
        .await
        .unwrap()
        .contains(&authored));
}
