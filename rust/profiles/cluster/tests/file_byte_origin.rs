//! Byte ownership on ordinary zone mounts and content-addressed stores.
#[path = "file_byte_origin/backup.rs"]
mod backup;
mod common;
#[path = "file_byte_origin/first_mount.rs"]
mod first_mount;
#[path = "common/raft_member.rs"]
mod raft_member;
#[path = "common/voting.rs"]
mod voting;

use kernel::kernel::vfs_proto::StatResponse;
use nexus_raft::transport::TlsConfig;
use std::{fs, path::Path, time::Duration};

const BUDGET: Duration = Duration::from_secs(60);

fn node_tls(data: &Path) -> TlsConfig {
    let tls = data.join("tls");
    TlsConfig {
        ca_pem: fs::read(tls.join("ca.pem")).unwrap(),
        cert_pem: fs::read(tls.join("node.pem")).unwrap(),
        key_pem: fs::read(tls.join("node-key.pem")).unwrap(),
    }
}

/// Expose a test volume while the newly joined shared group elects its leader.
async fn expose_agent_zone(operator: &mut common::ZoneRuntime, zone: &str) {
    let path = format!("/agents/{zone}");
    let operation = format!("expose-{zone}");
    tokio::time::timeout(BUDGET, async {
        loop {
            match operator
                .zone_mount("sharedzone", &path, zone, &operation, "")
                .await
            {
                Err(status) if status.code() == tonic::Code::Unavailable => {
                    eprintln!("Waiting for {path} with operation {operation}: {status}");
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                response => {
                    assert_eq!(response.unwrap().outcome, "MOUNTED");
                    return;
                }
            }
        }
    })
    .await
    .expect("shared mount did not settle within the setup deadline");
}

async fn elected_zone(data: &Path, port: u16, zone: &str) -> nexus_raft::transport::RaftApiClient {
    use lib::transport_primitives::SharedTlsConfig;
    use nexus_raft::transport::{ClientConfig, RaftApiClient};
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(node_tls(data))),
        ..Default::default()
    };
    let mut client = RaftApiClient::connect(&format!("https://127.0.0.1:{port}"), config)
        .await
        .unwrap()
        .with_zone_id(zone.into());
    tokio::time::timeout(BUDGET, async {
        while !client.get_cluster_info().await.unwrap().is_leader {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("zone elects its sole voter");
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_local_files_survive_a_change_of_listener() {
    use common::{free_port, Daemon, Vfs};
    use kernel::kernel::vfs_proto::ReadRequest;

    let state = tempfile::tempdir().unwrap();
    let data = state.path().join("data");
    let identity = state.path().join("identity");
    let disk = state.path().join("disk");
    let start = |port: u16| {
        Daemon::spawn(
            &["serve-local", "--port", &port.to_string()],
            &[
                ("NEXUS_DATA_DIR", data.to_str().unwrap()),
                ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
                ("NEXUS_ROOT_FS", disk.to_str().unwrap()),
                ("NEXUS_ADVERTISE_ADDR", &format!("127.0.0.1:{port}")),
                ("RUST_LOG", common::LOG_FILTER),
            ],
        )
    };
    let path = "/ledger";
    let port = free_port();
    let mut first = start(port);
    first.wait_ready(BUDGET).await.unwrap();
    let mut writer = Vfs::dial_ready(port, BUDGET).await;
    writer.write_file(path, b"original", "").await.unwrap();
    let next = free_port();
    drop(writer);
    first.stop().await;

    let mut second = start(next);
    second.wait_ready(BUDGET).await.unwrap();
    let mut reader = Vfs::dial_ready(next, BUDGET).await;
    assert_eq!(reader.read_file(path, "").await.unwrap(), b"original");
    let updated = b"updated on disk";
    fs::write(disk.join("ledger"), updated).unwrap();
    let stat = reader.stat(path, "").await.unwrap();
    assert!(stat.found && !stat.is_error);
    assert_eq!(stat.size, updated.len() as i64);
    assert_eq!(reader.read_file(path, "").await.unwrap(), updated);

    // A local miss must not send a request to whoever now owns the old port.
    fs::remove_file(disk.join("ledger")).unwrap();
    let missing = reader
        .rpc()
        .read(ReadRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(missing.is_error);
    let error: serde_json::Value = serde_json::from_slice(&missing.error_payload).unwrap();
    assert_eq!(error["code"], contracts::constants::RPC_FILE_NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_backed_by_each_nodes_root_reads_from_the_last_writer() {
    use common::{free_port, Daemon, Vfs};
    use kernel::kernel::vfs_proto::{
        nexus_vfs_service_client::NexusVfsServiceClient, BatchReadItemRequest, BatchReadRequest,
        StatRequest,
    };

    let state = tempfile::tempdir().unwrap();
    let budget = Duration::from_secs(60);
    let founder_port = free_port();
    let founder_addr = format!("127.0.0.1:{founder_port}");
    let start = |name: &str, addr: &str, is_founder: bool| {
        let dir = state.path().join(name);
        let data = dir.join("data");
        let identity = dir.join("identity");
        let disk = dir.join("disk");
        let mut args = vec!["--bind-addr", addr, "--root-path", disk.to_str().unwrap()];
        let mut env = vec![
            ("NEXUS_DATA_DIR", data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
            ("NEXUS_ADVERTISE_ADDR", addr),
            ("NEXUS_NO_TLS", "true"),
            ("NEXUS_INSECURE_NO_AUTH", "true"),
            ("RUST_LOG", common::LOG_FILTER),
        ];
        if is_founder {
            args.extend([
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/shared=library",
            ]);
        } else {
            env.push(("NEXUS_PEERS", &founder_addr));
        }
        Daemon::spawn(&args, &env)
    };
    let mut founder = start("founder", &founder_addr, true);
    founder.wait_ready(budget).await.unwrap();
    let reader_port = free_port();
    let reader_addr = format!("127.0.0.1:{reader_port}");
    let mut peer = start("reader", &reader_addr, false);
    peer.wait_ready(budget).await.unwrap();
    let mut writer = Vfs::dial_ready(founder_port, budget).await;
    let mut reader = Vfs::dial_ready(reader_port, budget).await;
    let mut rpc = NexusVfsServiceClient::connect(format!("http://{reader_addr}"))
        .await
        .unwrap();
    let path = "/shared/ledger";
    let body = b"first disk";
    let namesake = b"other disk";
    writer.write_file(path, body, "").await.unwrap();
    let row = tokio::time::timeout(budget, async {
        loop {
            let row = rpc
                .stat(StatRequest {
                    path: path.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            if row.found && row.last_writer_address == founder_addr {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("reader observed the confirmed writer");
    let key = row.content_id.trim_start_matches('/');
    assert_eq!(key, "ledger");
    assert_eq!(
        std::fs::read(state.path().join("founder/disk").join(key)).unwrap(),
        body
    );
    assert_eq!(reader.read_file(path, "").await.unwrap(), body);
    let copy = state.path().join("reader/disk").join(key);
    std::fs::write(&copy, namesake).unwrap();
    assert_eq!(reader.read_file(path, "").await.unwrap(), body);
    let response = rpc
        .batch_read(BatchReadRequest {
            items: vec![BatchReadItemRequest {
                path: path.into(),
                offset: 1,
                length: Some(3),
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.results.len(), 1);
    assert!(!response.results[0].is_error);
    assert_eq!(response.results[0].content, body[1..4]);
    assert_eq!(std::fs::read(copy).unwrap(), namesake);
    let mut group = nexus_raft::transport::RaftApiClient::connect(
        &format!("http://{founder_addr}"),
        nexus_raft::transport::ClientConfig::default(),
    )
    .await
    .unwrap()
    .with_zone_id("library".into());
    let physical = group
        .mount_identity(nexus_raft::transport::MountAuthority::Target, None)
        .await
        .unwrap()
        .expect("the newly founded volume has a physical identity");
    drop((writer, reader, rpc, group, peer));
    founder.stop().await;
    assert_flat_inventory(&state.path().join("founder/data"), &row, Some(physical));
}

fn assert_flat_inventory(data: &Path, row: &StatResponse, physical: Option<uuid::Uuid>) {
    let (ok, out, err) = common::cli(
        &[],
        &[
            "doctor",
            "--data-dir",
            data.to_str().unwrap(),
            "--zone",
            "library",
            "--file-records",
        ],
    );
    assert!(ok, "{err}");
    let image: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        image["source"]["physical_target"],
        serde_json::json!(physical)
    );
    assert!(image["source"]["publication"].is_null());
    let records = image["files"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["path"], "/ledger");
    assert_eq!(records[0]["size"], row.size);
    assert_eq!(records[0]["content_id"], row.content_id);
    assert_eq!(records[0]["gen"], row.gen);
    assert_eq!(records[0]["version"], row.version);
    assert_eq!(records[0]["last_writer_address"], row.last_writer_address);
}

#[tokio::test]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn a_stopped_flat_zone_from_the_previous_release_reports_its_original_file_head() {
    let binary = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let identity = root.path().join("identity");
    let disk = root.path().join("files");
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let budget = Duration::from_secs(60);
    let mut daemon = common::Daemon::spawn_binary(
        &binary,
        &[
            "--bind-addr",
            &address,
            "--root-path",
            disk.to_str().unwrap(),
            "--cluster-init",
            "library",
            "--cluster-init-mount",
            "/shared=library",
        ],
        &[
            ("NEXUS_DATA_DIR", data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
            ("NEXUS_ADVERTISE_ADDR", &address),
            ("NEXUS_NO_TLS", "true"),
            ("NEXUS_INSECURE_NO_AUTH", "true"),
            ("RUST_LOG", common::LOG_FILTER),
        ],
    );
    daemon.wait_ready(budget).await.unwrap();
    let mut client = common::Vfs::dial_ready(port, budget).await;
    client
        .write_file("/shared/ledger", b"archived edition", "")
        .await
        .unwrap();
    let head = client.stat("/shared/ledger", "").await.unwrap();
    assert!(head.found && !head.is_error);
    assert_eq!(head.zone_id, "library");
    drop(client);
    daemon.stop().await;
    assert_flat_inventory(&data, &head, None);
}

#[cfg(feature = "driver-cas-local")]
mod content_addresses {
    use std::sync::Arc;

    use backends::storage::cas_local::CasLocalBackend;
    use kernel::abc::object_store::ObjectStore;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::{Kernel, OperationContext, ReadRequest, WriteRequest};
    use kernel::meta_store::{LocalMetaStore, MetaStore};

    fn mount(
        address: &str,
        backend: Arc<dyn ObjectStore>,
        store: &Arc<LocalMetaStore>,
        ctx: &OperationContext,
    ) -> Kernel {
        let kernel = Kernel::new();
        kernel.set_self_address(address);
        kernel
            .mount(
                "/",
                MountOptions::new(ctx, backend.name())
                    .with_backend(backend.clone())
                    .with_metastore(store.clone()),
            )
            .unwrap();
        kernel
    }

    #[test]
    fn a_local_content_hash_serves_confirmed_bytes_when_the_writer_is_offline() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = OperationContext::new("reader", "root", true, None, true);
        let store = Arc::new(LocalMetaStore::in_memory().unwrap());
        let bytes = b"verified copy";
        let path = "/ledger";
        let first = Arc::new(CasLocalBackend::new(&dir.path().join("first"), false).unwrap());
        let writer = mount("writer:2126", first, &store, &ctx);
        let write = WriteRequest {
            path: path.into(),
            content: bytes.to_vec(),
            offset: 0,
        };
        writer.sys_write(&[write], &ctx).pop().unwrap().unwrap();
        let row = store.get(path).unwrap().unwrap();
        assert_eq!(row.last_writer_address.as_deref(), Some("writer:2126"));
        drop(writer);

        let second = Arc::new(CasLocalBackend::new(&dir.path().join("second"), false).unwrap());
        let copy = second.write_content(bytes, "", &ctx, 0).unwrap();
        assert_eq!(row.content_id.as_deref(), Some(copy.content_id.as_str()));
        let reader = mount("reader:2126", second, &store, &ctx);
        let request = ReadRequest {
            path: path.into(),
            offset: 2,
            len: Some(4),
            timeout_ms: 0,
        };
        let read = reader.sys_read(&[request], &ctx).pop().unwrap().unwrap();
        assert_eq!(read.data.unwrap(), bytes[2..6]);
        assert_eq!(
            reader.read_local_path_content(path, &ctx).unwrap().unwrap(),
            bytes
        );
        assert_eq!(reader.read_local_zone_content("root", path).unwrap(), bytes);
    }
}
