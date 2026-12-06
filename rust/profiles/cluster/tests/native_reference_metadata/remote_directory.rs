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

    let saved = origin.root.path().join("saved");
    std::fs::rename(&origin.disk, &saved).unwrap();
    assert!(writer.readdir_names(dir, "").await.is_err());
    assert_ne!(listing_error_code(&mut rpc, dir).await, missing);
    assert_ne!(listing_error_code(&mut rpc, empty).await, missing);
    std::fs::rename(&saved, &origin.disk).unwrap();
    assert_eq!(reader.readdir_names(dir, "").await.unwrap(), before);
    assert!(reader.readdir_names(empty, "").await.unwrap().is_empty());
}
