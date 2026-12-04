//! Byte ownership on ordinary zone mounts and content-addressed stores.
mod common;

use std::time::Duration;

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
}
