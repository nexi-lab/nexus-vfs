use super::{common, DiskHost, Vfs, BUDGET};
use kernel::kernel::vfs_proto::{
    BatchReadItemRequest, BatchReadRequest, BatchStatRequest, ReadRequest,
};
use std::time::{Duration, Instant};

/// Supply each endpoint explicitly. The same agent and grants must work on the
/// selected member even when another member exports a namesake at the same path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn one_authorized_reader_can_select_between_live_native_sources() {
    let first = DiskHost::new();
    let second = DiskHost::new();
    let founder = format!("127.0.0.1:{}", first.port);
    let http = format!("127.0.0.1:{}", common::free_port());
    let peer_http = format!("127.0.0.1:{}", common::free_port());
    let data = first.root.path().join("data");
    let identity = first.root.path().join("identity");
    let issuer = [
        ("NEXUS_DATA_DIR", data.to_str().unwrap()),
        ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
        ("NEXUS_ADVERTISE_ADDR", founder.as_str()),
    ];
    let (ok, token, error) = common::cli(&issuer, &["enroll-token"]);
    assert!(ok, "create fixture enrollment token: {error}");
    let mut origin = first.start(
        None,
        &[
            ("NEXUS_HTTP_ADDR", &http),
            ("NEXUS_REBAC_ENABLED", "true"),
            ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ],
    );
    origin
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let peer_data = second.root.path().join("data");
    let peer_identity = second.root.path().join("identity");
    let (ok, _, _) = common::cli(
        &[
            ("NEXUS_DATA_DIR", peer_data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", peer_identity.to_str().unwrap()),
        ],
        &["enroll", &founder, token.trim()],
    );
    assert!(ok, "enroll the second member with the founder");
    let mut peer = second.start(
        Some(&founder),
        &[
            ("NEXUS_HTTP_ADDR", &peer_http),
            ("NEXUS_REBAC_ENABLED", "true"),
        ],
    );
    peer.wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let reader = "native-reader";
    let grant = common::agent_credential(&common::mint_agent_cert(&issuer, reader));
    let (ok, admin, error) = common::cli(
        &issuer,
        &[
            "auth",
            "mint",
            "--subject-type",
            "user",
            "--subject-id",
            "volume-operator",
            "--admin",
        ],
    );
    assert!(ok, "mint policy administrator: {error}");
    let dir = "/agents/files";
    let path = "/agents/files/report";
    let mut a = Vfs::connect_as_agent(first.port, &grant, BUDGET).await;
    let mut b = Vfs::connect_as_agent(second.port, &grant, BUDGET).await;
    for (host, client) in [(&first, &mut a), (&second, &mut b)] {
        std::fs::write(host.disk.join("report"), b"before grant").unwrap();
        let denied = client.stat(path, "").await.unwrap();
        assert!(denied.is_error);
        let envelope: serde_json::Value = serde_json::from_slice(&denied.error_payload).unwrap();
        assert_eq!(
            envelope["code"],
            contracts::RpcErrorCode::PermissionError as i32
        );
    }
    let http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(BUDGET)
        .build()
        .unwrap();
    for name in [dir, path] {
        http_client
            .post(format!("http://{http}/v2/rebac/tuples"))
            .bearer_auth(admin.trim())
            .json(&serde_json::json!({
                "zone": "library", "subject_type": "agent", "subject_id": reader,
                "object_type": "file", "object_id": name, "relation": "viewer",
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    for (left, right) in [(b"red".as_slice(), b"sky".as_slice()), (b"sea", b"sun")] {
        std::fs::write(first.disk.join("report"), left).unwrap();
        std::fs::write(second.disk.join("report"), right).unwrap();
        for (port, client, expected) in [(first.port, &mut a, left), (second.port, &mut b, right)] {
            // Grants and mount declarations can arrive after the mTLS handshake.
            let until = Instant::now() + BUDGET;
            loop {
                let listing = client.readdir_names(dir, "").await;
                if listing
                    .as_ref()
                    .is_ok_and(|names| names.iter().any(|name| name == path))
                {
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "granted native directory at {port}: {listing:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let stat = client.stat(path, "").await.unwrap();
            assert!(stat.found && !stat.is_error);
            assert_eq!(stat.size, expected.len() as i64);
            assert_eq!(client.read_file(path, "").await.unwrap(), expected);
        }
    }

    let saved = first.root.path().join("detached");
    std::fs::rename(&first.disk, &saved).unwrap();
    let absent_disk = a.stat(path, "").await.unwrap();
    let read = a
        .rpc()
        .read(ReadRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let batch_stat = a
        .rpc()
        .batch_stat(BatchStatRequest {
            paths: vec![path.into()],
            ..Default::default()
        })
        .await;
    let batch = a
        .rpc()
        .batch_read(BatchReadRequest {
            items: vec![BatchReadItemRequest {
                path: path.into(),
                offset: 1,
                length: Some(1),
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(b.read_file(path, "").await.unwrap(), b"sun");
    std::fs::rename(saved, &first.disk).unwrap();
    assert_eq!(a.read_file(path, "").await.unwrap(), b"sea");
    assert!(
        absent_disk.is_error,
        "missing disk yielded found={} without an error",
        absent_disk.found
    );
    assert!(
        batch_stat.is_err(),
        "grouped Stat returned a definitive observation: {batch_stat:?}"
    );
    assert_eq!(batch.results.len(), 1);
    for (failed, payload) in [
        (read.is_error, read.error_payload),
        (
            batch.results[0].is_error,
            batch.results[0].error_payload.clone(),
        ),
    ] {
        assert!(failed, "read returned bytes from an unavailable source");
        let error: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_ne!(
            error["code"],
            contracts::RpcErrorCode::FileNotFound as i32,
            "missing disk reported a missing file"
        );
    }
    std::fs::remove_file(first.disk.join("report")).unwrap();
    let deleted = a.stat(path, "").await.unwrap();
    assert!(
        !deleted.is_error && !deleted.found,
        "a reachable source can confirm deletion"
    );
}
