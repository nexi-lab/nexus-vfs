use super::*;
use kernel::kernel::vfs_proto::NativeSourceRequest;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires enrolled members and a signed native connector"]
async fn a_member_confirms_a_single_disk_for_the_original_reader() {
    const MISSING: &str = "/agents/files/absent";
    const OWNED: &str = "/agents/files/authored";
    let [mut left, mut right] = enroll_reader(true, &[DIRECTORY, REPORT, MISSING, OWNED]).await;
    let tls = left.host.root.path().join("data/tls");
    let config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: std::fs::read(tls.join("ca.pem")).unwrap(),
            cert_pem: std::fs::read(tls.join("node.pem")).unwrap(),
            key_pem: std::fs::read(tls.join("node-key.pem")).unwrap(),
        }),
        ..Default::default()
    };
    let mut relay = selected_client(right.host.port, right.member, &config)
        .await
        .unwrap();
    let deadline = Instant::now() + BUDGET;
    let root = loop {
        let response = list(&mut right.client, DIRECTORY, Some("")).await;
        if let Some(receipt) = response.native_directory.filter(|_| {
            !response.is_error && response.entries.iter().any(|entry| entry.name == REPORT)
        }) {
            break receipt;
        }
        assert!(
            Instant::now() < deadline,
            "grants and source did not settle"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let source = |key: &str| NativeSourceRequest {
        zone: "library".into(),
        zone_path: key.into(),
        relative_path: key.strip_prefix("/agents/files/").unwrap().into(),
        installation: root.installation.clone(),
        revision: root.revision,
        agent_certificate_der: left.agent_der.clone(),
    };
    let inspect = source(REPORT);
    let denied = left
        .client
        .rpc()
        .stat_native_file(inspect.clone())
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    for bytes in [b"first".as_slice(), b"replacement".as_slice()] {
        std::fs::write(right.host.disk.join("report"), bytes).unwrap();
        let meta = relay
            .rpc()
            .stat_native_file(inspect.clone())
            .await
            .unwrap()
            .into_inner();
        assert!(meta.found && !meta.is_error && !meta.is_directory);
        assert_eq!(
            (meta.path.as_str(), meta.size),
            (REPORT, bytes.len() as i64)
        );
    }
    std::fs::write(right.host.disk.join("private"), b"private").unwrap();
    let refused = relay
        .rpc()
        .stat_native_file(source("/agents/files/private"))
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    for changed in [
        NativeSourceRequest {
            revision: root.revision + 1,
            ..inspect.clone()
        },
        NativeSourceRequest {
            relative_path: "absent".into(),
            ..inspect.clone()
        },
    ] {
        assert_eq!(
            relay
                .rpc()
                .stat_native_file(changed)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
    }
    let mut writer = selected_client(left.host.port, left.member, &config)
        .await
        .unwrap();
    writer
        .write_file(OWNED, b"authored bytes", "")
        .await
        .unwrap();
    std::fs::write(right.host.disk.join("authored"), b"x").unwrap();
    assert_eq!(
        relay
            .rpc()
            .stat_native_file(source(OWNED))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    let authoritative = right.client.stat(OWNED, "").await.unwrap();
    assert!(authoritative.found && !authoritative.is_error);
    assert_eq!(authoritative.size, b"authored bytes".len() as i64);
    let missing = source(MISSING);
    let absent = relay
        .rpc()
        .stat_native_file(missing.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(!absent.is_error && !absent.found);
    let parked = right.host.root.path().join("parked");
    std::fs::rename(&right.host.disk, &parked).unwrap();
    assert_eq!(
        relay
            .rpc()
            .stat_native_file(missing.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    std::fs::rename(parked, &right.host.disk).unwrap();
    let restored = relay
        .rpc()
        .stat_native_file(missing)
        .await
        .unwrap()
        .into_inner();
    assert!(!restored.is_error && !restored.found);
}
