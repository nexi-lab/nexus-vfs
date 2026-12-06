use super::*;
use kernel::kernel::vfs_proto::{
    NativeFileReadRequest, NativeFileReadResponse, NativeSourceRequest,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires enrolled members and a signed native connector"]
async fn a_member_confirms_a_single_disk_for_the_original_reader() {
    const MISSING: &str = "/agents/files/absent";
    const OWNED: &str = "/agents/files/authored";
    const LARGE: &str = "/agents/files/large";
    let [mut left, mut right] =
        enroll_reader(true, &[DIRECTORY, REPORT, MISSING, OWNED, LARGE]).await;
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
    // Grants are committed on the first member. Wait until the source can list
    // the final granted file before exercising reads through that member.
    std::fs::write(right.host.disk.join("large"), []).unwrap();
    let deadline = Instant::now() + BUDGET;
    let root = loop {
        let response = list(&mut right.client, DIRECTORY, Some("")).await;
        if let Some(receipt) = response.native_directory.filter(|_| {
            !response.is_error
                && [REPORT, LARGE]
                    .iter()
                    .all(|name| response.entries.iter().any(|entry| entry.name == *name))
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
    check_ranges(&mut relay, source(REPORT), source(LARGE), &right.host.disk).await;
    std::fs::write(right.host.disk.join("private"), b"private").unwrap();
    assert_eq!(
        read_from(&mut relay, &source("/agents/files/private"), 0, 1)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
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
    let left_root = list(&mut left.client, DIRECTORY, Some(""))
        .await
        .native_directory
        .expect("first disk registration");
    let left_report = NativeSourceRequest {
        installation: left_root.installation,
        revision: left_root.revision,
        ..inspect.clone()
    };
    check_namesakes(
        &mut writer,
        &mut relay,
        left_report,
        &inspect,
        &left.host.disk,
    )
    .await;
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
    assert_eq!(
        read_from(&mut relay, &source(OWNED), 0, 1)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    let missing = source(MISSING);
    assert_eq!(
        read_from(&mut relay, &source(MISSING), 0, 1)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );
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
    assert_eq!(
        read_from(&mut relay, &source(REPORT), 0, 1)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    std::fs::rename(parked, &right.host.disk).unwrap();
    assert_eq!(
        read_from(&mut relay, &source(REPORT), 0, 1)
            .await
            .unwrap()
            .content,
        b"r"
    );
    let restored = relay
        .rpc()
        .stat_native_file(missing)
        .await
        .unwrap()
        .into_inner();
    assert!(!restored.is_error && !restored.found);
}

async fn read_from(
    client: &mut Vfs,
    source: &NativeSourceRequest,
    offset: u64,
    length: u32,
) -> Result<NativeFileReadResponse, tonic::Status> {
    client
        .rpc()
        .read_native_file(NativeFileReadRequest {
            source: Some(source.clone()),
            offset,
            length,
        })
        .await
        .map(tonic::Response::into_inner)
}

async fn check_namesakes(
    left: &mut Vfs,
    right: &mut Vfs,
    left_file: NativeSourceRequest,
    right_file: &NativeSourceRequest,
    left_disk: &std::path::Path,
) {
    let path = left_disk.join("report");
    std::fs::write(&path, b"first disk").unwrap();
    for (client, source, expected) in [
        (&mut *left, &left_file, b"first disk".as_slice()),
        (&mut *right, right_file, b"replacement".as_slice()),
    ] {
        let read = read_from(client, source, 0, 32).await.unwrap();
        assert_eq!(
            (read.file_size, read.content.as_slice()),
            (expected.len() as u64, expected)
        );
    }
    std::fs::remove_file(path).unwrap();
    assert_eq!(
        read_from(left, &left_file, 0, 32).await.unwrap_err().code(),
        tonic::Code::NotFound
    );
    let surviving = read_from(right, right_file, 0, 32).await.unwrap();
    assert_eq!(surviving.content, b"replacement");
}

async fn check_ranges(
    relay: &mut Vfs,
    report: NativeSourceRequest,
    large: NativeSourceRequest,
    disk: &std::path::Path,
) {
    // Each range must identify the same open source whose length accompanies the bytes.
    for (offset, length, expected) in [
        (0, 20, b"replacement".as_slice()),
        (2, 3, b"pla".as_slice()),
        (10, 2, b"t".as_slice()),
        (u64::MAX, 1, b"".as_slice()),
        (0, 0, b"".as_slice()),
    ] {
        let answer = read_from(relay, &report, offset, length).await.unwrap();
        assert_eq!(
            (answer.file_size, answer.content.as_slice()),
            (11, expected)
        );
    }
    assert_eq!(
        read_from(relay, &report, 0, u32::MAX)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::ResourceExhausted
    );
    {
        use std::io::{Seek, SeekFrom, Write};
        const END: u64 = 64 * 1024 * 1024;
        let mut file = std::fs::File::create(disk.join("large")).unwrap();
        file.seek(SeekFrom::Start(END - 1)).unwrap();
        file.write_all(&[0xac]).unwrap();
        drop(file);
        let tail = read_from(relay, &large, END - 1, 1).await.unwrap();
        assert_eq!((tail.file_size, tail.content), (END, vec![0xac]));
    }
}
