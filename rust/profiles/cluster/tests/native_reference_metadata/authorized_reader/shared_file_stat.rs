use super::*;

/// Both ordinary entry points see the same filesystem namespace and keep the
/// caller's alias in replies, including positional missing and duplicate items.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two enrolled members and a signed native connector"]
async fn ordinary_stats_find_unique_files_from_both_members() {
    let left_path = "/agents/files/left-note";
    let right_path = "/agents/files/right-note";
    let alias = "/shared/agents/files/right-note";
    let absent = "/agents/files/absent";
    let empty = "/agents/files/empty-file";
    let sparse = "/agents/files/sparse";
    let size = 64 * 1024 * 1024u64;
    let [mut left, mut right] = enroll_reader(
        true,
        &[
            DIRECTORY, left_path, right_path, alias, absent, empty, sparse,
        ],
    )
    .await;
    for (disk, name, bytes) in [
        (&left.host.disk, "left-note", b"left".as_slice()),
        (&right.host.disk, "right-note", b"right side".as_slice()),
        (&right.host.disk, "empty-file", b"".as_slice()),
    ] {
        std::fs::write(disk.join(name), bytes).unwrap();
    }
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::File::create(right.host.disk.join("sparse")).unwrap();
        file.seek(SeekFrom::Start(size - 1)).unwrap();
        file.write_all(b"z").unwrap();
    }
    for client in [&mut left.client, &mut right.client] {
        // The two independently applied relationship graphs must both contain the
        // grants before checking the file attributes.
        let until = Instant::now() + BUDGET;
        loop {
            let res = client
                .rpc()
                .batch_stat(BatchStatRequest {
                    paths: vec![
                        left_path.into(),
                        right_path.into(),
                        alias.into(),
                        absent.into(),
                        right_path.into(),
                        empty.into(),
                    ],
                    ..Default::default()
                })
                .await;
            match res {
                Err(e) if e.code() == tonic::Code::PermissionDenied && Instant::now() < until => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                response => {
                    let items = response.unwrap().into_inner().results;
                    assert_eq!(items.len(), 6);
                    for (i, path, size) in [
                        (0, left_path, 4),
                        (1, right_path, 10),
                        (2, alias, 10),
                        (4, right_path, 10),
                        (5, empty, 0),
                    ] {
                        let item = &items[i];
                        assert!(item.found, "{path}: {item:?}");
                        assert_eq!((item.path.as_str(), item.size), (path, size));
                        let stat = client.stat(path, "").await.unwrap();
                        assert!(stat.found && !stat.is_error, "{path}: {stat:?}");
                        assert_eq!((stat.path.as_str(), stat.size), (path, size));
                    }
                    assert!(!items[3].found);
                    break;
                }
            }
        }
        let read = client
            .rpc()
            .read(ReadRequest {
                path: alias.into(),
                offset: 6,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!read.is_error);
        assert_eq!(read.content, b"side");
        let items = [
            (sparse, size - 1, 1),
            (absent, 0, 0),
            (right_path, u64::MAX, 2),
            (empty, 0, 4),
            (sparse, size - 1, 1),
        ];
        let ranges = client
            .rpc()
            .batch_read(BatchReadRequest {
                items: items
                    .into_iter()
                    .map(|(path, offset, length)| BatchReadItemRequest {
                        path: path.into(),
                        offset,
                        length: Some(length),
                    })
                    .collect(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .results;
        assert_eq!(ranges.len(), 5);
        for (i, expected) in [(0, b"z".as_slice()), (2, b""), (3, b""), (4, b"z")] {
            assert!(!ranges[i].is_error, "item {i}: {:?}", ranges[i]);
            assert_eq!(ranges[i].content, expected);
        }
        assert!(ranges[1].is_error && ranges[1].content.is_empty());
    }
    let parked = right.host.root.path().join("parked");
    std::fs::rename(&right.host.disk, &parked).unwrap();
    let error = left
        .client
        .rpc()
        .batch_stat(BatchStatRequest {
            paths: vec![absent.into()],
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    let offline = left
        .client
        .rpc()
        .read(ReadRequest {
            path: right_path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(offline.is_error && offline.content.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&offline.error_payload).unwrap();
    assert_ne!(
        error["code"],
        contracts::RpcErrorCode::FileNotFound as i32,
        "offline disk reported absent"
    );
    std::fs::rename(parked, &right.host.disk).unwrap();
    assert!(left.client.stat(right_path, "").await.unwrap().found);
    std::fs::write(right.host.disk.join("right-note"), b"replaced").unwrap();
    assert_eq!(left.client.read_file(alias, "").await.unwrap(), b"replaced");
}
