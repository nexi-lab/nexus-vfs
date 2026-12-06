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
    let [mut left, mut right] = enroll_reader(
        true,
        &[DIRECTORY, left_path, right_path, alias, absent, empty],
    )
    .await;
    for (disk, name, bytes) in [
        (&left.host.disk, "left-note", b"left".as_slice()),
        (&right.host.disk, "right-note", b"right side".as_slice()),
        (&right.host.disk, "empty-file", b"".as_slice()),
    ] {
        std::fs::write(disk.join(name), bytes).unwrap();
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
    std::fs::rename(parked, &right.host.disk).unwrap();
    assert!(left.client.stat(right_path, "").await.unwrap().found);
}
