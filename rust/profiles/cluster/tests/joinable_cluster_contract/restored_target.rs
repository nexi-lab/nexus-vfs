use super::{common, env, stopped_mounts, Daemon, BUDGET};
use std::fs;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_parent_serves_only_its_original_target_history() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let mut env = env(data.to_str().unwrap(), id.to_str().unwrap(), &address);
    // A grant names its target volume in an owned mount namespace, which the
    // previous release cannot read.
    env.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
    let start = || Daemon::spawn(&["--bind-addr", &address], &env);
    let connect = || common::ZoneRuntime::dial_ready(port, BUDGET);
    let path = "/books/transcript";

    {
        let mut daemon = start();
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut rt = connect().await;
        common::after_election(BUDGET, async || {
            rt.zone_create("anchor", "create-anchor", "").await
        })
        .await
        .unwrap();
        common::after_election(BUDGET, async || {
            rt.zone_mount("root", "/anchor", "anchor", "anchor", "")
                .await
        })
        .await
        .unwrap();
    }
    // Both histories inherit this parent identity. The books group is created after the split.
    let seed = tmp.path().join("seed");
    fs::rename(&data, &seed).unwrap();
    let mut origins = Vec::new();
    for edition in ["first", "second"] {
        common::copy_stopped_data(&seed, &data);
        let mut daemon = start();
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut rt = connect().await;
        common::after_election(BUDGET, async || {
            rt.zone_create("books", "create-books", "").await
        })
        .await
        .unwrap();
        let receipt = common::after_election(BUDGET, async || {
            rt.zone_mount("root", "/books", "books", "publish", "")
                .await
        })
        .await
        .unwrap();
        let mut files = common::Vfs::dial_ready(port, BUDGET).await;
        files.create_stream(path, "").await.unwrap();
        assert_eq!(
            files
                .stream_write(path, edition.as_bytes(), "")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            files.stream_read_at(path, 0, "").await.unwrap().data,
            edition.as_bytes()
        );
        drop((files, rt));
        daemon.stop().await;

        let root = stopped_mounts(&data, &env, "root");
        let row = root["published_mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["path"] == "/books")
            .unwrap()
            .clone();
        origins.push((root["parent_id"].clone(), row, receipt));
        fs::rename(&data, tmp.path().join(edition)).unwrap();
    }
    let [(parent, first, receipt), (second_parent, second, _)] = origins.try_into().unwrap();
    assert!(parent.is_string());
    assert_eq!(parent, second_parent);
    assert!(first["metadata_blake3"].is_string());
    assert_eq!(first["metadata_blake3"], second["metadata_blake3"]);
    assert!(first["grant"]["target_id"].is_string() && second["grant"]["target_id"].is_string());
    assert_ne!(first["grant"]["target_id"], second["grant"]["target_id"]);

    fs::rename(tmp.path().join("first"), &data).unwrap();
    let original = tmp.path().join("original-books");
    let books = data.join("books");
    fs::rename(&books, &original).unwrap();
    let second_target = tmp.path().join("second/books");
    fs::rename(&second_target, &books).unwrap();
    {
        let mut daemon = start();
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut rt = connect().await;
        let mut replay = common::after_election(BUDGET, async || {
            rt.zone_mount("root", "/books", "books", "publish", "")
                .await
        })
        .await
        .unwrap();
        assert!(replay.replayed);
        replay.replayed = false;
        assert_eq!(replay, receipt);

        // The grant names the first edition's volume. The replica now under
        // this name is another volume, so the mount's target is not on this
        // node, and a request without an agent certificate goes no further.
        let mut files = common::Vfs::dial_ready(port, BUDGET).await;
        let refused = files.stat(path, "").await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
        assert!(
            refused
                .message()
                .contains("original agent identity unavailable for the published mount"),
            "{refused}"
        );
        assert!(
            files.create_stream(path, "").await.is_err(),
            "opened the substitute mailbox"
        );
        assert!(
            files.stream_write(path, b"unconfirmed", "").await.is_err(),
            "appended to the substitute mailbox"
        );
        if let Ok(read) = files.stream_read_at(path, 0, "").await {
            assert!(read.is_error, "read from the substitute mailbox");
        }
    }
    fs::rename(&books, &second_target).unwrap();
    fs::rename(&original, &books).unwrap();
    fs::rename(&data, tmp.path().join("first")).unwrap();
    for edition in ["first", "second"] {
        let recovered = tmp.path().join(edition);
        let mut launch = super::env(recovered.to_str().unwrap(), id.to_str().unwrap(), &address);
        launch.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
        let mut daemon = Daemon::spawn(&["--bind-addr", &address], &launch);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut files = common::Vfs::dial_ready(port, BUDGET).await;
        files.create_stream(path, "").await.unwrap();
        assert_eq!(
            files.stream_read_at(path, 0, "").await.unwrap().data,
            edition.as_bytes()
        );
        assert_eq!(
            files
                .stream_write(path, b"after recovery", "")
                .await
                .unwrap(),
            1
        );
    }
}
