//! Compare independent stopped images with the versions observed over gRPC.
use super::*;

#[tokio::test]
async fn stopped_backup_identifies_its_own_version_after_a_same_size_overwrite() {
    let budget = std::time::Duration::from_secs(60);
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("node");
    let backup = root.path().join("backup");
    let init = initialize(root.path(), &data).output().unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    let zone = "library";
    assert_eq!(
        file_records(root.path(), &data, zone)["files"],
        serde_json::json!([])
    );
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let serve = || serve_mount(root.path(), &data, zone, &address);
    let mut founder = serve();
    founder.wait_ready(budget).await.unwrap();
    drop(founder);
    let agent = mint_reader(root.path(), &data);

    let publish = async |body: &[u8]| {
        let mut founder = serve();
        founder.wait_ready(budget).await.unwrap();
        let live = operator(root.path(), &data)
            .args(["doctor", "--zone", zone, "--file-records"])
            .output()
            .unwrap();
        assert!(!live.status.success(), "live zone unexpectedly opened");
        let mut client = common::Vfs::connect_as_agent(port, &agent, budget).await;
        client.write_file("/shared/report", body, "").await.unwrap();
        assert_eq!(client.read_file("/shared/report", "").await.unwrap(), body);
        let head = client.stat("/shared/report", "").await.unwrap();
        assert!(head.found && !head.is_error);
        drop(client);
        founder.stop().await;
        head
    };
    let first = publish(b"first draft").await;
    common::copy_stopped_data(&data, &backup);
    let second = publish(b"final draft").await;

    let [old, current] = [&backup, &data].map(|source| {
        let files = [
            source.join(zone).join("sm"),
            source.join(zone).join("raft/raft.redb"),
        ];
        let before = files.each_ref().map(|file| std::fs::read(file).unwrap());
        let inventory = file_records(root.path(), source, zone);
        for (file, original) in files.iter().zip(before) {
            assert!(
                std::fs::read(file).unwrap() == original,
                "doctor changed {}",
                file.display()
            );
        }
        inventory
    });
    for (observed, head) in [&old, &current].into_iter().zip([first, second]) {
        assert_eq!(observed["source"]["publication"], receipt["publication"]);
        let rows = observed["files"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["path"], "/report");
        assert_eq!(rows[0]["size"], 11);
        assert_eq!(rows[0]["content_id"], head.content_id);
        assert_eq!(rows[0]["gen"], head.gen);
        assert_eq!(rows[0]["metadata_blake3"].as_str().unwrap().len(), 64);
    }
    assert!(
        current["source"]["local_applied_index"].as_u64().unwrap()
            > old["source"]["local_applied_index"].as_u64().unwrap()
    );
    assert_ne!(current["files"][0]["gen"], old["files"][0]["gen"]);
    assert_ne!(
        current["files"][0]["metadata_blake3"],
        old["files"][0]["metadata_blake3"]
    );
}
