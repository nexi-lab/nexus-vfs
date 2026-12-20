use super::{common, mint_reader, operator};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn a_native_subtree_retains_its_disk_beneath_an_independent_file_volume() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let data = home.join("node");
    let disk = home.join("disk");
    std::fs::create_dir(&disk).unwrap();
    let ledger = disk.join("ledger");
    std::fs::write(&ledger, b"first disk revision").unwrap();
    let (plugins, trust) = common::plugins::signed_connector(home);
    let created = operator(home, &data)
        .args(["init-file-zone", "alpha", "beta"])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let driver = format!(
        "local-connector:disks:/alpha/files:{}",
        serde_json::json!({"local_root": disk})
    );
    let serve = || {
        common::Daemon::from_child(
            operator(home, &data)
                .env("RUST_LOG", common::LOG_FILTER)
                .env("NEXUS_LOCAL_TRUSTED_KEYS_DIR", &trust)
                .args([
                    "--bind-addr",
                    &address,
                    "--advertise-addr",
                    &address,
                    "--cluster-init",
                    "alpha,beta,disks",
                    "--cluster-init-mount",
                    "/alpha=alpha,/beta=beta,/disk=disks",
                    "--cluster-init-subtree",
                    "/alpha/files=disks:/native",
                    "--mount-driver",
                    &driver,
                ])
                .arg("--plugin-dir")
                .arg(&plugins)
                .spawn()
                .unwrap(),
        )
    };
    let budget = Duration::from_secs(60);
    let mut daemon = serve();
    daemon.wait_ready(budget).await.unwrap();
    drop(daemon);
    let reader = mint_reader(home, &data);

    for (first, native_bytes) in [
        (true, b"first disk revision".as_slice()),
        (false, b"disk changed while stopped".as_slice()),
    ] {
        if !first {
            std::fs::write(&ledger, native_bytes).unwrap();
        }
        let mut daemon = serve();
        daemon.wait_ready(budget).await.unwrap();
        let mut client = common::Vfs::connect_as_agent(port, &reader, budget).await;
        for (path, zone, bytes) in [
            ("/alpha/ledger", "alpha", b"alpha".as_slice()),
            ("/beta/ledger", "beta", b"bravo".as_slice()),
        ] {
            if first {
                client.write_file(path, bytes, "").await.unwrap();
            }
            let row = client.stat(path, "").await.unwrap();
            assert!(row.found && !row.is_error);
            assert_eq!(row.zone_id, zone);
        }
        for (path, bytes) in [
            ("/alpha/ledger", b"alpha".as_slice()),
            ("/beta/ledger", b"bravo".as_slice()),
            ("/alpha/files/ledger", native_bytes),
            ("/disk/native/ledger", native_bytes),
        ] {
            assert_eq!(client.read_file(path, "").await.unwrap(), bytes, "{path}");
        }
        assert_eq!(std::fs::read(&ledger).unwrap(), native_bytes);
    }
}
