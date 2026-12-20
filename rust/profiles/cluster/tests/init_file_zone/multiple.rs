use super::{common, mint_reader, operator, serve_mounts};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_file_zones_and_aliases_survive_a_restart() {
    const BUDGET: Duration = Duration::from_secs(60);
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let data = home.join("node");
    let output = operator(home, &data)
        .args(["init-file-zone", "alpha", "beta"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let receipts: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0]["zone"], "alpha");
    assert_eq!(receipts[1]["zone"], "beta");
    assert_eq!(receipts[0]["node_id"], receipts[1]["node_id"]);
    assert_ne!(receipts[0]["publication"], receipts[1]["publication"]);
    let serve = |address: &str| {
        serve_mounts(
            home,
            &data,
            "alpha,beta",
            "/first=alpha,/second=beta",
            address,
        )
    };
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let mut daemon = serve(&address);
    daemon.wait_ready(BUDGET).await.unwrap();
    drop(daemon);
    let agent = mint_reader(home, &data);
    let mut daemon = serve(&address);
    daemon.wait_ready(BUDGET).await.unwrap();
    let tls = nexus_raft::node_storage::host_directory(&data)
        .unwrap()
        .join("tls");
    let mut runtime = common::ZoneRuntime::dial_tls(
        port,
        &std::fs::read(tls.join("ca.pem")).unwrap(),
        &std::fs::read(tls.join("node.pem")).unwrap(),
        &std::fs::read(tls.join("node-key.pem")).unwrap(),
        BUDGET,
    )
    .await;
    let alias = runtime
        .zone_mount("root", "/alias", "alpha", "publish-test-alias", "")
        .await
        .unwrap();
    assert_eq!(alias.mount.unwrap().i_links_count, 2);
    let mut client = common::Vfs::connect_as_agent(port, &agent, BUDGET).await;
    client
        .write_file("/first/probe", b"first", "")
        .await
        .unwrap();
    client
        .write_file("/second/probe", b"second", "")
        .await
        .unwrap();
    assert_eq!(
        client.read_file("/alias/probe", "").await.unwrap(),
        b"first"
    );
    client
        .write_file("/alias/probe", b"updated first", "")
        .await
        .unwrap();
    assert_eq!(
        client.read_file("/second/probe", "").await.unwrap(),
        b"second"
    );
    drop((client, runtime, daemon));

    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let mut daemon = serve(&address);
    daemon.wait_ready(BUDGET).await.unwrap();
    let mut client = common::Vfs::connect_as_agent(port, &agent, BUDGET).await;
    for (path, zone, bytes) in [
        ("/first/probe", "alpha", b"updated first".as_slice()),
        ("/alias/probe", "alpha", b"updated first".as_slice()),
        ("/second/probe", "beta", b"second".as_slice()),
    ] {
        let row = client.stat(path, "").await.unwrap();
        assert!(row.found && !row.is_error);
        assert_eq!(row.zone_id, zone);
        assert_eq!(row.size, bytes.len() as i64);
        assert_eq!(client.read_file(path, "").await.unwrap(), bytes);
    }
    for receipt in receipts {
        let result = operator(home, &data)
            .args([
                "--bind-addr",
                &address,
                "file-publication",
                receipt["zone"].as_str().unwrap(),
                "--expect",
                receipt["publication"].as_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn invalid_zone_sets_leave_the_destination_available() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("node");
    for zones in [
        &[][..],
        &["alpha", "alpha"][..],
        &["alpha", "root"][..],
        &["alpha", "--native", "alpha"][..],
        &["--native", "disks", "--native", "disks"][..],
        &["--native", "root"][..],
    ] {
        let result = operator(root.path(), &data)
            .arg("init-file-zone")
            .args(zones)
            .output()
            .unwrap();
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(!data.exists());
    }
}

#[test]
fn native_only_founder_reports_distinct_physical_targets() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let result = operator(home, &home.join("node"))
        .args(["init-file-zone", "--native", "left", "--native", "right"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let rows: Vec<serde_json::Value> = std::str::from_utf8(&result.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    let ids: Vec<_> = rows
        .iter()
        .zip(["left", "right"])
        .map(|(row, expected)| {
            assert_eq!(row["zone"], expected);
            assert!(row.get("publication").is_none());
            uuid::Uuid::parse_str(row["native_target"].as_str().unwrap()).unwrap()
        })
        .collect();
    assert_ne!(ids[0], ids[1]);
    assert_eq!(rows[0]["node_id"], rows[1]["node_id"]);
}
