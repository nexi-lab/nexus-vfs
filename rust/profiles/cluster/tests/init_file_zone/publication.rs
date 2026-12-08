use super::{common, initialize, mint_reader, operator};
use std::{path::Path, process::Output, time::Duration};

const ZONE: &str = "library";
const BUDGET: Duration = Duration::from_secs(60);

fn inspect(root: &Path, data: &Path, address: &str, expected: Option<&str>) -> Output {
    let mut cmd = operator(root, data);
    cmd.args(["--bind-addr", address, "file-publication", ZONE]);
    if let Some(expected) = expected {
        cmd.args(["--expect", expected]);
    }
    cmd.output().unwrap()
}

#[tokio::test]
async fn same_name_after_refounding_does_not_confirm_a_retired_publication() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let data = home.join("node");
    let init = initialize(home, &data).output().unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    let expected = receipt["publication"].as_str().unwrap();
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let boot = |force: bool| {
        let mut cmd = operator(home, &data);
        cmd.env("RUST_LOG", common::LOG_FILTER).args([
            "--bind-addr",
            &address,
            "--advertise-addr",
            &address,
            "--cluster-init",
            "directory,library",
            "--cluster-init-mount",
            "/agents=directory,/conversations=directory,/sessions=directory,/shared=library",
        ]);
        if force {
            cmd.arg("--force");
        }
        common::Daemon::from_child(cmd.spawn().unwrap())
    };
    let mut original = boot(false);
    original.wait_ready(BUDGET).await.unwrap();
    drop(original);
    let agent = mint_reader(home, &data);
    let mut original = boot(false);
    original.wait_ready(BUDGET).await.unwrap();
    let confirmed = inspect(home, &data, &address, Some(expected));
    assert!(
        confirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    let observed: serde_json::Value = serde_json::from_slice(&confirmed.stdout).unwrap();
    assert_eq!(observed["publication"], expected);
    assert_eq!(observed["zone"], ZONE);
    let wrong = uuid::Uuid::now_v7().to_string();
    let mismatch = inspect(home, &data, &address, Some(&wrong));
    assert!(!mismatch.status.success() && mismatch.stdout.is_empty());
    let reason = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        reason.contains(expected) && reason.contains(&wrong),
        "{reason}"
    );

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
    let second = runtime
        .zone_mount("root", "/second", ZONE, "publish-original", "")
        .await
        .unwrap();
    assert_eq!(second.mount.unwrap().i_links_count, 2);
    let mut client = common::Vfs::connect_as_agent(port, &agent, BUDGET).await;
    let payload = b"same publication through either alias";
    client
        .write_file("/second/report", payload, "")
        .await
        .unwrap();
    for (path, operation, remaining) in [
        ("/second", "withdraw-original", 1),
        ("/shared", "withdraw-shared", 0),
    ] {
        let released = runtime
            .zone_unmount("root", path, operation, "")
            .await
            .unwrap();
        let mount = released.mount.unwrap();
        assert_eq!(mount.target_zone_id, ZONE);
        assert_eq!(mount.i_links_count, remaining);
        if remaining == 1 {
            assert_eq!(
                client.read_file("/shared/report", "").await.unwrap(),
                payload
            );
        }
    }
    let gone = runtime
        .zone_deprovision(ZONE, "retire-original", "")
        .await
        .unwrap();
    assert_eq!(gone.outcome, "DEPROVISIONED");
    drop((client, runtime, original));

    let mut replacement = boot(true);
    replacement.wait_ready(BUDGET).await.unwrap();
    let current = inspect(home, &data, &address, None);
    assert!(
        current.status.success(),
        "{}",
        String::from_utf8_lossy(&current.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&current.stdout).unwrap();
    assert_eq!(result, serde_json::json!({"zone":ZONE,"publication":null}));
    let refused = inspect(home, &data, &address, Some(expected));
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let reason = String::from_utf8_lossy(&refused.stderr);
    assert!(
        reason.contains("no selected file publication") && reason.contains(expected),
        "{reason}"
    );
}
