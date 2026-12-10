use super::{common, isolated_command, mint_agent};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn reports_ambiguous_external_files_from_a_released_daemon() {
    let previous =
        PathBuf::from(std::env::var_os("NEXUS_FILE_PRIOR_BINARY").expect("released binary"));
    let home = tempfile::tempdir().unwrap();
    let data = home.path().join("node");
    let command = |bin: &Path| {
        let mut cmd = isolated_command(bin, home.path());
        cmd.arg("--data-dir").arg(&data);
        cmd
    };
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let boot = || {
        let child = command(&previous)
            .args([
                "--bind-addr",
                &address,
                "--advertise-addr",
                &address,
                "--cluster-init",
                "alpha,beta",
                "--cluster-init-mount",
                "/alpha=alpha,/beta=beta",
            ])
            .spawn()
            .unwrap();
        common::Daemon::from_child(child)
    };
    let budget = Duration::from_secs(60);
    let mut first = boot();
    first.wait_ready(budget).await.unwrap();
    drop(first);
    let agent = mint_agent(command(&previous));
    let mut daemon = boot();
    daemon.wait_ready(budget).await.unwrap();
    let mut client = common::Vfs::connect_as_agent(port, &agent, budget).await;
    client
        .write_file("/alpha/probe", b"first", "")
        .await
        .unwrap();
    client
        .write_file("/beta/probe", b"final", "")
        .await
        .unwrap();
    client
        .write_file("/alpha/solo", b"single", "")
        .await
        .unwrap();
    let reference = client.stat("/alpha/probe", "").await.unwrap().content_id;
    assert_eq!(
        client.read_file("/alpha/probe", "").await.unwrap(),
        b"final"
    );
    assert_eq!(client.read_file("/beta/probe", "").await.unwrap(), b"final");
    let doctor = || {
        command(Path::new(common::bin()))
            .args(["doctor", "--file-origins"])
            .output()
            .unwrap()
    };
    let locked = doctor();
    assert!(
        !locked.status.success() && locked.stdout.is_empty(),
        "{locked:?}"
    );
    drop((client, daemon));
    let inspect = || {
        let output = doctor();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let report = inspect();
    assert_eq!(report, inspect());
    let groups = report["shared_external_references"].as_object().unwrap();
    let claims = groups[&reference].as_array().unwrap();
    assert_eq!(claims.len(), 2, "{claims:?}");
    for (claim, zone) in claims.iter().zip(["alpha", "beta"]) {
        assert_eq!(claim["zone"], zone);
        assert_eq!(claim["path"], "/probe");
        assert_eq!(claim["size"], 5);
        assert_eq!(claim["last_writer_address"], address);
    }
    assert!(!groups.keys().any(|key| key.contains("solo")));
    let zones = report["replicas"].as_array().unwrap();
    for name in ["alpha", "beta"] {
        let replica = zones.iter().find(|point| point["zone"] == name).unwrap();
        assert!(replica["file_publication"].is_null());
    }
    let mut daemon = boot();
    daemon.wait_ready(budget).await.unwrap();
    let mut client = common::Vfs::connect_as_agent(port, &agent, budget).await;
    for path in ["/alpha/probe", "/beta/probe"] {
        assert_eq!(client.read_file(path, "").await.unwrap(), b"final");
    }
    assert_eq!(
        client.read_file("/alpha/solo", "").await.unwrap(),
        b"single"
    );
}
