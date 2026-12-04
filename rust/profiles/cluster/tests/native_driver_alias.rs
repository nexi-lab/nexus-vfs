//! Drive a Nexus local connector through two published mounts of the same zone.
mod common;

use common::{free_port, Daemon, Vfs, LOG_FILTER};
use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, StatRequest};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "supply the Nexus local-connector cdylib as NEXUS_TEST_LOCAL_CONNECTOR"]
async fn the_published_alias_reads_the_disk_file_reported_by_stat() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let plugins = tmp.path().join("plugins");
    let trust = tmp.path().join("trust");
    let disk = tmp.path().join("disk");
    for path in [&plugins, &trust, &disk] {
        std::fs::create_dir(path).unwrap();
    }
    let library = std::path::PathBuf::from(std::env::var_os("NEXUS_TEST_LOCAL_CONNECTOR").unwrap());
    let installed = plugins.join(library.file_name().unwrap());
    std::fs::copy(library, &installed).unwrap();
    common::search_plugin::sign_plugin(&installed, &trust);
    let body = b"on the native disk";
    std::fs::write(disk.join("ledger"), body).unwrap();
    let connector = format!(
        "local-connector:library:/agents/files:{}",
        serde_json::json!({"local_root": disk})
    );
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let endpoint = format!("http://{addr}");
    let binary = std::env::var("NEXUS_TEST_DAEMON").unwrap_or_else(|_| common::bin().to_owned());
    let mut daemon = Daemon::spawn_binary(
        &binary,
        &[
            "--bind-addr",
            &addr,
            "--cluster-init",
            "library",
            "--cluster-init-mount",
            "/shared=library",
            "--plugin-dir",
            plugins.to_str().unwrap(),
            "--mount-driver",
            &connector,
        ],
        &[
            ("NEXUS_DATA_DIR", data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
            ("NEXUS_ADVERTISE_ADDR", &addr),
            ("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()),
            ("NEXUS_NO_TLS", "true"),
            ("NEXUS_INSECURE_NO_AUTH", "true"),
            ("RUST_LOG", LOG_FILTER),
        ],
    );
    let budget = Duration::from_secs(60);
    daemon.wait_ready(budget).await.unwrap();
    let mut fs = Vfs::dial_ready(port, budget).await;
    let mut rpc = NexusVfsServiceClient::connect(endpoint.clone())
        .await
        .unwrap();
    let exports = nexus_raft::transport::call_discover_zones_rpc(&endpoint, None, 5)
        .await
        .unwrap();
    for (mount, subtree) in [("/agents", "/agents"), ("/shared", "/")] {
        assert!(
            exports.iter().any(|m| m.zone_id == "library"
                && m.mount_path == mount
                && m.target_subtree == subtree),
            "{exports:?}"
        );
    }
    for path in ["/agents/files/ledger", "/shared/agents/files/ledger"] {
        let stat = rpc
            .stat(StatRequest {
                path: path.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            !stat.is_error && stat.found && stat.size == body.len() as i64,
            "Stat({path}): {stat:?}"
        );
        let read = fs
            .read_file(path, "")
            .await
            .unwrap_or_else(|e| panic!("Read({path}): {e}"));
        assert_eq!(read, body, "Read({path})");
    }
}
