//! Drive a Nexus local connector through two published mounts of the same zone.
mod common;

use common::{free_port, Daemon, Vfs, LOG_FILTER};
use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, StatRequest};
use std::time::Duration;

use std::path::PathBuf;

const BUDGET: Duration = Duration::from_secs(60);

struct DiskHost {
    root: tempfile::TempDir,
    disk: PathBuf,
    port: u16,
}

impl DiskHost {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let disk = root.path().join("disk");
        let plugins = root.path().join("plugins");
        let trust = root.path().join("trust");
        for path in [&plugins, &trust, &disk] {
            std::fs::create_dir(path).unwrap();
        }
        let library = PathBuf::from(std::env::var_os("NEXUS_TEST_LOCAL_CONNECTOR").unwrap());
        let installed = plugins.join(library.file_name().unwrap());
        std::fs::copy(library, &installed).unwrap();
        common::search_plugin::sign_plugin(&installed, &trust);
        Self {
            root,
            disk,
            port: free_port(),
        }
    }

    async fn boot(&self) -> Daemon {
        let root = self.root.path();
        let data = root.join("data");
        let identity = root.join("identity");
        let plugins = root.join("plugins");
        let trust = root.join("trust");
        let addr = format!("127.0.0.1:{}", self.port);
        let connector = format!(
            "local-connector:library:/agents/files:{}",
            serde_json::json!({"local_root": self.disk})
        );
        let binary =
            std::env::var("NEXUS_TEST_DAEMON").unwrap_or_else(|_| common::bin().to_owned());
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
        daemon.wait_ready(BUDGET).await.unwrap();
        daemon
    }

    fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "supply the Nexus local-connector cdylib as NEXUS_TEST_LOCAL_CONNECTOR"]
async fn the_published_alias_reads_the_disk_file_reported_by_stat() {
    let host = DiskHost::new();
    let body = b"on the native disk";
    std::fs::write(host.disk.join("ledger"), body).unwrap();
    let _daemon = host.boot().await;
    let endpoint = host.endpoint();
    let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "supply the Nexus local-connector cdylib as NEXUS_TEST_LOCAL_CONNECTOR"]
async fn stat_and_read_agree_after_replacing_an_offline_disk_at_the_same_location() {
    let host = DiskHost::new();
    let saved = host.root.path().join("saved");
    let replacement = host.root.path().join("replacement");
    std::fs::create_dir(&replacement).unwrap();
    let first = b"old contents";
    let second = b"contents on the replacement disk";
    std::fs::write(replacement.join("ledger"), second).unwrap();
    let path = "/agents/files/ledger";
    let mut observations = Vec::new();
    for (boot, expected) in [first.as_slice(), second.as_slice(), first.as_slice()]
        .into_iter()
        .enumerate()
    {
        match boot {
            1 => {
                std::fs::rename(&host.disk, &saved).unwrap();
                std::fs::rename(&replacement, &host.disk).unwrap();
            }
            2 => {
                std::fs::rename(&host.disk, &replacement).unwrap();
                std::fs::rename(&saved, &host.disk).unwrap();
            }
            _ => {}
        }
        let _daemon = host.boot().await;
        let mut fs = Vfs::dial_ready(host.port, BUDGET).await;
        if boot == 0 {
            fs.write_file(path, first, "").await.unwrap();
        }
        let mut rpc = NexusVfsServiceClient::connect(host.endpoint())
            .await
            .unwrap();
        let stat = rpc
            .stat(StatRequest {
                path: path.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(
            !stat.is_error && stat.found,
            "boot {boot} Stat({path}): {stat:?}"
        );
        let body = fs.read_file(path, "").await.unwrap();
        assert_eq!(std::fs::read(host.disk.join("ledger")).unwrap(), expected);
        assert_eq!(body, expected, "boot {boot} Read({path})");
        observations.push((stat.size, body.len() as i64));
    }
    assert!(
        observations
            .iter()
            .all(|(advertised, read)| advertised == read),
        "Stat size and bytes read on A, B, A: {observations:?}"
    );
}
