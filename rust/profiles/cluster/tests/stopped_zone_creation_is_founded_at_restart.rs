//! Black-box E2E (#843): a node stopped while it creates a zone starts again.
//!
//! A creation completes a zone's history in `<zone>/.raft-staged` and installs
//! that directory as `<zone>/raft`. A node stopped before the installation
//! leaves the zone's directory without a history: empty, or holding the staged
//! one. The next start founds the zone in that directory.

mod common;

use std::time::Duration;

use common::{free_port_pair, Daemon, ZoneRuntime, LOG_FILTER};
use kernel::kernel::vfs_proto::zone_status_response::Presence;

const ZONE: &str = "books";
const BUDGET: Duration = Duration::from_secs(240);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_stopped_while_creating_its_zones_founds_them_at_the_next_start() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    // The local root, a declared zone and the control zone, each as a stop left it.
    let zones = [
        (contracts::ROOT_ZONE_ID, false),
        (ZONE, true),
        (contracts::CONTROL_ZONE_ID, true),
    ];
    for (zone, staged) in zones {
        let directory = data.join(zone);
        std::fs::create_dir_all(&directory).expect("zone directory");
        if staged {
            let staging = directory.join(".raft-staged");
            std::fs::create_dir(&staging).expect("staging directory");
            std::fs::write(staging.join("raft.redb"), b"stopped").expect("staged history");
        }
    }

    let port = free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let env = [
        ("NEXUS_DATA_DIR", data.to_str().expect("data path")),
        (
            "NEXUS_IDENTITY_DIR",
            identity.to_str().expect("identity path"),
        ),
        ("NEXUS_ADVERTISE_ADDR", address.as_str()),
        ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut node = Daemon::spawn(&["--bind-addr", &address], &env);
    node.wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("the node starts over the stopped creations");

    for (zone, _) in zones {
        let directory = data.join(zone);
        assert!(
            directory.join("raft").join("raft.redb").is_file(),
            "{zone} has no history"
        );
        assert!(
            !directory.join(".raft-staged").exists(),
            "{zone} keeps a staged history"
        );
    }
    let tls = data.join("tls");
    let read = |name: &str| std::fs::read(tls.join(name)).expect("node credential");
    let mut runtime = ZoneRuntime::dial_tls(
        port,
        &read("ca.pem"),
        &read("node.pem"),
        &read("node-key.pem"),
        BUDGET,
    )
    .await;
    let status = runtime.zone_status(ZONE, "").await.expect("zone status");
    assert_eq!(status.presence, i32::from(Presence::Resident));
}
