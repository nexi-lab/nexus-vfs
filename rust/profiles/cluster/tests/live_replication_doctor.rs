//! The live doctor must inspect a resident replica before reporting health.
mod common;

use common::{cli, free_port_pair, Daemon, LOG_FILTER};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_health_requires_observed_replication_facts() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let identity = temp.path().join("identity");
    std::fs::create_dir(&data).unwrap();
    let data = data.to_str().unwrap();
    let address = format!("127.0.0.1:{}", free_port_pair());
    let env = [
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
        ("NEXUS_BIND_ADDR", &address),
        ("NEXUS_ADVERTISE_ADDR", &address),
        ("RUST_LOG", LOG_FILTER),
    ];
    let doctor = |extra: &[&str]| {
        let mut args = vec!["doctor", "--live", "--data-dir", data];
        args.extend_from_slice(extra);
        cli(&env, &args)
    };
    let (ok, stdout, stderr) = doctor(&["--no-tls"]);
    assert!(
        !ok && stdout.contains("No resident replica supplied replication facts"),
        "{stdout}{stderr}"
    );

    let mut founder = Daemon::spawn(&["--cluster-init", "doctor-test"], &env);
    founder.wait_ready(Duration::from_secs(60)).await.unwrap();
    let (ok, stdout, stderr) = doctor(&["--zone", "doctor-test"]);
    assert!(
        ok && stdout.contains("1 inspected") && stdout.contains("Replication looks healthy"),
        "{stdout}{stderr}"
    );
    let (ok, stdout, stderr) = doctor(&["--zone", "missing-zone"]);
    assert!(
        !ok && stdout.contains("missing-zone")
            && stdout.contains("LocalNotFound")
            && stdout.contains("0 inspected")
            && stdout.contains("No resident replica supplied replication facts"),
        "{stdout}{stderr}"
    );

    // An inactive zone can leave a database path visible to local discovery.
    // The running daemon still owns the answer about residency.
    let old_raft = temp.path().join("data/missing-zone/raft");
    std::fs::create_dir_all(&old_raft).unwrap();
    std::fs::File::create(old_raft.join("raft.redb")).unwrap();
    let (ok, stdout, stderr) = doctor(&[]);
    assert!(
        ok && stdout.contains("LocalNotFound") && stdout.contains("Replication looks healthy"),
        "{stdout}{stderr}"
    );
}
