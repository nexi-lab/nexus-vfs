//! Operator admission and concurrent installation into an unused data directory.
mod common;

use std::{
    path::Path,
    process::{Command, Stdio},
};

fn initialize(root: &Path, data: &Path) -> Command {
    let mut cmd = Command::new(
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into()),
    );
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("NEXUS_") {
            cmd.env_remove(key);
        }
    }
    cmd.arg("--data-dir")
        .arg(data)
        .arg("--identity-dir")
        .arg(root.join("identity"))
        .args(["init-file-zone", "library"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

#[test]
fn concurrent_initializers_install_one_complete_founder() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let first = initialize(root.path(), &data).spawn().unwrap();
    let second = initialize(root.path(), &data).spawn().unwrap();
    let replies = [first, second].map(|p| p.wait_with_output().unwrap());
    let winners: Vec<_> = replies.iter().filter(|r| r.status.success()).collect();
    assert_eq!(winners.len(), 1, "{replies:?}");
    let receipt: serde_json::Value = serde_json::from_slice(&winners[0].stdout).unwrap();
    let winner = nexus_raft::distributed_coordinator::read_node_id(&data)
        .unwrap()
        .unwrap();
    assert_eq!(receipt["node_id"], winner.to_string());
    assert_eq!(receipt["zone"], "library");
    assert!(uuid::Uuid::parse_str(receipt["publication"].as_str().unwrap()).is_ok());
    assert!(nexus_raft::raft::ZonePersistence::looks_like_zone_dir(
        &data.join("library")
    ));
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert_eq!(
        nexus_raft::distributed_coordinator::read_node_id(&data).unwrap(),
        Some(winner)
    );
}

#[test]
fn existing_directories_and_returning_members_are_preserved() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir(&data).unwrap();
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert_eq!(data.read_dir().unwrap().count(), 0);
    let old = data.join("external");
    std::fs::write(&old, b"previous volume").unwrap();
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert_eq!(std::fs::read(old).unwrap(), b"previous volume");
    let new = root.path().join("new");
    let mut joining = initialize(root.path(), &new);
    joining.env("NEXUS_PEERS", "127.0.0.1:12345");
    assert!(!joining.status().unwrap().success());
    assert!(!new.exists());
    common::declare_voter(&root.path().join("identity"), "library");
    assert!(!initialize(root.path(), &new).status().unwrap().success());
    assert!(!new.exists());
}

#[tokio::test]
async fn retry_reclaims_an_interrupted_founder_before_publishing() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let identity = root.path().join("identity");
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    let mut first = common::Daemon::spawn_binary(
        &binary,
        &["init-file-zone", "library"],
        &[
            ("NEXUS_DATA_DIR", data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
            ("NEXUS_PEERS", ""),
            ("RUST_LOG", "info"),
        ],
    );
    first
        .wait_for_log(
            "Zone 'library' registered",
            std::time::Duration::from_secs(30),
        )
        .await
        .unwrap();
    drop(first);
    let slot = root.path().join(".nexus-founder-work/slot");
    assert!(slot.join("data/library/raft").is_dir());
    assert!(!data.exists());
    let interrupted_id = nexus_raft::distributed_coordinator::read_node_id(&slot.join("data"))
        .unwrap()
        .unwrap();
    let result = initialize(root.path(), &data).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!slot.join("data").exists());
    let installed = nexus_raft::distributed_coordinator::read_node_id(&data)
        .unwrap()
        .unwrap();
    assert_ne!(installed, interrupted_id);
}

#[test]
fn a_foreign_staging_slot_is_preserved() {
    let root = tempfile::tempdir().unwrap();
    let slot = root.path().join(".nexus-founder-work/slot");
    std::fs::create_dir_all(slot.join("data")).unwrap();
    std::fs::write(slot.join("owner"), []).unwrap();
    std::fs::write(slot.join("data/record"), b"existing").unwrap();
    let data = root.path().join("data");
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert!(!data.exists());
    assert_eq!(
        std::fs::read(slot.join("data/record")).unwrap(),
        b"existing"
    );
}
