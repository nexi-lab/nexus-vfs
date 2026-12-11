//! Reopen the original parent and target after stopping a process on either side
//! of the target reference commit.
#![cfg(all(feature = "grpc", has_protos))]

use nexus_raft::raft::{Command, CommandResult};
use nexus_raft::ZoneManager;
use std::path::Path;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DISK: &str = "NEXUS_TEST_INTERRUPTED_MOUNT_DISK";
const CUT: i32 = 73;
const PARENT: &str = "parent";
const TARGET: &str = "target";

fn open(path: &Path) -> Arc<ZoneManager> {
    ZoneManager::new(
        "mount-test",
        path.to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
    )
    .unwrap()
}

fn wait_for_leaders(manager: &ZoneManager) {
    for zone in [PARENT, TARGET] {
        let node = manager.get_zone(zone).unwrap().consensus_node();
        let until = Instant::now() + Duration::from_secs(15);
        while !node.is_leader() {
            assert!(Instant::now() < until, "no election in {zone}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn exercise(cut_before_target: bool, name: &str) {
    if let Some(path) = std::env::var_os(DISK) {
        let manager = open(Path::new(&path));
        let parent = manager.create_zone(PARENT).unwrap();
        manager.create_zone(TARGET).unwrap();
        wait_for_leaders(&manager);
        manager.mount(PARENT, "/original", TARGET, true).unwrap();
        assert_eq!(manager.get_links_count(TARGET).unwrap(), Some(1));
        if cut_before_target {
            parent.consensus_node().register_apply_observer(Arc::new(|entry| {
                if matches!(entry.command, Command::SetMetadata { key, .. } if key == "/joining")
                    && matches!(entry.result, CommandResult::Success | CommandResult::Value(_)) {
                    process::exit(CUT);
                }
            }));
        }
        manager.mount(PARENT, "/joining", TARGET, true).unwrap();
        assert!(
            !cut_before_target,
            "the parent commit did not trigger the cut"
        );
        process::exit(CUT);
    }

    let disk = tempfile::tempdir().unwrap();
    let child = process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(DISK, disk.path())
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(CUT),
        "{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );

    let manager = open(disk.path());
    wait_for_leaders(&manager);
    let parent = manager.get_zone(PARENT).unwrap();
    for key in ["/original", "/joining"] {
        assert!(parent.get_metadata(key).unwrap().is_some(), "missing {key}");
    }
    let before = manager.get_links_count_linearizable(TARGET).unwrap();
    assert_eq!(before, Some(if cut_before_target { 1 } else { 2 }));
    let replay = manager.mount(PARENT, "/joining", TARGET, true);
    let after = manager.get_links_count_linearizable(TARGET).unwrap();
    manager.shutdown();
    replay.unwrap();
    assert_eq!(
        after,
        Some(2),
        "two visible mounts require two target references after replay"
    );
}

#[test]
fn replay_after_parent_commit_counts_both_mounts() {
    exercise(true, "replay_after_parent_commit_counts_both_mounts");
}

#[test]
fn replay_after_completed_mount_keeps_both_references() {
    exercise(false, "replay_after_completed_mount_keeps_both_references");
}
