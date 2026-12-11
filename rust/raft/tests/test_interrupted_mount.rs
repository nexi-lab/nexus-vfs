//! Reopen the same parent and target after the mount process loses its reply at
//! a specific durable commit. The observer exits the child before the RPC returns.
#![cfg(all(feature = "grpc", has_protos))]

use nexus_raft::raft::{
    mount_parent, mount_references, prepare_file_founder, Command, CommandResult,
};
use nexus_raft::{node_storage, ZoneManager};
use std::{path::Path, process, sync::Arc, time::Duration};

const DISK: &str = "NEXUS_TEST_INTERRUPTED_MOUNT_DISK";
const CUT: i32 = 73;
const PARENT: &str = "parent";
const TARGET: &str = "target";

#[derive(Clone, Copy, PartialEq)]
enum Cut {
    PlainParent,
    PlainCompleted,
    Declaration,
    Grant,
}

impl Cut {
    fn uses_grants(self) -> bool {
        matches!(self, Self::Declaration | Self::Grant)
    }

    fn reached(self, command: &Command, result: &CommandResult) -> bool {
        match (self, command) {
            (Self::PlainParent, Command::SetMetadata { key, .. }) => {
                key == "/joining"
                    && matches!(result, CommandResult::Success | CommandResult::Value(_))
            }
            (Self::Declaration, Command::ParentMount(op)) => {
                matches!(op.as_ref(), mount_parent::Operation::Declare { path, .. } if path == "/joining")
                    && matches!(result, CommandResult::ParentMount(out) if out.status == mount_parent::Status::Pending)
            }
            (
                Self::Grant,
                Command::MountReference(mount_references::Operation::Transfer { change, .. }),
            ) => {
                matches!(change.effect, mount_references::Effect::Grant { .. })
            }
            _ => false,
        }
    }
}

fn open(path: &Path) -> Arc<ZoneManager> {
    let bind = "127.0.0.1:0";
    let path_str = path.to_str().unwrap();
    match node_storage::read_node_id(path).unwrap() {
        Some(id) => {
            ZoneManager::with_node_id("mount-test", id, path_str, vec![], bind, None, None, None)
        }
        None => ZoneManager::new("mount-test", path_str, vec![], bind, None),
    }
    .unwrap()
}

fn wait_for_leaders(manager: &ZoneManager) {
    for zone in [PARENT, TARGET] {
        assert!(
            manager
                .get_zone(zone)
                .unwrap()
                .wait_for_leader(Duration::from_secs(15)),
            "no election in {zone}"
        );
    }
}

fn interrupt_mount(path: &Path, cut: Cut) -> ! {
    if cut.uses_grants() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(prepare_file_founder(path, TARGET, None))
            .unwrap();
    }
    let manager = open(path);
    manager.create_zone(PARENT).unwrap();
    manager.create_zone(TARGET).unwrap();
    wait_for_leaders(&manager);
    manager.mount(PARENT, "/original", TARGET, true).unwrap();
    assert_eq!(manager.get_links_count(TARGET).unwrap(), Some(1));

    if cut != Cut::PlainCompleted {
        let observed = if cut == Cut::Grant { TARGET } else { PARENT };
        manager
            .get_zone(observed)
            .unwrap()
            .consensus_node()
            .register_apply_observer(Arc::new(move |entry| {
                if cut.reached(entry.command, entry.result) {
                    process::exit(CUT);
                }
            }));
    }
    manager.mount(PARENT, "/joining", TARGET, true).unwrap();
    assert!(
        cut == Cut::PlainCompleted,
        "mount completed without reaching the intended fault"
    );
    process::exit(CUT);
}

fn exercise(cut: Cut, name: &str) {
    if let Some(path) = std::env::var_os(DISK) {
        interrupt_mount(Path::new(&path), cut);
    }

    let disk = tempfile::tempdir().unwrap();
    let home = disk.path().join("node");
    let child = process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(DISK, &home)
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(CUT),
        "{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );

    let manager = open(&home);
    wait_for_leaders(&manager);
    let parent = manager.get_zone(PARENT).unwrap();
    assert!(parent.get_metadata("/original").unwrap().is_some());
    if !cut.uses_grants() {
        assert!(parent.get_metadata("/joining").unwrap().is_some());
    }
    let before = manager.get_links_count_linearizable(TARGET).unwrap();
    let expected_before = match cut {
        Cut::PlainParent | Cut::Declaration => 1,
        Cut::PlainCompleted | Cut::Grant => 2,
    };
    assert_eq!(before, Some(expected_before));
    manager.mount(PARENT, "/joining", TARGET, true).unwrap();
    let after = manager.get_links_count_linearizable(TARGET).unwrap();
    assert!(parent.get_metadata("/joining").unwrap().is_some());
    manager.shutdown();
    assert_eq!(
        after,
        Some(2),
        "two visible mounts require two target references after replay"
    );
}

#[test]
fn replay_after_parent_commit_counts_both_mounts() {
    exercise(
        Cut::PlainParent,
        "replay_after_parent_commit_counts_both_mounts",
    );
}

#[test]
fn replay_after_completed_mount_keeps_both_references() {
    exercise(
        Cut::PlainCompleted,
        "replay_after_completed_mount_keeps_both_references",
    );
}

#[test]
fn replay_completes_a_committed_declaration() {
    exercise(Cut::Declaration, "replay_completes_a_committed_declaration");
}

#[test]
fn replay_settles_a_committed_grant_exactly_once() {
    exercise(Cut::Grant, "replay_settles_a_committed_grant_exactly_once");
}
