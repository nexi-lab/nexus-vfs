//! Black-box E2E (L-1): the subtree is part of a mount's identity on the
//! typed mount surface.
//!
//! A single-zone deployment's default prefix mounts are SUBTREE mounts
//! (`/agents` exposes only the zone's `/agents` subtree). Asking the RPC
//! to mount the WHOLE zone at the same path of the same target used to
//! answer MOUNTED while the subtree mount silently stayed in place (the
//! idempotence check compared only the target). Now it is refused — an
//! in-place upgrade would double-count the target's i_links — and a
//! fresh whole-zone mount succeeds after the old one is unmounted.

mod common;

use std::time::Duration;

use common::{free_port, Daemon, ZoneRuntime, LOG_FILTER};

const ZONE: &str = "tenant-a";
const BUDGET: Duration = Duration::from_secs(120);

async fn start(data_root: &std::path::Path, port: u16) -> (Daemon, ZoneRuntime) {
    let data = data_root.join("data").to_string_lossy().into_owned();
    let id = data_root.join("id").to_string_lossy().into_owned();
    let adv = format!("127.0.0.1:{port}");

    // Single declared zone: the boot's auto-prefix mounts land
    // /agents, /conversations and /sessions as SUBTREE mounts of it.
    let env = vec![
        ("NEXUS_DATA_DIR", data.as_str()),
        ("NEXUS_IDENTITY_DIR", id.as_str()),
        ("NEXUS_ADVERTISE_ADDR", adv.as_str()),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut daemon = Daemon::spawn(&["--bind-addr", &adv, "--no-tls"], &env);
    daemon
        .wait_ready(BUDGET)
        .await
        .expect("serving root namespace");
    let rt = ZoneRuntime::dial_ready(port, BUDGET).await;
    (daemon, rt)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_same_target_different_subtree_mount_is_refused_not_merged() {
    let tmp = tempfile::tempdir().unwrap();
    let (_daemon, mut rt) = start(tmp.path(), free_port()).await;

    // RPC mount = WHOLE zone at /agents of root, same target as the boot's
    // subtree mount: a different mount, so not idempotent — refused with a
    // pointer to unmount, not merged into a phantom MOUNTED.
    let refused = rt
        .zone_mount("root", "/agents", ZONE, "op-subtree-mount-0001", "")
        .await
        .expect_err("a same-target different-subtree mount must be refused");
    assert_eq!(
        refused.code(),
        tonic::Code::FailedPrecondition,
        "{refused:?}"
    );
    assert!(
        refused.message().contains("unmount first"),
        "the refusal should tell the operator what to do: {}",
        refused.message()
    );

    // After unmounting the boot's subtree mount, the whole-zone mount
    // succeeds — and the RPC's read-back (which now demands
    // target_subtree == VFS_ROOT) proves the mount it reported is the one
    // that is really there.
    rt.zone_unmount("root", "/agents", "op-subtree-unmount-0002", "")
        .await
        .expect("unmount the boot's subtree mount");
    let mounted = rt
        .zone_mount("root", "/agents", ZONE, "op-subtree-mount-0003", "")
        .await
        .expect("whole-zone mount after unmount");
    assert_eq!(mounted.outcome, "MOUNTED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_mounts_leave_one_reference_per_live_parent_path() {
    let tmp = tempfile::tempdir().unwrap();
    let port = free_port();
    let (daemon, mut left) = start(tmp.path(), port).await;
    let mut right = ZoneRuntime::dial_ready(port, BUDGET).await;
    let zones = ["books-first", "books-second"];
    for zone in zones {
        left.zone_create(zone, &format!("create-{zone}"), "")
            .await
            .unwrap();
    }

    let mut receipts = Vec::new();
    for (path, second_target) in [
        ("/shared-choice", zones[0]),
        ("/competing-choice", zones[1]),
    ] {
        let first_op = format!("left-{second_target}");
        let second_op = format!("right-{second_target}");
        let (first, second) = tokio::join!(
            left.zone_mount("root", path, zones[0], &first_op, ""),
            right.zone_mount("root", path, second_target, &second_op, "")
        );
        receipts.push((path, second_target, first, second));
    }

    drop((left, right, daemon));
    let (_daemon, mut cold) = start(tmp.path(), port).await;
    let mut selections = Vec::new();
    for (path, second_target, first, second) in receipts {
        let unmounted = cold
            .zone_unmount("root", path, &format!("remove-{second_target}"), "")
            .await
            .unwrap();
        assert_eq!(unmounted.outcome, "UNMOUNTED");
        let selected = unmounted.mount.unwrap().target_zone_id;
        selections.push((selected, second_target, first, second));
    }
    for zone in zones {
        let receipt = cold
            .zone_deprovision(zone, &format!("retire-{zone}"), "")
            .await
            .expect("removing every parent declaration must release every reference");
        assert_eq!(receipt.outcome, "DEPROVISIONED");
    }
    for (selected, second_target, first, second) in selections {
        for (requested, result) in [(zones[0], first), (second_target, second)] {
            if requested == selected {
                let acknowledged = result.expect("the selected mount is idempotent");
                assert_eq!(acknowledged.outcome, "MOUNTED");
                assert_eq!(acknowledged.mount.unwrap().target_zone_id, selected);
            } else {
                assert_eq!(
                    result
                        .expect_err("the occupied path must refuse a different target")
                        .code(),
                    tonic::Code::FailedPrecondition
                );
            }
        }
    }
}
