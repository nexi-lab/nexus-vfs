//! Black-box E2E (R12/D9 escape hatch): `--force` re-founds a deprovisioned
//! zone AND the re-found survives subsequent NORMAL boots — the operator's
//! recovery is durable, not a one-boot illusion.
//!
//! The closed loop under test:
//!   1. TLS founder founds `victim` (declared topology + mount).
//!   2. `zone_deprovision` records the deletion epoch and tears it down.
//!   3. `--force` boot re-founds it — the escape hatch stamps a FRESH
//!      local creation epoch (outranking the recorded deletion).
//!   4. A NORMAL boot (no `--force`) then RESUMES the zone instead of
//!      skipping it or letting the sweep destroy it — proving the epoch
//!      ordering, not the flag, now carries the operator's intent.
//!   5. Data written under the re-found zone survives the normal reboot
//!      (the replica is real, not a metadata illusion).
//!
//! A name-wide deletion remains visible after re-founding. A deletion bound to a
//! physical target applies only to the retired instance; its original receipt survives.
//!
//! `--force` re-founds what the node itself founds or joins. A Raft message
//! from a peer is judged by the recorded deletion on a forced boot as on any
//! other.

mod common;

use std::time::Duration;

use common::raft_peer::{assert_deleted_zone_refuses, member_channel, node_id};
use common::{free_port_pair, Daemon, Vfs, ZoneRuntime, LOG_FILTER};
use kernel::kernel::vfs_proto::zone_status_response::Presence;

const ZONE: &str = "victim";
const BUDGET: Duration = Duration::from_secs(240);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_refound_survives_subsequent_normal_boots() {
    verify_recovery(
        common::bin(),
        common::bin(),
        "--data-dir",
        Presence::Deleted,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_managed_replacement_survives_normal_boot_and_replays_the_original_retirement() {
    verify_recovery(
        common::bin(),
        common::bin(),
        "--node-home",
        Presence::Resident,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn retirement_receipts_survive_upgrade_and_rollback() {
    let previous =
        std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").expect("previous cluster binary");
    verify_recovery(&previous, common::bin(), "--data-dir", Presence::Deleted).await;
    verify_recovery(common::bin(), &previous, "--data-dir", Presence::Deleted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_boot_refuses_a_message_for_a_deleted_zone() {
    const SPARE: &str = "spare";
    let tmp = tempfile::tempdir().expect("tempdir");
    let fdata = tmp.path().join("f-data").to_string_lossy().into_owned();
    let fid = tmp.path().join("f-id").to_string_lossy().into_owned();
    let fport = free_port_pair();
    let fadv = format!("127.0.0.1:{fport}");
    let founder_env = vec![
        ("NEXUS_DATA_DIR", fdata.as_str()),
        ("NEXUS_IDENTITY_DIR", fid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", fadv.as_str()),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("RUST_LOG", LOG_FILTER),
    ];

    // A zone the node declares nowhere is founded and deprovisioned.
    let mut founder = Daemon::spawn(&["--bind-addr", &fadv], &founder_env);
    founder
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect("TLS founder boots the typed surface");
    let tls = std::path::Path::new(&fdata).join("tls");
    let (ca, cert, key) = (
        std::fs::read(tls.join("ca.pem")).expect("ca"),
        std::fs::read(tls.join("node.pem")).expect("cert"),
        std::fs::read(tls.join("node-key.pem")).expect("key"),
    );
    let mut rt = ZoneRuntime::dial_tls(fport, &ca, &cert, &key, BUDGET).await;
    rt.zone_create(SPARE, "op-spare-create-0001", "")
        .await
        .expect("found a zone outside the declared topology");
    let receipt = rt
        .zone_deprovision(SPARE, "op-spare-retire-0001", "")
        .await
        .expect("deprovision it");
    assert_eq!(receipt.outcome, "DEPROVISIONED");
    drop(rt);
    drop(founder);

    let mut forced = Daemon::spawn(&["--bind-addr", &fadv, "--force"], &founder_env);
    forced
        .wait_for_log(
            "--force: re-founding registry-deleted zones is ENABLED",
            BUDGET,
        )
        .await
        .expect("the escape hatch is engaged");
    forced
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect("the forced boot serves");

    // The message arrives under the node's own certificate, the one sender
    // this single-node cluster admits.
    let peer = member_channel(fport, &ca, &cert, &key).await;
    let id = node_id(&peer).await;
    assert_deleted_zone_refuses(&peer, SPARE, id, id, &fdata).await;
}

async fn verify_recovery(
    publisher: &str,
    reader: &str,
    storage: &str,
    expected_presence: Presence,
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fdata = tmp.path().join("f-data").to_string_lossy().into_owned();
    let fid = tmp.path().join("f-id").to_string_lossy().into_owned();

    let fport = free_port_pair();
    let fadv = format!("127.0.0.1:{fport}");

    // No NEXUS_CLUSTER_INIT_MOUNTS here: a topology-declared mount keeps
    // the zone's i_links above zero, and deprovision (rightly) refuses to
    // destroy a still-mounted zone. The zone rides `--cluster-init` alone;
    // the test mounts it explicitly over RPC when it needs a global path
    // (the mount lives in the per-node root's persistent metastore, so it
    // survives the reboots below).
    let founder_env = vec![
        ("NEXUS_IDENTITY_DIR", fid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", fadv.as_str()),
        ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("RUST_LOG", LOG_FILTER),
    ];

    // ── 1. Found, then deprovision ──────────────────────────────────
    let args = [storage, fdata.as_str(), "--bind-addr", fadv.as_str()];
    let mut founder = Daemon::spawn_binary(publisher, &args, &founder_env);
    founder
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect("TLS founder boots the typed surface");
    let tls = |data: &str| {
        let dir = nexus_raft::node_storage::host_directory(std::path::Path::new(data))
            .unwrap()
            .join("tls");
        (
            std::fs::read(dir.join("ca.pem")).expect("ca"),
            std::fs::read(dir.join("node.pem")).expect("cert"),
            std::fs::read(dir.join("node-key.pem")).expect("key"),
        )
    };
    let (ca, cert, key) = tls(&fdata);
    let mut rt = ZoneRuntime::dial_tls(fport, &ca, &cert, &key, BUDGET).await;
    // `victim` is the ONLY declared zone, so the boot's auto-prefix mount
    // (subsystem-declared replicated prefixes, f1566bd30) landed the three
    // defaults — /agents, /conversations, /sessions — on IT, each holding a
    // mount reference. Deprovision (rightly) refuses a still-referenced
    // zone, so undo the auto-mounts first: this is the operator cleanup the
    // refusal is asking for, not a workaround for it.
    for (i, prefix) in ["/agents", "/conversations", "/sessions"]
        .into_iter()
        .enumerate()
    {
        let _ = rt
            .zone_unmount("root", prefix, &format!("op-force-unmount-{i:04}"), "")
            .await;
    }
    rt.zone_mount(
        "root",
        "/retirement-check",
        ZONE,
        "op-retirement-check-mount",
        "",
    )
    .await
    .expect("publish a reference");
    let held = rt
        .zone_deprovision(ZONE, "op-retirement-while-mounted", "")
        .await
        .expect_err("a live grant protects its target");
    assert_eq!(held.code(), tonic::Code::FailedPrecondition);
    rt.zone_unmount(
        "root",
        "/retirement-check",
        "op-retirement-check-unmount",
        "",
    )
    .await
    .expect("release the final reference");
    let receipt = rt
        .zone_deprovision(ZONE, "op-force-dep-0001", "")
        .await
        .expect("deprovision succeeds (unmounted zone)");
    assert_eq!(receipt.outcome, "DEPROVISIONED");
    let status = rt.zone_status(ZONE, "").await.expect("status");
    assert_eq!(status.presence, i32::from(Presence::Deleted));
    rt.zone_mount(
        "root",
        "/after-retirement",
        ZONE,
        "op-mount-after-retirement",
        "",
    )
    .await
    .expect_err("a retired zone cannot admit a fresh mount");
    drop(rt);
    drop(founder);

    // ── 2. --force boot re-founds it ────────────────────────────────
    let mut force_args = args.to_vec();
    force_args.push("--force");
    let mut forced = Daemon::spawn_binary(reader, &force_args, &founder_env);
    forced
        .wait_for_log(
            "--force: re-founding registry-deleted zones is ENABLED",
            BUDGET,
        )
        .await
        .expect("the escape hatch is engaged (the startup warning always fires)");
    forced
        .wait_for_log(&format!("Zone '{ZONE}' registered"), BUDGET)
        .await
        .expect("the --force boot re-founds the deprovisioned zone");

    // The re-found zone is a REAL filesystem: mount it (persistent in the
    // per-node root) and write through the mount.
    forced
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("data plane open");
    let mut rt2 = ZoneRuntime::dial_tls(fport, &ca, &cert, &key, BUDGET).await;
    let mut historical = ZoneRuntime::dial_tls(fport, &ca, &cert, &key, BUDGET).await;
    let mount_path = format!("/{ZONE}");
    let (mounted, retired) = tokio::join!(
        rt2.zone_mount("root", &mount_path, ZONE, "op-force-mount-0002", ""),
        historical.zone_deprovision(ZONE, "op-force-dep-0001", ""),
    );
    assert_eq!(
        mounted.expect("mount the re-founded zone").outcome,
        "MOUNTED"
    );
    let mut expected = receipt;
    expected.replayed = true;
    assert_eq!(
        retired.expect("the old decision is still available"),
        expected
    );
    drop(historical);
    let mut vfs = Vfs::connect_mtls(fport, &ca, &cert, &key, BUDGET).await;
    vfs.write_file(&format!("/{ZONE}/force-proof.txt"), b"re-found", "")
        .await
        .expect("write through the re-found zone's mount");

    let status = rt2.zone_status(ZONE, "").await.expect("status");
    assert_eq!(status.presence, i32::from(expected_presence));
    assert_eq!(
        status.deletion.is_some(),
        expected_presence == Presence::Deleted
    );
    drop(rt2);
    drop(vfs);
    drop(forced);

    // ── 3. NORMAL boot resumes it (the loop closes here) ────────────
    // The re-found dir is already hosted, so the normal boot produces no
    // "registered" log for it (hosted zones skip the bootstrap loop and
    // materialize on first access) — the RESUME proof is the data path.
    let mut normal = Daemon::spawn_binary(reader, &args, &founder_env);
    normal
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("normal boot completes");
    // Coverage note: this 3s window observes the boot sweep plus tokio's
    // immediate FIRST interval tick only — the 60s-periodic later ticks are
    // not covered here (waiting a real minute per test run is
    // disproportionate); the read_file data assertion below is the durable
    // backstop that the re-found zone actually survived.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !normal.log_contains("predates a recorded deletion"),
        "the sweep must NOT destroy the re-found zone — the force boot's fresh \
         creation epoch outranks the recorded deletion"
    );

    normal
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("normal boot opens the data plane");
    let mut resumed = ZoneRuntime::dial_tls(fport, &ca, &cert, &key, BUDGET).await;
    let replay = resumed
        .zone_deprovision(ZONE, "op-force-dep-0001", "")
        .await
        .expect("the original retirement has a historical receipt");
    assert_eq!(replay, expected);
    let mut vfs2 = Vfs::connect_mtls(fport, &ca, &cert, &key, BUDGET).await;
    let back = vfs2
        .read_file(&format!("/{ZONE}/force-proof.txt"), "")
        .await
        .expect("the re-found zone's data survived the normal reboot (real resume)");
    assert_eq!(back, b"re-found");
}
