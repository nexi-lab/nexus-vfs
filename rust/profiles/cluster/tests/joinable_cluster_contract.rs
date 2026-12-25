//! Black-box E2E: a REACHABLE founder is not a JOINABLE one, and the operator must be
//! able to tell the difference from the logs alone.
//!
//! This is the gap a cross-machine bring-up fell into. A founder was up, a second
//! machine reached its gRPC endpoint, `DiscoverZones` answered with zero zones, and the
//! joiner retried for its whole budget and exited. Everything the joiner's guidance
//! named was already true — founder started, past its topology gate, address correct —
//! because the one thing that was false (no path had been mounted at a zone, so there
//! was no federation zone to discover) appeared in no message on either side. The
//! `share` that would have fixed it then reported success after copying nothing, and
//! could not run at all while the daemon held the data dir.
//!
//! What these tests pin is the pair of facts an operator needs:
//!
//! * a node SAYS what it publishes, and "nothing" is stated as such (the same read
//!   `DiscoverZones` answers from, so the log and the wire cannot disagree);
//! * `share` refuses to publish an empty subtree, and refuses without creating a zone.
//!
//! Every assertion here is on observable output of the real binary — boot logs, exit
//! status, and what is on disk afterwards.

mod common;
#[path = "joinable_cluster_contract/restored_target.rs"]
mod restored_target;
#[path = "joinable_cluster_contract/route_timing.rs"]
mod route_timing;

use std::time::Duration;

use common::{cli, free_port, Daemon, LOG_FILTER};

const BUDGET: Duration = Duration::from_secs(90);
const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";

/// The line that answers "is your zone up?" — stated once at the convergence gate.
const PUBLISHES_NOTHING: &str = "this node publishes NO federation zone";
const PUBLISHES_SOMETHING: &str = "federation zone(s) — a joiner pointed here";

fn stopped_mounts(data: &std::path::Path, env: &[(&str, &str)], zone: &str) -> serde_json::Value {
    let files = [
        data.join(zone).join("raft/raft.redb"),
        data.join(zone).join("sm"),
    ];
    let before = files.each_ref().map(|file| std::fs::read(file).unwrap());
    let args = [
        "doctor",
        "--data-dir",
        data.to_str().unwrap(),
        "--zone",
        zone,
    ];
    let (ok, out, err) = cli(env, &args);
    assert!(ok, "{out} {err}");
    let (ok, out, err) = cli(env, &[&args[..], &["--mounts"]].concat());
    assert!(ok, "{out} {err}");
    for (file, original) in files.iter().zip(before) {
        assert!(
            std::fs::read(file).unwrap() == original,
            "doctor modified {}",
            file.display()
        );
    }
    let image: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(image["zone"], zone);
    let applied = image["local_applied_index"].as_u64().unwrap();
    let commit = image["local_commit_index"].as_u64().unwrap();
    assert_eq!(applied, commit);
    assert!(commit > 0 && commit <= image["local_last_log_index"].as_u64().unwrap());
    image
}

fn env<'a>(data: &'a str, id: &'a str, adv: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", id),
        ("NEXUS_ADVERTISE_ADDR", adv),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("RUST_LOG", LOG_FILTER),
    ]
}

#[test]
fn doctor_identifies_an_unreadable_log_and_preserves_the_input() {
    let tmp = tempfile::tempdir().unwrap();
    let log_dir = tmp.path().join("parent/raft");
    std::fs::create_dir_all(&log_dir).unwrap();
    let log = log_dir.join("raft.redb");
    let bytes = b"invalid database header";
    std::fs::write(&log, bytes).unwrap();
    let (ok, out, err) = cli(
        &[],
        &[
            "doctor",
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--zone",
            "parent",
        ],
    );
    assert!(!ok && out.contains("STORAGE_UNREADABLE"), "{out} {err}");
    assert_eq!(std::fs::read(log).unwrap(), bytes);
}

/// A plain daemon — no `--cluster-init*` — must say it publishes nothing.
///
/// This is the state that looked healthy: root bootstrapped, "Static topology applied:
/// 0 mounts", data plane ready, and a joiner pointed here would discover nothing. Note
/// the boot log is asserted to name the REMEDY too: an operator reading it should not
/// have to know that `DiscoverZones` serves the root zone's DT_MOUNT entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_no_mounts_says_it_publishes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data").to_string_lossy().into_owned();
    let id = tmp.path().join("id").to_string_lossy().into_owned();
    let port = free_port();
    let adv = format!("127.0.0.1:{port}");

    let mut d = Daemon::spawn(&["--bind-addr", &adv], &env(&data, &id, &adv));
    d.wait_for_log(PUBLISHES_NOTHING, BUDGET)
        .await
        .expect("a daemon publishing no federation zone must say so at boot");

    let log = d.drain();
    assert!(
        log.contains("--cluster-init-mount"),
        "the line must carry the no-downtime remedy, not just the diagnosis:\n{log}"
    );
    assert!(
        !log.contains(PUBLISHES_SOMETHING),
        "a node with no mounts must not also claim to publish zones:\n{log}"
    );
}

/// A founder that DID declare a mount must report exactly what it publishes.
///
/// The counterpart assertion: the "nothing" line above is only useful if the positive
/// case is distinguishable, and the count comes from the same accessor `DiscoverZones`
/// answers from — so this also pins that a declared mount really is discoverable by the
/// time boot says the data plane is ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_founder_with_a_mount_reports_what_it_publishes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data").to_string_lossy().into_owned();
    let id = tmp.path().join("id").to_string_lossy().into_owned();
    let port = free_port();
    let adv = format!("127.0.0.1:{port}");
    let mounts = format!("{MOUNT}={ZONE}");
    let mut e = env(&data, &id, &adv);
    e.push(("NEXUS_CLUSTER_INIT", ZONE));
    e.push(("NEXUS_CLUSTER_INIT_MOUNTS", &mounts));

    let mut d = Daemon::spawn(&["--bind-addr", &adv], &e);
    d.wait_for_log(PUBLISHES_SOMETHING, BUDGET)
        .await
        .expect("a founder with a declared mount must report it as published");

    let log = d.drain();
    assert!(
        log.contains(&format!("{MOUNT}={ZONE}")),
        "the report must name the mount an operator can hand to a joiner:\n{log}"
    );
    assert!(
        !log.contains(PUBLISHES_NOTHING),
        "a founder that publishes a zone must not say it publishes none:\n{log}"
    );
}

/// `share` of a path that holds nothing is refused, and refused BEFORE it creates
/// anything.
///
/// Copying zero entries is almost always a wrong path — a typo, the wrong parent zone,
/// or a shell that rewrote the argument (Git Bash turns a leading-slash `/conversations`
/// into `C:/Program Files/Git/conversations`). Reporting success there leaves a zone
/// whose root path does not exist, mounted, and looking published. The refusal must also
/// come before `create_zone`: a failed share that still leaves a raft group behind is
/// the mess this guards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_refuses_an_empty_subtree_and_creates_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_path = tmp.path().join("data");
    let data = data_path.to_string_lossy().into_owned();
    let id = tmp.path().join("id").to_string_lossy().into_owned();
    let port = free_port();
    let adv = format!("127.0.0.1:{port}");
    let e = env(&data, &id, &adv);

    // A data dir with a root zone and nothing in it: boot once, then stop, because
    // `share` is offline and needs the lock.
    {
        let mut d = Daemon::spawn(&["--bind-addr", &adv], &e);
        d.wait_for_log("VFS data plane ready", BUDGET)
            .await
            .expect("daemon boots and creates the root zone");
    }

    let (ok, out, err) = cli(&e, &["share", "/nothing-here", "--zone-id", "probe-zone"]);
    assert!(
        !ok,
        "sharing a path that holds nothing must fail:\nstdout:{out}\nstderr:{err}"
    );
    assert!(
        !err.to_lowercase().contains("panic"),
        "the refusal must be an error, not a panic:\n{err}"
    );
    assert!(
        err.contains("/nothing-here"),
        "the refusal must show the path AS RECEIVED — that is where a shell-rewritten \
         argument becomes visible:\n{err}"
    );
    assert!(
        err.contains("--allow-empty"),
        "the refusal must name the way to say 'I meant it':\n{err}"
    );
    assert!(
        !data_path.join("probe-zone").exists(),
        "a refused share must leave no zone behind; found {:?}",
        data_path.join("probe-zone"),
    );

    // The opt-out works, and what it creates really is publishable: with --mount-at,
    // the next boot reports the zone as discoverable. That closes the loop the refusal
    // protects — refusing an accident without blocking the deliberate case.
    let (ok, out, err) = cli(
        &e,
        &[
            "share",
            "/nothing-here",
            "--zone-id",
            "probe-zone",
            "--mount-at",
            "/nothing-here",
            "--allow-empty",
        ],
    );
    assert!(
        ok,
        "--allow-empty must permit a deliberate empty share:\nstdout:{out}\nstderr:{err}"
    );

    let mut d = Daemon::spawn(&["--bind-addr", &adv], &e);
    d.wait_for_log(PUBLISHES_SOMETHING, BUDGET)
        .await
        .expect("the zone created by an explicit empty share is published at the next boot");
    assert!(
        d.drain().contains("/nothing-here=probe-zone"),
        "the published mount must be the one that was shared"
    );
}

/// An offline subcommand against a data dir the daemon holds must explain itself.
///
/// `share` opens the store directly, so a running daemon blocks it — and what redb says
/// ("Database already open. Cannot acquire lock.") is no help unless you already knew
/// this was an offline tool. The guidance has to name the data dir, the fact that
/// another process holds it, and the no-downtime alternative for the thing the operator
/// was almost certainly trying to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_against_a_running_daemon_explains_itself() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data").to_string_lossy().into_owned();
    let id = tmp.path().join("id").to_string_lossy().into_owned();
    let port = free_port();
    let adv = format!("127.0.0.1:{port}");
    let e = env(&data, &id, &adv);

    let mut d = Daemon::spawn(&["--bind-addr", &adv], &e);
    d.wait_ready(BUDGET)
        .await
        .expect("daemon finishes boot (holds the data-dir lock)");

    let (ok, out, err) = cli(&e, &["share", MOUNT, "--zone-id", ZONE]);
    assert!(
        !ok,
        "an offline share against a running daemon must fail:\nstdout:{out}\nstderr:{err}"
    );
    assert!(
        !err.to_lowercase().contains("panic"),
        "it must fail with the reason, not a panic over it:\n{err}"
    );
    assert!(
        err.contains(&data),
        "the error must name the data dir that is held:\n{err}"
    );
    assert!(
        err.contains("--cluster-init-mount") && err.contains("stop the daemon"),
        "it must offer both the no-downtime path and the offline one:\n{err}"
    );

    // A free listener reaches the independent storage-lock failure.
    let alternate_bind = format!("127.0.0.1:{}", free_port());
    let (ok, out, err) = cli(
        &e,
        &[
            "--bind-addr",
            &alternate_bind,
            "share",
            MOUNT,
            "--zone-id",
            ZONE,
        ],
    );
    assert!(
        !ok,
        "locked storage must refuse with a free listener:\n{out}\n{err}"
    );
    assert!(
        err.contains("another process already has this data dir open") && err.contains(&data),
        "{err}"
    );
    assert!(
        err.contains("--cluster-init-mount") && err.contains("stop the daemon"),
        "{err}"
    );

    // A different directory can conflict on the socket without being locked.
    let other_data = tmp.path().join("other-data").to_string_lossy().into_owned();
    let other_id = tmp.path().join("other-id").to_string_lossy().into_owned();
    let (ok, out, err) = cli(
        &env(&other_data, &other_id, &adv),
        &["--bind-addr", &adv, "share", MOUNT, "--zone-id", ZONE],
    );
    assert!(
        !ok,
        "occupied listener must refuse for a separate directory:\n{out}\n{err}"
    );
    assert!(
        err.contains("holds listener") && err.contains(&other_data),
        "{err}"
    );
    assert!(
        !err.contains("already has this data dir open"),
        "a socket conflict is not storage-lock evidence: {err}"
    );
}

async fn release_after_election(
    rt: &mut common::ZoneRuntime,
    parent: &str,
    path: &str,
    operation: &str,
) -> i64 {
    common::after_election(BUDGET, async || {
        rt.zone_unmount(parent, path, operation, "").await
    })
    .await
    .unwrap()
    .mount
    .unwrap()
    .i_links_count
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_mount_inventory_requires_the_committed_parent_namespace() {
    use nexus_raft::transport::proto::{
        zone_api_service_client::ZoneApiServiceClient, GetClusterInfoRequest,
    };
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    let args = ["--bind-addr", &addr];
    let sm = data.join("parent/sm");
    let log = data.join("parent/raft/raft.redb");
    let earlier = tmp.path().join("earlier-sm");

    let mut daemon = Daemon::spawn(&args, &env);
    daemon.wait_ready(BUDGET).await.unwrap();
    let mut client = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    for zone in ["parent", "books"] {
        client
            .zone_create(zone, &format!("create-{zone}"), "")
            .await
            .unwrap();
    }
    common::after_election(BUDGET, async || {
        client
            .zone_mount("parent", "/old", "books", "old", "")
            .await
    })
    .await
    .unwrap();
    drop(client);
    daemon.stop().await;
    std::fs::copy(&sm, &earlier).unwrap();

    let mut daemon = Daemon::spawn(&args, &env);
    daemon.wait_ready(BUDGET).await.unwrap();
    let mut client = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    common::after_election(BUDGET, async || {
        client
            .zone_mount("parent", "/new", "books", "new", "")
            .await
    })
    .await
    .unwrap();
    release_after_election(&mut client, "parent", "/old", "remove-old").await;
    drop(client);
    daemon.stop().await;
    let current = stopped_mounts(&data, &env, "parent");
    let expected = &current["published_mounts"];
    assert_eq!(expected.as_array().unwrap().len(), 1);
    assert_eq!(expected[0]["path"], "/new");

    // A crash can leave the commit durable before the corresponding apply.
    // Use two real cuts of the same history and retain the later log.
    std::fs::copy(&earlier, &sm).unwrap();
    let files = [&sm, &log];
    let before = files.map(|file| std::fs::read(file).unwrap());
    for selector in [&["--zone", "parent"][..], &[]] {
        let mut args = vec!["doctor", "--data-dir", data.to_str().unwrap(), "--mounts"];
        args.extend_from_slice(selector);
        let (ok, out, err) = cli(&env, &args);
        assert!(
            !ok && out.is_empty()
                && err.contains("parent")
                && err.contains("committed entries awaiting application"),
            "{out} {err}"
        );
    }
    for (file, original) in files.into_iter().zip(before) {
        assert!(
            std::fs::read(file).unwrap() == original,
            "inspection changed {}",
            file.display()
        );
    }

    let mut daemon = Daemon::spawn(&args, &env);
    daemon.wait_ready(BUDGET).await.unwrap();
    // Access the on-demand parent without proposing a namespace mutation.
    let mut client = ZoneApiServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    client
        .get_cluster_info(GetClusterInfoRequest {
            zone_id: "parent".into(),
        })
        .await
        .unwrap();
    drop(client);
    daemon.stop().await;
    assert_eq!(
        stopped_mounts(&data, &env, "parent")["published_mounts"],
        *expected
    );
}

/// A lock is in a zone's log and in no row of its store, so the store of a
/// zone stopped after one is behind the zone's commit. The inventory reads
/// that image at the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zone_stopped_after_a_lock_is_inventoried_at_its_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mounts = format!("{MOUNT}={ZONE}");
    let mut env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    env.push(("NEXUS_CLUSTER_INIT", ZONE));
    env.push(("NEXUS_CLUSTER_INIT_MOUNTS", &mounts));

    let mut daemon = Daemon::spawn(&["--bind-addr", &addr], &env);
    daemon.wait_ready(BUDGET).await.unwrap();
    // The mounted zone's last write of its own: after it, the locks are all
    // that either zone commits.
    daemon
        .wait_for_log("member address registered", BUDGET)
        .await
        .unwrap();
    let mut client = common::Vfs::dial_ready(port, BUDGET).await;
    for path in ["/held".to_string(), format!("{MOUNT}/held")] {
        let held = client.try_lock(&path, "", 0).await.unwrap();
        assert!(held.is_some(), "{path} was not locked");
    }
    drop(client);
    daemon.stop().await;

    for zone in ["root", ZONE] {
        use nexus_raft::prelude::{FullStateMachine, RedbStore, StateMachine};
        use nexus_raft::raft::{RaftStorage, ZonePersistence};
        let disk = ZonePersistence::open(&data, zone).unwrap();
        let commit = RaftStorage::inspect(&disk.raft_path())
            .unwrap()
            .state
            .hard_state
            .commit;
        let store = RedbStore::open(disk.sm_path()).unwrap();
        let stored = FullStateMachine::new(&store).unwrap().last_applied_index();
        assert!(stored < commit, "{zone}: stored {stored}, commit {commit}");
    }
    let root = stopped_mounts(&data, &env, "root");
    let declared = root["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["path"] == MOUNT)
        .count();
    assert_eq!(declared, 1, "{root}");
    stopped_mounts(&data, &env, ZONE);
}

/// A node that cuts its log at a lock stores the index of the cut, so the
/// zone is inventoried as it stopped: the locks its log retains are all
/// that follows what its store holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zone_whose_log_was_cut_at_a_lock_is_inventoried_at_its_commit() {
    const THRESHOLD: u64 = 4;
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mounts = format!("{MOUNT}={ZONE}");
    let threshold = THRESHOLD.to_string();
    let mut env = env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    env.push(("NEXUS_CLUSTER_INIT", ZONE));
    env.push(("NEXUS_CLUSTER_INIT_MOUNTS", &mounts));
    env.push(("NEXUS_SC_SNAPSHOT_THRESHOLD", &threshold));

    let mut daemon = Daemon::spawn(&["--bind-addr", &addr], &env);
    daemon.wait_ready(BUDGET).await.unwrap();
    // The mounted zone's last write of its own: after it, the locks are all
    // that either zone commits.
    daemon
        .wait_for_log("member address registered", BUDGET)
        .await
        .unwrap();
    let mut client = common::Vfs::dial_ready(port, BUDGET).await;
    // Twice the threshold, one at a time: the last cut of each zone's log
    // is at one of its last four entries, all of them locks.
    for holder in 0..2 * THRESHOLD {
        for path in [format!("/held-{holder}"), format!("{MOUNT}/held-{holder}")] {
            let held = client.try_lock(&path, "", 0).await.unwrap();
            assert!(held.is_some(), "{path} was not locked");
        }
    }
    drop(client);
    daemon.stop().await;

    for zone in ["root", ZONE] {
        use nexus_raft::prelude::{FullStateMachine, RedbStore, StateMachine};
        use nexus_raft::raft::{RaftStorage, ZonePersistence};
        let disk = ZonePersistence::open(&data, zone).unwrap();
        let log = RaftStorage::inspect(&disk.raft_path()).unwrap();
        let commit = log.state.hard_state.commit;
        let store = RedbStore::open(disk.sm_path()).unwrap();
        let stored = FullStateMachine::new(&store).unwrap().last_applied_index();
        assert!(
            commit < log.first_index + THRESHOLD - 1 && stored + 1 == log.first_index,
            "{zone}: stored {stored}, first {}, commit {commit}",
            log.first_index
        );
    }
    stopped_mounts(&data, &env, "root");
    stopped_mounts(&data, &env, ZONE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_share_preserves_a_nested_target_across_restart_and_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let port = free_port();
    let adv = format!("127.0.0.1:{port}");
    let mut e = env(data.to_str().unwrap(), id.to_str().unwrap(), &adv);
    // A mount's grant and its parent's identity belong to an owned mount
    // namespace, which the previous release cannot read.
    e.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
    let mut founder = Daemon::spawn(&["--bind-addr", &adv], &e);
    founder.wait_ready(BUDGET).await.unwrap();
    let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    for zone in ["original", "shared", "books"] {
        assert_eq!(
            rt.zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
    }
    rt.zone_mount(
        "original",
        "/tree/shelf",
        "books",
        "mount-original-shelf",
        "",
    )
    .await
    .unwrap();
    for (path, target) in [("/original", "original"), ("/shared", "shared")] {
        rt.zone_mount("root", path, target, &format!("publish-{target}"), "")
            .await
            .unwrap();
    }
    let mut client = common::Vfs::dial_ready(port, BUDGET).await;
    let path = "/original/tree/shelf/title";
    let bytes = b"first edition on the original shelf";
    client.write_file(path, bytes, "").await.unwrap();
    let before = client.stat(path, "").await.unwrap();
    assert!(before.found && !before.is_error && !before.content_id.is_empty());
    assert_eq!(before.zone_id, "books");
    drop(client);
    let (ok, out, err) = cli(
        &e,
        &[
            "doctor",
            "--data-dir",
            data.to_str().unwrap(),
            "--zone",
            "original",
        ],
    );
    assert!(!ok && out.contains("STORAGE_LOCKED"), "{out} {err}");
    let (ok, out, err) = cli(
        &e,
        &[
            "doctor",
            "--data-dir",
            data.to_str().unwrap(),
            "--zone",
            "original",
            "--mounts",
        ],
    );
    assert!(
        !ok && out.is_empty() && err.contains("inspect published mounts"),
        "{out} {err}"
    );
    drop(rt);
    founder.stop().await;

    let retained = tmp.path().join("stopped-books");
    std::fs::rename(data.join("books"), &retained).unwrap();
    let image = stopped_mounts(&data, &e, "original");
    let routes = image["published_mounts"].as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["path"], "/tree/shelf");
    assert_eq!(routes[0]["target_zone"], "books");
    assert!(routes[0]["grant"]["generation"].as_u64().unwrap() > 0);
    assert!(uuid::Uuid::parse_str(routes[0]["grant"]["target_id"].as_str().unwrap()).is_ok());
    assert!(uuid::Uuid::parse_str(image["parent_id"].as_str().unwrap()).is_ok());
    assert_eq!(
        stopped_mounts(&data, &e, "shared")["published_mounts"],
        serde_json::json!([])
    );
    let args = [
        "--bind-addr",
        &adv,
        "share",
        "/tree",
        "--parent-zone",
        "original",
        "--zone-id",
        "shared",
    ];
    let (ok, out, err) = cli(&e, &args);
    assert!(
        !ok && err.contains("zone 'books' is not hosted here"),
        "{out} {err}"
    );
    std::fs::rename(retained, data.join("books")).unwrap();
    for _ in 0..2 {
        let (ok, out, err) = cli(&e, &args);
        assert!(ok, "{out} {err}");
    }

    let published_parent = data.join("shared");
    let backup = tmp.path().join("published-parent-backup");
    std::fs::rename(&published_parent, &backup).unwrap();
    common::copy_stopped_data(&backup, &published_parent);
    let restored = stopped_mounts(&data, &e, "shared");
    let [shelf] = restored["published_mounts"].as_array().unwrap().as_slice() else {
        panic!("expected one restored mount, found {restored}");
    };
    assert_eq!(shelf["path"], "/shelf");
    assert_eq!(shelf["grant"]["target_id"], routes[0]["grant"]["target_id"]);

    let mut founder = Daemon::spawn(&["--bind-addr", &adv], &e);
    founder.wait_ready(BUDGET).await.unwrap();
    let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    let mut client = common::Vfs::dial_ready(port, BUDGET).await;
    for spelling in [path, "/shared/shelf/title"] {
        assert_eq!(client.read_file(spelling, "").await.unwrap(), bytes);
        let file = client.stat(spelling, "").await.unwrap();
        assert!(file.found && !file.is_error);
        assert_eq!(file.content_id, before.content_id);
        assert_eq!(file.gen, before.gen);
        assert_eq!(file.zone_id, before.zone_id);
    }
    drop(client);
    // The share holds its own grant, so releasing the original mount leaves one.
    // `books` grants mounts as an identified volume, and retiring one takes
    // evidence about its historical parents: with a grant outstanding and with
    // none, the zone waits for that reconciliation.
    for (parent, slot, operation, remaining) in [
        ("original", "/tree/shelf", "release-original", 1),
        ("shared", "/shelf", "release-shared", 0),
    ] {
        assert_eq!(
            release_after_election(&mut rt, parent, slot, operation).await,
            remaining
        );
        let refused = rt
            .zone_deprovision("books", &format!("retire-after-{operation}"), "")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition, "{refused}");
        assert_eq!(
            refused.metadata().get("nexus-zone-precondition").unwrap(),
            "recovery-required",
            "{refused}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_reads_check_a_restored_parents_current_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut e = env(data.to_str().unwrap(), id.to_str().unwrap(), &addr);
    // Grants belong to an owned mount namespace, which the previous release
    // cannot read.
    e.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
    let bind = ["--bind-addr", &addr];
    let catalog = data.join("catalog");
    let old = tmp.path().join("old-catalog");
    let current = tmp.path().join("current-catalog");
    let bytes = b"current edition";
    {
        let mut daemon = Daemon::spawn(&bind, &e);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
        for zone in ["books", "catalog", "notes"] {
            common::after_election(BUDGET, async || rt.zone_create(zone, zone, "").await)
                .await
                .unwrap();
        }
        for (parent, path, target) in [
            ("root", "/books", "books"),
            ("root", "/catalog", "catalog"),
            ("catalog", "/shelf", "books"),
        ] {
            common::after_election(BUDGET, async || {
                rt.zone_mount(
                    parent,
                    path,
                    target,
                    &format!("publish-{parent}-{target}"),
                    "",
                )
                .await
            })
            .await
            .unwrap();
        }
        let mut client = common::Vfs::dial_ready(port, BUDGET).await;
        client
            .write_file("/books/edition", bytes, "")
            .await
            .unwrap();
    }
    common::copy_stopped_data(&catalog, &old);
    {
        let mut daemon = Daemon::spawn(&bind, &e);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
        assert_eq!(
            release_after_election(&mut rt, "catalog", "/shelf", "release").await,
            1
        );
        common::after_election(BUDGET, async || {
            rt.zone_mount("catalog", "/shelf", "books", "republish", "")
                .await
        })
        .await
        .unwrap();
    }
    std::fs::rename(&catalog, &current).unwrap();
    std::fs::rename(&old, &catalog).unwrap();
    {
        let mut daemon = Daemon::spawn(&bind, &e);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut client = common::Vfs::dial_ready(port, BUDGET).await;
        assert_eq!(client.read_file("/books/edition", "").await.unwrap(), bytes);
        let probe = "/catalog/shelf/missing";
        let status = client.stat(probe, "").await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");
        let reason = "target 'books' cannot confirm the published mount 'catalog:/shelf'";
        assert!(status.message().contains(reason), "{status}");
        let error = client.read_file(probe, "").await.unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    // The parent still has the exact published row. Its target has since released
    // that generation. A boot declaration must hold readiness for the same reason.
    let mut declared = e.clone();
    declared.retain(|(key, _)| *key != "RUST_LOG");
    declared.push(("RUST_LOG", "info,nexus_raft::zone_manager=debug"));
    for declaration in ["/catalog/shelf=books", "/catalog/shelf/notes=notes"] {
        let mut restored = declared.clone();
        restored.push(("NEXUS_CLUSTER_INIT_MOUNTS", declaration));
        let mut daemon = Daemon::spawn(&bind, &restored);
        daemon
            .wait_for_log(
                "target 'books' cannot confirm the published mount 'catalog:/shelf'",
                BUDGET,
            )
            .await
            .unwrap();
        assert!(!daemon.log_contains("VFS data plane ready"));
        daemon.stop().await;
    }
    let held = stopped_mounts(&data, &e, "books");
    assert!(held["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["path"] != "/notes"));
    std::fs::rename(&catalog, &old).unwrap();
    std::fs::rename(&current, &catalog).unwrap();
    declared.push((
        "NEXUS_CLUSTER_INIT_MOUNTS",
        "/catalog/shelf=books,/catalog/shelf/notes=notes",
    ));
    let mut daemon = Daemon::spawn(&bind, &declared);
    daemon.wait_ready(BUDGET).await.unwrap();
    let mut client = common::Vfs::dial_ready(port, BUDGET).await;
    client
        .write_file("/catalog/shelf/notes/marker", b"restored child", "")
        .await
        .unwrap();
    assert_eq!(
        client.read_file("/books/notes/marker", "").await.unwrap(),
        b"restored child"
    );
    let path = "/catalog/shelf/edition";
    assert_eq!(client.read_file(path, "").await.unwrap(), bytes);
    let file = client.stat(path, "").await.unwrap();
    assert!(file.found && !file.is_error);
    assert_eq!(file.zone_id, "books");

    let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    assert_eq!(
        release_after_election(&mut rt, "catalog", "/shelf", "change-shelf").await,
        1
    );
    rt.zone_mount("catalog", "/shelf", "books", "publish-again", "")
        .await
        .unwrap();
    let renewed = client.stat(path, "").await.unwrap();
    assert!(renewed.found && !renewed.is_error);
    assert_eq!(renewed.zone_id, "books");
    assert_eq!(renewed.content_id, file.content_id);
    assert_eq!(client.read_file(path, "").await.unwrap(), bytes);
}

/// The released daemon publishes a flat alias while the target is offline.
/// Removing the only counted reference leaves that uncounted alias on a
/// separate disk. A node allowed to upgrade keeps the target until its
/// references are enrolled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn upgrade_preserves_a_released_nested_mount_on_an_offline_parent() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let port = free_port();
    let adv = format!("127.0.0.1:{port}");
    let e = env(data.to_str().unwrap(), id.to_str().unwrap(), &adv);
    let bind = ["--bind-addr", &adv];
    let mut founder = Daemon::spawn_binary(&released, &bind, &e);
    founder.wait_ready(BUDGET).await.unwrap();
    let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    assert_eq!(
        rt.zone_create("books", "create-books", "")
            .await
            .unwrap()
            .outcome,
        "CREATED"
    );
    let original = rt
        .zone_mount("root", "/tree/shelf", "books", "mount-shelf", "")
        .await
        .unwrap();
    assert_eq!(original.mount.unwrap().i_links_count, 1);
    drop(rt);
    founder.stop().await;

    let books = tmp.path().join("stopped-books");
    std::fs::rename(data.join("books"), &books).unwrap();
    let (ok, out, err) = common::cli_with_binary(
        &released,
        &e,
        &[
            "--bind-addr",
            &adv,
            "share",
            "/tree",
            "--zone-id",
            "historical",
        ],
    );
    assert!(ok && out.contains("(1 entries copied)"), "{out} {err}");
    let image = stopped_mounts(&data, &e, "historical");
    let routes = image["published_mounts"].as_array().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0]["path"], "/shelf");
    assert_eq!(routes[0]["target_zone"], "books");
    assert_eq!(routes[0]["target_subtree"], "/");
    assert_eq!(routes[0]["metadata_blake3"].as_str().unwrap().len(), 64);
    assert!(image["parent_id"].is_null() && routes[0]["grant"].is_null());
    let copy_history = [
        "--bind-addr",
        &adv,
        "share",
        "/",
        "--parent-zone",
        "historical",
        "--zone-id",
        "copy-history",
    ];
    let (ok, out, err) = cli(&e, &copy_history);
    assert!(
        !ok && err.contains("zone 'books' is not hosted here"),
        "{out} {err}"
    );
    std::fs::rename(books, data.join("books")).unwrap();
    let parent = tmp.path().join("offline-parent");
    std::fs::rename(data.join("historical"), &parent).unwrap();

    let mut founder = Daemon::spawn_binary(&released, &bind, &e);
    founder.wait_ready(BUDGET).await.unwrap();
    let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    assert_eq!(
        release_after_election(&mut rt, "root", "/tree/shelf", "release-original").await,
        0
    );
    drop(rt);
    drop(founder);

    let mut upgraded = e.clone();
    upgraded.push(("NEXUS_ALLOW_STORAGE_UPGRADE", "true"));
    let mut founder = Daemon::spawn(&bind, &upgraded);
    founder.wait_ready(BUDGET).await.unwrap();
    let mut rt = common::ZoneRuntime::dial_ready(port, BUDGET).await;
    let error = common::after_election(BUDGET, async || {
        rt.zone_deprovision("books", "retire-with-offline-parent", "")
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
    drop(rt);
    drop(founder);
    std::fs::rename(parent, data.join("historical")).unwrap();
    let (ok, out, err) = cli(&upgraded, &copy_history);
    assert!(ok && out.contains("(2 entries copied)"), "{out} {err}");
}
