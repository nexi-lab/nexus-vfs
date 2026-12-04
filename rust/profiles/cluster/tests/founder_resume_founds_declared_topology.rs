//! Black-box E2E regression: a founder whose `root` ALREADY exists on disk —
//! so `plan_boot_action` returns `Resume`, SKIPPING the `StaticFounder` arm —
//! must STILL establish its own declared `--cluster-init` topology (found
//! `sharedzone`, mount it at `/agents`) from its OWN SSOT, peer-independent.
//! Otherwise `/agents/*` silently falls back to node-local root, and an A2A
//! mailbox there never replicates cross-machine.
//!
//! Deterministic trigger for the live `auth mint`-before-boot cause (mint
//! creates `root` before the first daemon boot, forcing `Resume`): here the
//! founder is booted ONCE rootless (no `--cluster-init`, so only `root` lands
//! on disk and `sharedzone` is NEVER founded), then RE-booted WITH
//! `--cluster-init sharedzone` + `--cluster-init-mount /agents=sharedzone`. The
//! second boot takes `Resume` (root-on-disk wins over `--cluster-init` in
//! `plan_boot_action`), so only the Resume-founds-declared-topology fix makes
//! `sharedzone` appear.
//!
//! Proof is end-to-end over a REAL two-node federation: a joiner reaches
//! `sharedzone` purely via DiscoverZones and reads back a byte the founder
//! wrote under `/agents`. Without the fix the founder never founds/registers
//! `sharedzone`, the joiner comes up rootless, and nothing replicates.

mod common;

use std::time::Duration;

use common::{await_replicated, free_port, Daemon, Vfs, LOG_FILTER};

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";
const BUDGET: Duration = Duration::from_secs(90);

/// Base env for a loopback, auth-off, no-TLS node — the founder adds
/// `--cluster-init*` on its second boot; the joiner adds `NEXUS_PEERS`.
fn base_env<'a>(data: &'a str, id: &'a str, adv: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", id),
        ("NEXUS_ADVERTISE_ADDR", adv),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("RUST_LOG", LOG_FILTER),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn founder_resume_founds_its_declared_topology_then_replicates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fport = free_port();
    let jport = free_port();

    let fdata = tmp.path().join("f-data");
    let fdata = fdata.to_string_lossy();
    let fid = tmp.path().join("f-id");
    let fid = fid.to_string_lossy();
    let jdata = tmp.path().join("j-data");
    let jdata = jdata.to_string_lossy();
    let jid = tmp.path().join("j-id");
    let jid = jid.to_string_lossy();

    let fadv = format!("127.0.0.1:{fport}");
    let jadv = format!("127.0.0.1:{jport}");
    let fbind = format!("127.0.0.1:{fport}");
    let jbind = format!("127.0.0.1:{jport}");
    let mounts = format!("{MOUNT}={ZONE}");
    let peers = format!("127.0.0.1:{fport}");
    let zone_registered = format!("Zone '{ZONE}' registered");

    // ── 1. Boot the founder ROOTLESS once (no --cluster-init) so `root` lands
    //       on disk WITHOUT `sharedzone` ever being founded. Then kill it. ──
    {
        let mut f0 = Daemon::spawn(&["--bind-addr", &fbind], &base_env(&fdata, &fid, &fadv));
        f0.wait_ready(BUDGET).await.expect("root is ready");
        let mut client = Vfs::dial_ready(fport, BUDGET).await;
        client
            .write_file("/boot-one", b"persisted root", "")
            .await
            .expect("root entry committed before stopping the founder");
    } // drop → SIGKILL: `root` persisted, `sharedzone` never existed.

    // ── 2. Re-boot the SAME founder WITH its declared topology. `root` on disk
    //       ⇒ plan_boot_action = Resume ⇒ the StaticFounder arm is SKIPPED, so
    //       only the Resume-founds-declared-topology fix founds `sharedzone`. ──
    let mut founder_env = base_env(&fdata, &fid, &fadv);
    founder_env.push(("NEXUS_CLUSTER_INIT", ZONE));
    founder_env.push(("NEXUS_CLUSTER_INIT_MOUNTS", &mounts));
    let mut founder = Daemon::spawn(&["--bind-addr", &fbind], &founder_env);
    founder
        .wait_tcp(fport, BUDGET)
        .await
        .expect("founder serves (boot 2 / resume)");
    // THE REGRESSION GATE: without the fix, Resume ignores --cluster-init and
    // `sharedzone` is never founded, so this log never appears and the test
    // fails right here.
    founder.wait_for_log(&zone_registered, BUDGET).await.expect(
        "founder MUST found+register `sharedzone` on Resume from its own \
             --cluster-init SSOT (root pre-existed, so StaticFounder was skipped)",
    );
    // The joiner discovers `sharedzone` via a ONE-SHOT DiscoverZones read of the
    // founder's ROOT DT_MOUNT entries (it stays rootless by design if it reads
    // 0 — it does NOT retry; see `a2a_wakeup`). Those entries are committed by
    // `apply_topology` AFTER the zone-registry "registered" log above, so gating
    // the joiner on "registered" alone races the root apply. Wait for "Static
    // topology applied" — the signal that every declared mount has committed
    // into root — exactly as the other federation e2e tests do (a2a_wakeup,
    // federation_mtls_from_stamp, dt_stream_unbounded, …).
    founder
        .wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("founder MUST commit its declared mount into root (zone discoverable)");

    // ── 3. Boot the joiner; it reaches `sharedzone` purely via DiscoverZones. ─
    let mut joiner_env = base_env(&jdata, &jid, &jadv);
    joiner_env.push(("NEXUS_PEERS", &peers));
    let mut joiner = Daemon::spawn(&["--bind-addr", &jbind], &joiner_env);
    joiner.wait_tcp(jport, BUDGET).await.expect("joiner serves");
    joiner
        .wait_for_log(&zone_registered, BUDGET)
        .await
        .expect("joiner MUST join `sharedzone` (only possible if the founder registered it)");

    // ── 4. End-to-end: founder writes under /agents, joiner reads it back —
    //       proves /agents routes to the REPLICATED sharedzone, not node-local
    //       root (a root-bound mount would never reach the joiner). ──
    let mut fc = Vfs::dial_ready(fport, BUDGET).await;
    let mut jc = Vfs::dial_ready(jport, BUDGET).await;
    let probe = format!("{MOUNT}/health.txt");
    let payload = b"resume-founds-topology-v1";
    fc.write_file(&probe, payload, "")
        .await
        .expect("founder writes under /agents");
    await_replicated(&mut jc, &probe, "", BUDGET).await;
    let got = jc.read_file(&probe, "").await.expect("joiner reads");
    assert_eq!(
        got, payload,
        "joiner must read the founder's /agents bytes back — proves the \
         Resume-founded `sharedzone` is mounted at /agents and replicates"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_store_open_error_reaches_startup_and_the_same_store_can_resume() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut env = base_env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    env.extend([
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/agents=sharedzone"),
    ]);
    let args = ["--bind-addr", addr.as_str()];
    {
        let mut daemon = Daemon::spawn(&args, &env);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut client = Vfs::dial_ready(port, BUDGET).await;
        client
            .write_file("/agents/value", b"retained", "")
            .await
            .unwrap();
    }
    {
        let _owner = nexus_raft::raft::RaftStorage::open(data.join(ZONE).join("raft")).unwrap();
        let mut daemon = Daemon::spawn(&args, &env);
        let logs = daemon
            .wait_exit(BUDGET)
            .await
            .expect("a required store could not open");
        assert!(
            logs.contains(ZONE) && logs.contains("already open"),
            "{logs}"
        );
        assert!(!logs.contains("serving client requests"), "{logs}");
    }
    let mut resumed = Daemon::spawn(&args, &env);
    resumed.wait_ready(BUDGET).await.unwrap();
    let mut client = Vfs::dial_ready(port, BUDGET).await;
    assert_eq!(
        client.read_file("/agents/value", "").await.unwrap(),
        b"retained"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_subtree_reopens_its_files_when_the_founder_switches_volumes() {
    use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, StatRequest};
    use nexus_raft::transport::call_discover_zones_rpc;

    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let identity = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let endpoint = format!("http://{addr}");
    let a = b"confirmed on the original";
    let b = b"from the replacement";
    let old =
        std::env::var("NEXUS_TEST_PREVIOUS_DAEMON").unwrap_or_else(|_| common::bin().to_owned());
    let env = base_env(data.to_str().unwrap(), identity.to_str().unwrap(), &addr);
    let original = [
        "--bind-addr",
        &addr,
        "--cluster-init",
        "library",
        "--cluster-init-mount",
        "/vault=library",
    ];
    let legacy = b"written via the whole-zone mount";
    {
        let mut daemon = Daemon::spawn_binary(&old, &original, &env);
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        fs.write_file("/vault/volumes/a/legacy", legacy, "")
            .await
            .unwrap();
        fs.write_file("/vault/ledger", b"unassigned flat file", "")
            .await
            .unwrap();
    }
    for (boot, volume) in ["a", "b", "a"].into_iter().enumerate() {
        let subtree = format!("/volumes/{volume}");
        let mount = format!("/shelf=library:{subtree}");
        let mut daemon = Daemon::spawn(
            &[
                "--bind-addr",
                &addr,
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/vault=library",
                "--cluster-init-mount",
                &mount,
            ],
            &env,
        );
        daemon.wait_ready(BUDGET).await.unwrap();
        let exports = call_discover_zones_rpc(&endpoint, None, 5).await.unwrap();
        assert!(
            exports.iter().any(|m| m.mount_path == "/shelf"
                && m.zone_id == "library"
                && m.target_subtree == subtree),
            "boot {boot} must publish {mount}: {exports:?}"
        );
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        let mut rpc = NexusVfsServiceClient::connect(endpoint.clone())
            .await
            .unwrap();
        let visible = "/shelf/ledger";
        if boot < 2 {
            let row = rpc
                .stat(StatRequest {
                    path: visible.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(
                !row.is_error && !row.found,
                "boot {boot} empty volume: {row:?}"
            );
            fs.write_file(visible, if boot == 0 { a } else { b }, "")
                .await
                .unwrap();
        }
        let mut expected = vec![
            (
                visible,
                if volume == "a" {
                    a.as_slice()
                } else {
                    b.as_slice()
                },
            ),
            ("/vault/volumes/a/ledger", a.as_slice()),
        ];
        expected.push(("/vault/ledger", b"unassigned flat file"));
        if volume == "a" {
            expected.push(("/shelf/legacy", legacy));
        }
        if boot >= 1 {
            expected.push(("/vault/volumes/b/ledger", b.as_slice()));
        }
        for (path, bytes) in expected {
            let row = rpc
                .stat(StatRequest {
                    path: path.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!row.is_error && row.found, "boot {boot} {path}: {row:?}");
            assert_eq!(row.size as usize, bytes.len(), "boot {boot} Stat({path})");
            assert_eq!(
                fs.read_file(path, "").await.unwrap(),
                bytes,
                "boot {boot} Read({path})"
            );
        }
    }
    let mut previous = Daemon::spawn_binary(&old, &original, &env);
    previous.wait_ready(BUDGET).await.unwrap();
    let mut fs = Vfs::dial_ready(port, BUDGET).await;
    for (path, bytes) in [
        ("/vault/ledger", b"unassigned flat file".as_slice()),
        ("/vault/volumes/a/legacy", legacy.as_slice()),
        ("/vault/volumes/a/ledger", a.as_slice()),
        ("/vault/volumes/b/ledger", b.as_slice()),
    ] {
        assert_eq!(
            fs.read_file(path, "").await.unwrap(),
            bytes,
            "rollback Read({path})"
        );
    }
}

/// Cross-repository acceptance with the local-connector built by Nexus.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "supply the Nexus local-connector cdylib as NEXUS_TEST_LOCAL_CONNECTOR"]
async fn a_remounted_native_volume_recovers_its_discovered_and_written_files() {
    use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, StatRequest};
    let tmp = tempfile::tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    let trust = tmp.path().join("trust");
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let disks = [tmp.path().join("disk-a"), tmp.path().join("disk-b")];
    let originals: [&[u8]; 2] = [b"old contents", b"contents on the replacement disk"];
    let writes: [&[u8]; 2] = [b"first writer", b"replacement writer"];
    std::fs::create_dir(&plugins).unwrap();
    std::fs::create_dir(&trust).unwrap();
    let library = std::path::PathBuf::from(std::env::var_os("NEXUS_TEST_LOCAL_CONNECTOR").unwrap());
    let installed = plugins.join(library.file_name().unwrap());
    std::fs::copy(&library, &installed).unwrap();
    common::search_plugin::sign_plugin(&installed, &trust);
    for (disk, original) in disks.iter().zip(originals) {
        std::fs::create_dir(disk).unwrap();
        std::fs::write(disk.join("ledger"), original).unwrap();
    }

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let endpoint = format!("http://{addr}");
    for (boot, slot) in [0, 1, 0].into_iter().enumerate() {
        let volume = ["a", "b"][slot];
        let mount = format!("/shelf=library:/volumes/{volume}");
        let driver = format!(
            "local-connector:library:/shelf/files:{}",
            serde_json::json!({"local_root": disks[slot]})
        );
        let mut env = base_env(data.to_str().unwrap(), id.to_str().unwrap(), &addr);
        env.push(("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap()));
        let mut daemon = Daemon::spawn(
            &[
                "--bind-addr",
                &addr,
                "--plugin-dir",
                plugins.to_str().unwrap(),
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/vault=library",
                "--cluster-init-mount",
                &mount,
                "--mount-driver",
                &driver,
            ],
            &env,
        );
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut fs = Vfs::dial_ready(port, BUDGET).await;
        let mut rpc = NexusVfsServiceClient::connect(endpoint.clone())
            .await
            .unwrap();
        if boot < 2 {
            fs.write_file("/shelf/files/stored", writes[slot], "")
                .await
                .unwrap();
        }
        for (file, expected) in [("ledger", originals[slot]), ("stored", writes[slot])] {
            assert_eq!(
                std::fs::read(disks[slot].join(file)).unwrap(),
                expected,
                "boot {boot} physical {file}"
            );
            for path in [
                format!("/shelf/files/{file}"),
                format!("/vault/volumes/{volume}/files/{file}"),
            ] {
                let row = rpc
                    .stat(StatRequest {
                        path: path.clone(),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .into_inner();
                assert!(
                    !row.is_error && row.found,
                    "boot {boot} Stat({path}): {row:?}"
                );
                assert_eq!(row.size, expected.len() as i64, "boot {boot} Stat({path})");
                assert_eq!(
                    fs.read_file(&path, "").await.unwrap(),
                    expected,
                    "boot {boot} Read({path})"
                );
            }
        }
    }
}
