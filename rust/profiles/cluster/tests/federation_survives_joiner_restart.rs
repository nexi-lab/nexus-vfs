//! Regression: a joiner must be able to READ through its `/agents` federation
//! mount after any restart — including a restart that interrupted the original
//! join before the mount was durable.
//!
//! Root cause (code + experiment): `join_zones_for_boot` joins the zone (logs
//! "Zone registered") FIRST, then wires the `/agents → sharedzone` mount via a
//! separate `mount_async` to the per-node SOLO root. The two commit to
//! different raft groups, so they cannot be atomic. A joiner dropped in that
//! window resumes with the zone fully replicated (raft is fine) yet the mount
//! MISSING — because the mount is LOCAL DERIVED state cached from the peer's
//! `DiscoverZones` topology, not raft state, and `BootAction::Resume` used to
//! trust on-disk state as complete. So `/agents/*` was permanently unroutable
//! (`readdir /agents` → NotMounted) despite the data being present.
//!
//! Fix: `Resume` re-derives federation mounts from peers every boot (the
//! `mount -a` model), idempotently. These tests drive `--no-tls` so a plaintext
//! client verifies the REAL read path (stat + read content), not just a log.

mod common;

use std::time::Duration;

use common::{await_replicated, cli, free_port, Daemon, Vfs, LOG_FILTER};

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";
const MINT_SECRET: &str = "joiner-restart-probe-secret";
const BUDGET: Duration = Duration::from_secs(90);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declared_learner_projects_only_its_zones_across_restart() {
    use nexus_raft::identity::{load, persist_peers, persist_zone_intent, IdentityZoneRole};
    use nexus_raft::transport::{call_discover_zones_rpc, ClientConfig, RaftApiClient};
    use std::collections::BTreeSet;

    let tmp = tempfile::tempdir().expect("tempdir");
    let fport = free_port();
    let jport = free_port();
    let fadv = format!("127.0.0.1:{fport}");
    let jadv = format!("127.0.0.1:{jport}");
    let fdata = tmp.path().join("founder-data");
    let fid = tmp.path().join("founder-id");
    let jdata = tmp.path().join("learner-data");
    let jid = tmp.path().join("learner-id");
    let mut founder = Daemon::spawn(
        &["--bind-addr", &fadv],
        &founder_env(
            fdata.to_str().unwrap(),
            fid.to_str().unwrap(),
            &fadv,
            "sharedzone,other",
            "/agents=sharedzone,/shared=sharedzone,/elsewhere=other",
        ),
    );
    founder
        .wait_ready(BUDGET)
        .await
        .expect("founder publishes both zones");
    let topology = |entries: Vec<nexus_raft::transport::DiscoveredZone>| {
        entries
            .into_iter()
            .map(|m| (m.zone_id, m.mount_path, m.target_subtree))
            .collect::<BTreeSet<_>>()
    };
    let published = topology(
        call_discover_zones_rpc(&format!("http://{fadv}"), None, 5)
            .await
            .unwrap(),
    );
    assert!(published.iter().any(|(z, _, _)| z == "other"));
    let expected: BTreeSet<_> = published
        .into_iter()
        .filter(|(z, _, _)| z == ZONE)
        .collect();
    assert!(expected.contains(&(ZONE.into(), "/agents".into(), "/agents".into())));
    assert!(expected.contains(&(ZONE.into(), "/shared".into(), "/".into())));
    let identity = persist_peers(&jid, &load(&jid).unwrap(), std::slice::from_ref(&fadv)).unwrap();
    persist_zone_intent(&jid, &identity, ZONE, IdentityZoneRole::Learner).unwrap();
    let path = "/agents/first-boot";
    let mut f = Vfs::dial_ready(fport, BUDGET).await;
    f.write_file(path, b"original bytes", "").await.unwrap();
    for boot in ["initial", "restart"] {
        let mut joiner = Daemon::spawn(
            &["--bind-addr", &jadv],
            &joiner_env(jdata.to_str().unwrap(), jid.to_str().unwrap(), &jadv, &fadv),
        );
        joiner
            .wait_ready(BUDGET)
            .await
            .expect("declared learner serves");
        assert_eq!(
            topology(
                call_discover_zones_rpc(&format!("http://{jadv}"), None, 5)
                    .await
                    .unwrap()
            ),
            expected,
            "{boot} scoped publications"
        );
        assert!(!jdata.join("other/raft/raft.redb").exists());
        for (zone, joined) in [(ZONE, true), ("other", false)] {
            let mut authority =
                RaftApiClient::connect(&format!("http://{fadv}"), ClientConfig::default())
                    .await
                    .unwrap()
                    .with_zone_id(zone.to_owned());
            let info = authority.get_cluster_info().await.unwrap();
            let config = info.config.expect("committed membership");
            assert_eq!(config.voters.len(), 1, "{boot} voters in {zone}");
            assert_eq!(config.voters[0].id, info.node_id);
            let learners: Vec<_> = config
                .learners
                .iter()
                .map(|peer| peer.address.as_str())
                .collect();
            let expected_address = format!("http://{jadv}");
            assert_eq!(
                learners,
                if joined {
                    vec![expected_address.as_str()]
                } else {
                    vec![]
                },
                "{boot} learners in {zone}"
            );
        }
        let mut j = Vfs::dial_ready(jport, BUDGET).await;
        await_replicated(&mut j, path, "", BUDGET).await;
        assert_eq!(j.read_file(path, "").await.unwrap(), b"original bytes");
    }
}

fn founder_env<'a>(
    data: &'a str,
    id: &'a str,
    adv: &'a str,
    zones: &'a str,
    mounts: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", id),
        ("NEXUS_ADVERTISE_ADDR", adv),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("NEXUS_CLUSTER_INIT", zones),
        ("NEXUS_CLUSTER_INIT_MOUNTS", mounts),
        ("RUST_LOG", LOG_FILTER),
    ]
}

fn joiner_env<'a>(
    data: &'a str,
    id: &'a str,
    adv: &'a str,
    peers: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", id),
        ("NEXUS_ADVERTISE_ADDR", adv),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("NEXUS_PEERS", peers),
        ("RUST_LOG", LOG_FILTER),
    ]
}

/// Boot a 2-node federation, verify baseline replication, restart the joiner
/// (optionally running an offline `auth mint` on its data dir while stopped),
/// and return whether the founder's post-restart write reaches AND resolves on
/// the joiner (deep read path) — plus read-path evidence for diagnosis.
async fn replication_survives_restart(
    offline_auth_between: bool,
    confirm_baseline: bool,
) -> (bool, String) {
    let zone_registered = format!("Zone '{ZONE}' registered");
    let tmp = tempfile::tempdir().expect("tempdir");
    let fport = free_port();
    let jport = free_port();
    let fdata = tmp.path().join("f-data").to_string_lossy().into_owned();
    let fid = tmp.path().join("f-id").to_string_lossy().into_owned();
    let jdata = tmp.path().join("j-data").to_string_lossy().into_owned();
    let jid = tmp.path().join("j-id").to_string_lossy().into_owned();
    let fadv = format!("127.0.0.1:{fport}");
    let jadv = format!("127.0.0.1:{jport}");
    let mounts = format!("{MOUNT}={ZONE}");
    common::declare_voter(&jid, ZONE);
    let peers = fadv.clone();

    let mut founder = Daemon::spawn(
        &["--bind-addr", &fadv],
        &founder_env(&fdata, &fid, &fadv, ZONE, &mounts),
    );
    founder
        .wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("founder forms + persists sharedzone mount");
    let mut fc = Vfs::dial_ready(fport, BUDGET).await;

    let mut joiner = Daemon::spawn(
        &["--bind-addr", &jadv],
        &joiner_env(&jdata, &jid, &jadv, &peers),
    );
    joiner
        .wait_for_log(&zone_registered, BUDGET)
        .await
        .expect("joiner joins sharedzone");
    let mut jc = Vfs::dial_ready(jport, BUDGET).await;

    // Baseline: replication works. Skipping this (confirm_baseline=false) drops
    // the joiner right after it *registered* the zone locally — possibly BEFORE
    // the founder's `[1,2]` ConfChange has replicated + persisted onto it, which
    // is the mid-join window from_stamp's dance hits.
    if confirm_baseline {
        let before = format!("{MOUNT}/before.txt");
        fc.write_file(&before, b"before", "")
            .await
            .expect("founder write #1");
        await_replicated(&mut jc, &before, "", BUDGET).await;
    }

    // Restart the joiner (optionally with an offline mint between).
    drop(jc);
    drop(joiner);
    tokio::time::sleep(Duration::from_secs(1)).await;

    if offline_auth_between {
        // Mint an sk- key on the STOPPED joiner's data dir — the live
        // boot->stop->mint->restart dance. The mint must open ONLY the auth zone
        // (`root` here, since this cluster is `--no-tls`/auth-off); if it loaded
        // the federated sharedzone it would campaign as a lone node and mutate
        // its term/vote, so the restarted joiner would resume diverged and the
        // founder would lose quorum (`raft: proposal dropped`). This asserts the
        // mint does NOT perturb federated replication.
        //
        // The mint matches the cluster's posture: `--no-tls` (auth-off) + a
        // `user` key. An auth-ON agent mint against an auth-off node is
        // incoherent — an agent cert needs a CA this cluster does not have — and
        // an offline mint on a stopped ENROLLED joiner is exactly what the
        // control-zone contract forbids (it must forward to the live daemon).
        let mint_env = vec![
            ("NEXUS_DATA_DIR", jdata.as_str()),
            ("NEXUS_IDENTITY_DIR", jid.as_str()),
            ("NEXUS_API_KEY_SECRET", MINT_SECRET),
            ("NEXUS_NO_TLS", "true"),
        ];
        let (ok, _o, e) = cli(
            &mint_env,
            &[
                "auth",
                "mint",
                "--no-tls",
                "--subject-type",
                "user",
                "--subject-id",
                "probe",
                "--zone",
                "sharedzone:rw",
                "--name",
                "probe",
            ],
        );
        assert!(ok, "offline mint failed: {e}");
    }

    let mut joiner = Daemon::spawn(
        &["--bind-addr", &jadv],
        &joiner_env(&jdata, &jid, &jadv, &peers),
    );
    joiner
        .wait_for_log(&zone_registered, BUDGET)
        .await
        .expect("restarted joiner re-registers sharedzone");
    let mut jc = Vfs::dial_ready(jport, BUDGET).await;

    // After: does the founder's write reach the joiner AND resolve through the
    // `/agents` mount? Deep read-path — stat (mount routes + entry visible) THEN
    // read (content replicated). A joiner that lost its `/agents → sharedzone`
    // mount on restart fails this even though sharedzone is fully raft-replicated
    // (the mount, not raft, is the gap this test guards).
    let after = format!("{MOUNT}/after.txt");
    fc.write_file(&after, b"after", "")
        .await
        .expect("founder write #2");
    let deadline = std::time::Instant::now() + BUDGET;
    let mut replicated = false;
    while std::time::Instant::now() < deadline {
        if jc.stat_found(&after, "").await {
            if let Ok(v) = jc.read_file(&after, "").await {
                if v.as_slice() == b"after" {
                    replicated = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // On failure, surface the read-path evidence: raft may be fully replicated
    // on the joiner yet `/agents/after.txt` not resolve if the
    // `/agents → sharedzone` mount was not re-established after the restart.
    let f_agents = fc.readdir_names(MOUNT, "").await;
    let j_agents = jc.readdir_names(MOUNT, "").await;
    let j_read = jc.read_file(&after, "").await;
    let both = format!(
        "founder readdir({MOUNT})={f_agents:?}\njoiner readdir({MOUNT})={j_agents:?}\n\
         joiner read({after})={j_read:?}"
    );
    drop(joiner);
    drop(founder);
    (replicated, both)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replication_survives_a_plain_joiner_restart() {
    let (ok, tail) = replication_survives_restart(false, true).await;
    assert!(
        ok,
        "plain restart lost replication.\n--- restarted joiner tail ---\n{tail}"
    );
}

/// Regression for the offline-mint corruption: an `auth mint` run on the
/// STOPPED joiner's data dir (the boot->stop->mint->restart dance) must NOT
/// break federation replication. Before the root-only fix the mint loaded the
/// full ZoneManager — federated `sharedzone` included — and campaigned as a
/// lone node, mutating its persisted term/vote; the joiner then resumed
/// diverged and the founder's post-restart write hit `raft: proposal dropped`
/// (timing-flaky: surfaced on Linux CI, not Windows). The fix opens root-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replication_survives_a_joiner_restart_with_offline_auth_between() {
    let (ok, tail) = replication_survives_restart(true, true).await;
    assert!(
        ok,
        "replication BROKE when the joiner ran an offline `auth mint` between stop and \
         restart — the mint must open root-only, not spin up the federated zone.\n\
         --- restarted joiner tail ---\n{tail}"
    );
}

/// The pinned root cause: a joiner dropped right after local zone registration
/// (`confirm_baseline=false`) — i.e. BEFORE `mount_async` durably wired the
/// `/agents → sharedzone` mount — must still self-heal on restart. Before the
/// fix it resumed with the zone replicated but the mount missing, so
/// `/agents/after.txt` was unroutable forever. The fix re-derives federation
/// mounts from peers on every Resume (the `mount -a` model).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replication_survives_a_joiner_dropped_before_the_mount_is_durable() {
    let (ok, evidence) = replication_survives_restart(false, false).await;
    assert!(
        ok,
        "a joiner dropped mid-join (before its `/agents → sharedzone` mount was durable) came \
         back unable to READ `/agents/after.txt` — sharedzone is raft-replicated, but the mount \
         was not re-established on Resume so the path is unroutable.\n{evidence}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boot_and_restart_restore_only_the_remembered_learners_exports() {
    use nexus_raft::transport::proto::{
        zone_api_service_client::ZoneApiServiceClient, DiscoverZonesRequest, GetClusterInfoRequest,
    };

    let tmp = tempfile::tempdir().unwrap();
    let fdata = tmp.path().join("founder-data").display().to_string();
    let fid = tmp.path().join("founder-id").display().to_string();
    let jdata = tmp.path().join("joiner-data").display().to_string();
    let jid = tmp.path().join("joiner-id");
    let fport = free_port();
    let jport = free_port();
    let fadv = format!("127.0.0.1:{fport}");
    let jadv = format!("127.0.0.1:{jport}");
    let env = founder_env(
        &fdata,
        &fid,
        &fadv,
        "sharedzone,extra",
        "/agents=sharedzone,/sessions=sharedzone,/extra=extra",
    );
    let mut founder = Daemon::spawn(&["--bind-addr", &fadv], &env);
    founder
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut fv = Vfs::dial_ready(fport, BUDGET).await;
    let files = [
        ("/agents/probe", b"agent".as_slice()),
        ("/sessions/probe", b"session".as_slice()),
    ];
    for (path, body) in files {
        fv.write_file(path, body, "").await.unwrap();
    }

    std::fs::create_dir_all(&jid).unwrap();
    std::fs::write(
        jid.join("identity.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema_version":1,
            "peers":[fadv],
            "zones":[{"zone_id":"root","as_role":"voter"},
                     {"zone_id":ZONE,"as_role":"learner"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut env = joiner_env(&jdata, jid.to_str().unwrap(), &jadv, "");
    env.retain(|(key, _)| *key != "NEXUS_PEERS");
    for _ in 0..2 {
        let mut joiner = Daemon::spawn(&["--bind-addr", &jadv], &env);
        joiner
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        let mut directory = ZoneApiServiceClient::connect(format!("http://{jadv}"))
            .await
            .unwrap();
        let mut mounts: Vec<_> = directory
            .discover_zones(DiscoverZonesRequest {})
            .await
            .unwrap()
            .into_inner()
            .zones
            .into_iter()
            .map(|entry| (entry.mount_path, entry.zone_id, entry.target_subtree))
            .collect();
        mounts.sort();
        assert_eq!(
            mounts,
            vec![
                ("/agents".into(), ZONE.into(), "/agents".into()),
                ("/sessions".into(), ZONE.into(), "/sessions".into())
            ]
        );
        let mut jv = Vfs::dial(jport).await.expect("data plane ready");
        for (path, body) in files {
            assert_eq!(jv.stat_zone(path, "").await.as_deref(), Some(ZONE));
            assert_eq!(jv.read_file(path, "").await.unwrap(), body);
        }
        let joiner_id = directory
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: ZONE.into(),
            })
            .await
            .unwrap()
            .into_inner()
            .node_id;
        let mut authority = ZoneApiServiceClient::connect(format!("http://{fadv}"))
            .await
            .unwrap();
        for (zone, learners) in [(ZONE, vec![joiner_id]), ("extra", vec![]), ("root", vec![])] {
            let info = authority
                .get_cluster_info(GetClusterInfoRequest {
                    zone_id: zone.into(),
                })
                .await
                .unwrap()
                .into_inner();
            let config = info.config.unwrap();
            assert_eq!(
                config.voters.iter().map(|n| n.id).collect::<Vec<_>>(),
                vec![info.node_id]
            );
            assert_eq!(
                config.learners.iter().map(|n| n.id).collect::<Vec<_>>(),
                learners
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_discovery_remembers_all_selected_zones_before_joining() {
    let tmp = tempfile::tempdir().unwrap();
    let path = |name: &str| tmp.path().join(name).display().to_string();
    let (fdata, fid, jdata, jid) = (path("fd"), path("fi"), path("jd"), path("ji"));
    let fport = free_port();
    let jport = free_port();
    let fadv = format!("127.0.0.1:{fport}");
    let jadv = format!("127.0.0.1:{jport}");
    let mut founder = Daemon::spawn(
        &["--bind-addr", &fadv],
        &founder_env(&fdata, &fid, &fadv, "alpha,beta", "/alpha=alpha,/beta=beta"),
    );
    founder
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut fv = Vfs::dial_ready(fport, BUDGET).await;
    for zone in ["alpha", "beta"] {
        fv.write_file(&format!("/{zone}/probe"), zone.as_bytes(), "")
            .await
            .unwrap();
    }
    let env = joiner_env(&jdata, &jid, &jadv, &fadv);
    let mut joiner = Daemon::spawn(&["--bind-addr", &jadv], &env);
    joiner
        .wait_for_log(
            "dispatching bootstrap_or_join_zone with per-zone role",
            BUDGET,
        )
        .await
        .unwrap();
    let intent = nexus_raft::identity::load(std::path::Path::new(&jid)).unwrap();
    drop(joiner);
    for name in ["alpha", "beta"] {
        assert!(intent
            .zones
            .iter()
            .any(|z| z.zone_id == name
                && z.as_role == nexus_raft::identity::IdentityZoneRole::Learner));
    }
    let mut resumed = Daemon::spawn(&["--bind-addr", &jadv], &env);
    resumed
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut jv = Vfs::dial(jport).await.unwrap();
    for zone in ["alpha", "beta"] {
        let file = format!("/{zone}/probe");
        assert_eq!(jv.stat_zone(&file, "").await.as_deref(), Some(zone));
        assert_eq!(
            fv.read_file(&file, "").await.unwrap(),
            zone.as_bytes(),
            "founder contents at {file} after writing both zones"
        );
        assert_eq!(
            jv.read_file(&file, "").await.unwrap(),
            zone.as_bytes(),
            "restarted learner contents at {file}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_keeps_the_voting_quorum_and_respects_a_recorded_voter() {
    use nexus_raft::transport::proto::{
        zone_api_service_client::ZoneApiServiceClient, GetClusterInfoRequest,
    };

    for explicit_voter in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let path = |name: &str| tmp.path().join(name).display().to_string();
        let (fdata, fid, jdata, jid) = (path("fd"), path("fi"), path("jd"), path("ji"));
        let fport = free_port();
        let jport = free_port();
        let fadv = format!("127.0.0.1:{fport}");
        let jadv = format!("127.0.0.1:{jport}");
        let mut founder = Daemon::spawn(
            &["--bind-addr", &fadv],
            &founder_env(&fdata, &fid, &fadv, ZONE, "/agents=sharedzone"),
        );
        founder
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        if explicit_voter {
            // A pre-role identity with a named zone denotes a voter.
            std::fs::create_dir_all(&jid).unwrap();
            std::fs::write(
                std::path::Path::new(&jid).join("identity.json"),
                serde_json::to_vec(&serde_json::json!({"schema_version":1, "peers":[fadv],
                    "zones":[{"zone_id":ZONE}]}))
                .unwrap(),
            )
            .unwrap();
        }
        let env = joiner_env(&jdata, &jid, &jadv, &fadv);
        let mut authority = ZoneApiServiceClient::connect(format!("http://{fadv}"))
            .await
            .unwrap();
        for _ in 0..2 {
            let mut member = Daemon::spawn(&["--bind-addr", &jadv], &env);
            member
                .wait_for_log("VFS data plane ready", BUDGET)
                .await
                .unwrap();
            let request = GetClusterInfoRequest {
                zone_id: ZONE.into(),
            };
            let local = ZoneApiServiceClient::connect(format!("http://{jadv}"))
                .await
                .unwrap()
                .get_cluster_info(request.clone())
                .await
                .unwrap()
                .into_inner();
            let current = authority
                .get_cluster_info(request)
                .await
                .unwrap()
                .into_inner();
            for config in [local.config.unwrap(), current.config.unwrap()] {
                let mut voters = config.voters.into_iter().map(|m| m.id).collect::<Vec<_>>();
                voters.sort_unstable();
                let mut expected = vec![current.node_id];
                if explicit_voter {
                    expected.push(local.node_id);
                }
                expected.sort_unstable();
                assert_eq!(voters, expected);
                let learners = config
                    .learners
                    .into_iter()
                    .map(|m| m.id)
                    .collect::<Vec<_>>();
                assert_eq!(
                    learners,
                    if explicit_voter {
                        vec![]
                    } else {
                        vec![local.node_id]
                    }
                );
            }
        }
        if !explicit_voter {
            let mut fs = Vfs::dial_ready(fport, BUDGET).await;
            fs.write_file("/agents/after", b"confirmed", "")
                .await
                .unwrap();
            assert_eq!(
                fs.read_file("/agents/after", "").await.unwrap(),
                b"confirmed"
            );
        }
    }
}
