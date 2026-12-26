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
#[path = "federation_survives_joiner_restart/quorum.rs"]
mod quorum;
#[path = "common/raft_member.rs"]
mod raft_member;

use std::time::Duration;

use common::{await_replicated, cli, free_port, Daemon, Vfs, LOG_FILTER};

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";
const MINT_SECRET: &str = "joiner-restart-probe-secret";
const BUDGET: Duration = Duration::from_secs(90);
/// What a node logs, when it announces readiness, for each zone that has no
/// leader.
const NO_LEADER: &str = "serving without a leader for this zone";
/// An operation on a zone whose voters are away is answered within this time.
const ANSWER_BOUND: Duration = Duration::from_secs(30);
/// A zone is served again within this time of its leader being heard.
const SERVES_AGAIN: Duration = Duration::from_secs(10);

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
            "/agents=sharedzone,/shared=sharedzone,/elsewhere=other",
            "sharedzone,other",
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
    for boot in ["initial", "restart", "restart with v1 identity"] {
        if boot == "restart with v1 identity" {
            let v1 = serde_json::json!({ "schema_version": 1, "peers": [&fadv] });
            std::fs::write(
                jid.join(nexus_raft::identity::IDENTITY_FILE),
                serde_json::to_vec(&v1).unwrap(),
            )
            .unwrap();
            assert!(load(&jid).unwrap().zones.is_empty());
        }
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
    mounts: &'a str,
    zones: &'a str,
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
    let peers = fadv.clone();

    let mut founder = Daemon::spawn(
        &["--bind-addr", &fadv],
        &founder_env(&fdata, &fid, &fadv, &mounts, ZONE),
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

/// A learner restarted while the only voter of its zone is away recovers its
/// mounts from another learner and finds them where it applied them, as the
/// released daemon does. It serves: its own zone takes writes, and the zone
/// without a voter answers each operation within a bound and admits no write.
/// The same process serves that zone again as soon as it hears the voter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_restarted_without_the_zone_voter_serves_its_own_zone_and_the_zone_when_it_returns(
) {
    use nexus_raft::identity::{load, persist_peers, persist_zone_intent, IdentityZoneRole};

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
    let (fport, aport, bport) = (free_port(), free_port(), free_port());
    let fadv = format!("127.0.0.1:{fport}");
    let aadv = format!("127.0.0.1:{aport}");
    let badv = format!("127.0.0.1:{bport}");
    let (fdata, fid) = (dir("f-data"), dir("f-id"));
    let (adata, aid) = (dir("a-data"), dir("a-id"));
    let (bdata, bid) = (dir("b-data"), dir("b-id"));
    let mounts = format!("{MOUNT}={ZONE}");
    // Each learner names the founder and the other learner, so a restarted
    // learner recovers the published mounts while the founder is away.
    let apeers = format!("{fadv},{badv}");
    let bpeers = format!("{fadv},{aadv}");
    for (id, peers) in [(&aid, [&fadv, &badv]), (&bid, [&fadv, &aadv])] {
        let id = std::path::Path::new(id);
        let identity = persist_peers(id, &load(id).unwrap(), &peers.map(String::clone)).unwrap();
        persist_zone_intent(id, &identity, ZONE, IdentityZoneRole::Learner).unwrap();
    }

    let fenv = founder_env(&fdata, &fid, &fadv, &mounts, ZONE);
    let aenv = joiner_env(&adata, &aid, &aadv, &apeers);
    let benv = joiner_env(&bdata, &bid, &badv, &bpeers);
    let mut founder = Daemon::spawn(&["--bind-addr", &fadv], &fenv);
    founder
        .wait_ready(BUDGET)
        .await
        .expect("founder serves the zone");
    let mut restarted = Daemon::spawn(&["--bind-addr", &aadv], &aenv);
    let mut staying = Daemon::spawn(&["--bind-addr", &badv], &benv);
    for (learner, name) in [(&mut restarted, "first"), (&mut staying, "second")] {
        learner
            .wait_ready(BUDGET)
            .await
            .unwrap_or_else(|log| panic!("the {name} learner serves: {log}"));
    }

    let before = format!("{MOUNT}/before.txt");
    let mut f = Vfs::dial_ready(fport, BUDGET).await;
    f.write_file(&before, b"before", "")
        .await
        .expect("founder write before the outage");
    for port in [aport, bport] {
        let mut learner = Vfs::dial_ready(port, BUDGET).await;
        await_replicated(&mut learner, &before, "", BUDGET).await;
    }

    // The zone loses its only voter, and one learner restarts without it.
    drop(f);
    drop(founder);
    drop(restarted);
    let mut restarted = Daemon::spawn(&["--bind-addr", &aadv], &aenv);
    // The other learner reports the published mount, and this boot mounts it
    // while the zone behind it has no voter.
    restarted
        .wait_for_log("reconciled_zones=1", BUDGET)
        .await
        .expect("the learner mounts the zone its peer reports while the voter is away");
    // Its routing needs no other member, so it serves, and it names the zone
    // that has no leader.
    restarted
        .wait_ready(BUDGET)
        .await
        .expect("a learner cut off from its zone's voter serves");
    assert!(
        restarted.log_contains(NO_LEADER),
        "the learner named no zone without a leader:\n{}",
        restarted.drain()
    );
    let mut a = Vfs::dial_ready(aport, BUDGET).await;
    // The zone it leads takes a write and reads it back.
    let own = "/kept-while-cut-off.txt";
    a.write_file(own, b"own", "")
        .await
        .expect("a write to the learner's own zone while the voter is away");
    assert_eq!(a.read_file(own, "").await.unwrap(), b"own");
    // The zone without a voter answers, and admits no write.
    let lost = format!("{MOUNT}/while-away.txt");
    let refused = tokio::time::timeout(ANSWER_BOUND, a.write_file(&lost, b"lost", ""))
        .await
        .expect("a write to a zone without a voter is answered");
    assert!(
        refused.is_err(),
        "a zone without a voter admitted a write:\n{}",
        restarted.drain()
    );
    tokio::time::timeout(ANSWER_BOUND, a.read_file(&before, ""))
        .await
        .map(drop)
        .expect("a read of a zone without a voter is answered");

    // The voter returns, and the same learner process serves the zone again.
    let mut founder = Daemon::spawn(&["--bind-addr", &fadv], &fenv);
    founder
        .wait_ready(BUDGET)
        .await
        .expect("founder resumes the zone");
    let heard = format!("raft leadership changed zone={ZONE} role=Follower leader=");
    restarted
        .wait_for_log(&heard, BUDGET)
        .await
        .expect("the learner hears the zone's leader");
    let since = std::time::Instant::now();
    loop {
        match a.read_file(&before, "").await {
            Ok(body) => {
                assert_eq!(body, b"before");
                break;
            }
            Err(error) => assert!(
                since.elapsed() < SERVES_AGAIN,
                "the learner did not serve the zone {SERVES_AGAIN:?} after it heard its leader: \
                 {error}\n{}",
                restarted.drain()
            ),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    a.write_file(&format!("{MOUNT}/from-the-learner.txt"), b"forwarded", "")
        .await
        .expect("the learner's write reaches the returned voter");
    let after = format!("{MOUNT}/after.txt");
    let mut f = Vfs::dial_ready(fport, BUDGET).await;
    f.write_file(&after, b"after", "")
        .await
        .expect("founder write after the outage");
    await_replicated(&mut a, &after, "", BUDGET).await;
    assert_eq!(a.read_file(&after, "").await.unwrap(), b"after");
    drop(staying);
}
