//! A stopped learner recovers the control group's deletion and removes its
//! original replica. The TLS founder uses either a boot-declared flat target
//! or one founded through ZoneCreate. Neither target has a parent mount. The
//! founder and the learner each run this build or the released daemon.
//! A Raft message that still names the zone then reaches each node, the
//! founder after a restart of its own, and neither brings up a replica.
//! While a learner on this build returns, the old leader's heartbeats for the
//! zone arrive from the moment it listens, and none reaches a replica.

mod common;

use std::time::Duration;

use common::raft_peer::{
    assert_deleted_zone_refuses, heartbeats_accepted_during, member_channel, member_endpoint,
    node_id,
};
use common::{free_port, free_port_pair, Daemon, ZoneRuntime, LOG_FILTER};
use kernel::kernel::vfs_proto::zone_status_response::Presence;
use tonic::Code;

const ZONE: &str = "victim";
const BUDGET: Duration = Duration::from_secs(180);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_replica_cannot_resurrect_a_deleted_zone() {
    check_returning_learner(Founder::Boot, common::bin(), [common::bin(); 2]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_managed_replica_cannot_resurrect_a_retired_target() {
    check_returning_learner(Founder::Operator, common::bin(), [common::bin(); 2]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_returning_learner_recovers_a_previously_published_flat_retirement() {
    let previous =
        std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").expect("previous cluster binary");
    check_returning_learner(Founder::Boot, &previous, [&previous, common::bin()]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_returning_released_learner_drops_a_zone_this_build_deleted() {
    let previous =
        std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").expect("previous cluster binary");
    check_returning_learner(Founder::Boot, common::bin(), [&previous; 2]).await;
}

#[derive(Clone, Copy)]
enum Founder {
    Boot,
    Operator,
}

/// `publisher` founds the cluster and deletes the zone. `learner` names the
/// binary the learner runs before it stops and the one it returns with.
async fn check_returning_learner(founder_kind: Founder, publisher: &str, learner: [&str; 2]) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fdata = tmp.path().join("f-data").to_string_lossy().into_owned();
    let fid = tmp.path().join("f-id").to_string_lossy().into_owned();
    let jdata = tmp.path().join("j-data").to_string_lossy().into_owned();
    let jid = tmp.path().join("j-id").to_string_lossy().into_owned();

    let fport = free_port_pair();
    let jport = loop {
        let p = free_port();
        if p != fport && p != fport + 1 {
            break p;
        }
    };
    let fadv = format!("127.0.0.1:{fport}");
    let jadv = format!("127.0.0.1:{jport}");

    // ── Founder: TLS-on, enrollments open, victim zone declared ──
    let token = {
        let env = vec![
            ("NEXUS_DATA_DIR", fdata.as_str()),
            ("NEXUS_IDENTITY_DIR", fid.as_str()),
        ];
        let (ok, out, err) = common::cli(&env, &["enroll-token"]);
        assert!(ok, "enroll-token failed: {err}");
        out.trim().to_string()
    };
    // Discovery needs a DECLARED mount (DiscoverZones reports applied
    // mounts), but a topology-declared mount keeps the victim's i_links
    // above zero and deprovision — rightly — refuses to destroy a
    // still-mounted zone. So the discovery mount rides a harmless dummy
    // zone; the victim joins explicitly over RPC and nothing ever mounts
    // it.
    const DUMMY: &str = "discovery-dummy";
    let init_zones = match founder_kind {
        Founder::Boot => format!("{ZONE},{DUMMY}"),
        Founder::Operator => DUMMY.to_owned(),
    };
    let mounts = format!("/{DUMMY}={DUMMY}");
    let founder_env = vec![
        ("NEXUS_DATA_DIR", fdata.as_str()),
        ("NEXUS_IDENTITY_DIR", fid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", fadv.as_str()),
        ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ("NEXUS_CLUSTER_INIT", init_zones.as_str()),
        ("NEXUS_CLUSTER_INIT_MOUNTS", mounts.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut founder = Daemon::spawn_binary(publisher, &["--bind-addr", &fadv], &founder_env);
    founder
        .wait_for_log("control zone up", BUDGET)
        .await
        .expect("TLS founder founds the control zone (the epoch home)");
    founder
        .wait_for_log(&format!("Zone '{DUMMY}' registered"), BUDGET)
        .await
        .expect("founder serves the discovery mount");
    founder
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect("typed surface wired on the founder");

    // ── Joiner: enroll, then join the victim explicitly ──────────────
    let joiner_env = vec![
        ("NEXUS_DATA_DIR", jdata.as_str()),
        ("NEXUS_IDENTITY_DIR", jid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", jadv.as_str()),
        ("NEXUS_PEERS", fadv.as_str()),
        ("NEXUS_JOIN_TOKEN", token.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut joiner = Daemon::spawn_binary(learner[0], &["--bind-addr", &jadv], &joiner_env);
    // The joiner must ALSO hold a control-zone learner replica BEFORE it
    // goes down — that local replica is how the deletion epoch reaches it
    // while it is offline (the data-plane fan-out it is about to miss).
    joiner
        .wait_for_log("Zone '__control__' registered", BUDGET)
        .await
        .expect("joiner joins the control zone (the epoch home's replica)");
    joiner
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .expect("typed surface wired on the joiner");

    // Cluster CA + both node certs.
    let ca = std::fs::read(std::path::Path::new(&jdata).join("tls/ca.pem"))
        .or_else(|_| std::fs::read(std::path::Path::new(&fdata).join("tls/ca.pem")))
        .expect("cluster CA pem");
    let (fcert, fkey) = (
        std::fs::read(std::path::Path::new(&fdata).join("tls/node.pem")).expect("node cert"),
        std::fs::read(std::path::Path::new(&fdata).join("tls/node-key.pem")).expect("node key"),
    );
    let (jcert, jkey) = (
        std::fs::read(std::path::Path::new(&jdata).join("tls/node.pem")).expect("j node cert"),
        std::fs::read(std::path::Path::new(&jdata).join("tls/node-key.pem")).expect("j node key"),
    );

    let mut f_rt = ZoneRuntime::dial_tls(fport, &ca, &fcert, &fkey, BUDGET).await;
    if let Founder::Operator = founder_kind {
        let receipt = f_rt
            .zone_create(ZONE, "op-create-victim", "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "CREATED");
    }
    // Each node's Raft id, as its peer addresses it.
    let founder_id = node_id(&member_channel(fport, &ca, &jcert, &jkey).await).await;
    let joiner_id = node_id(&member_channel(jport, &ca, &fcert, &fkey).await).await;

    // The joiner joins the victim explicitly (no mount involved): a live
    // replica exists on the joiner.
    let mut j_rt = ZoneRuntime::dial_tls(jport, &ca, &jcert, &jkey, BUDGET).await;
    let joined = j_rt
        .zone_join(ZONE, true, "op-join-victim-0000", "")
        .await
        .expect("joiner joins the victim zone over RPC");
    assert_eq!(joined.outcome, "JOINED");

    let status = f_rt.zone_status(ZONE, "").await.expect("victim status");
    assert_eq!(status.presence, i32::from(Presence::Resident));

    // The joiner's local replica dir exists (it joined, then still holds it).
    let victim_dir = std::path::Path::new(&jdata).join(ZONE);
    assert!(
        victim_dir.join("raft").exists(),
        "the joiner must hold a real replica dir before going down"
    );

    drop(j_rt);
    drop(joiner);

    let receipt = f_rt
        .zone_deprovision(ZONE, "op-dep-victim-0001", "")
        .await
        .expect("deprovision succeeds — a down peer must not block it");
    assert_eq!(receipt.outcome, "DEPROVISIONED");
    let post = f_rt.zone_status(ZONE, "").await.expect("post status");
    assert_eq!(post.presence, i32::from(Presence::Deleted));
    assert!(
        post.deletion
            .as_ref()
            .expect("deletion info")
            .deletion_epoch
            > 0,
        "the DELETED answer must carry the recorded epoch"
    );

    let mut joiner2 = Daemon::spawn_binary(learner[1], &["--bind-addr", &jadv], &joiner_env);
    if learner[1] == common::bin() {
        // A leader keeps sending to a member it could not reach, so the
        // zone's heartbeats arrive from the moment the learner listens, ahead
        // of its read of what was deleted while it was down.
        let (accepted, serving) = heartbeats_accepted_during(
            joiner2.wait_for_log("ZoneRuntimeService live", BUDGET),
            member_endpoint(jport, &ca, &fcert, &fkey),
            ZONE,
            founder_id,
            joiner_id,
        )
        .await;
        serving.expect("the restarted learner serves again");
        assert_eq!(
            accepted, 0,
            "a heartbeat for the deleted zone reached a replica the learner had brought up"
        );
        // A learner on this build learns what was deleted while it was down
        // before it acts on its disk: the replica stays closed, and the
        // sweep ahead of every boot action removes it.
        let log = joiner2.drain();
        assert!(
            !log.contains(&format!("Zone '{ZONE}' registered")),
            "the restarted learner brought the deleted zone's replica up:\n{log}"
        );
        let found = log
            .find("predates a recorded deletion")
            .expect("the boot sweep removes the stale replica");
        assert!(
            found < log.find("ZoneRuntimeService live").unwrap(),
            "the boot sweep finds the stale replica before the node serves"
        );
    } else {
        joiner2
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .expect("the restarted learner serves again");
    }
    let mut j_rt = ZoneRuntime::dial_tls(jport, &ca, &jcert, &jkey, BUDGET).await;
    tokio::time::timeout(BUDGET, async {
        while victim_dir.join("raft").exists() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the returning learner must remove its original replica disk");
    let j_status = j_rt.zone_status(ZONE, "").await.expect("joiner status");
    assert_eq!(
        j_status.presence,
        i32::from(Presence::Deleted),
        "global identity: the restarted stale replica answers DELETED, not RESIDENT"
    );

    // ── And the deleted zone cannot be re-created or re-joined (R12) ──
    let err = f_rt
        .zone_create(ZONE, "op-recreate-victim-0002", "")
        .await
        .expect_err("creating a deprovisioned zone must be refused");
    assert_eq!(err.code(), Code::FailedPrecondition, "{}", err.message());
    let err = j_rt
        .zone_join(ZONE, false, "op-rejoin-victim-0003", "")
        .await
        .expect_err("joining a deprovisioned zone must be refused");
    assert_eq!(
        err.code(),
        Code::FailedPrecondition,
        "the join path refuses too — no resurrection via rejoin: {}",
        err.message()
    );

    // ── Nor can a Raft message that still names the zone ──
    // A leader keeps sending to a member it could not reach, and those sends
    // outlive the zone. Each node is asked while it runs this build; the
    // released daemon answers such a message by joining the zone.
    let to_joiner = member_channel(jport, &ca, &fcert, &fkey).await;
    if learner[1] == common::bin() {
        // The boot sweep removed this replica a moment ago; the refusal
        // names the recorded deletion, not that removal.
        assert_deleted_zone_refuses(&to_joiner, ZONE, founder_id, joiner_id, &jdata).await;
    }
    if publisher == common::bin() {
        // The founder removed a running replica and remembers that for a
        // while. A restart clears the memory, and the recorded deletion
        // still refuses.
        drop((f_rt, founder));
        let mut founder = Daemon::spawn(&["--bind-addr", &fadv], &founder_env);
        founder
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .expect("the restarted founder serves again");
        let to_founder = member_channel(fport, &ca, &jcert, &jkey).await;
        assert_deleted_zone_refuses(&to_founder, ZONE, joiner_id, founder_id, &fdata).await;
    }
}
