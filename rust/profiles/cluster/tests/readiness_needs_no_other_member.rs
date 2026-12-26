//! "VFS data plane ready" is announced when this node's declared topology is
//! applied, which is what the node decides by itself. Whether a zone admits an
//! operation is answered by that operation: a zone's voters can become
//! unreachable at any time after readiness as well as before it.
//!
//! A node restarted while the voter of a zone it learns is away is therefore
//! ready, and it names that zone and its voters when it announces readiness, so
//! that an operator can tell a member that is not up from a zone of the node's
//! own that did not elect.
//!
//! The setup enrolls a real joiner, stops both nodes and starts the joiner
//! alone. Its topology was applied at its first boot, so convergence needs no
//! proposal, while the zones it learns cannot elect without the founder.
//!
//! What such a node serves while it is cut off, and that it serves the zone
//! again when the voter returns, is pinned with a client in
//! `federation_survives_joiner_restart`.

mod common;

use std::time::Duration;

use common::{cli, free_port, free_port_pair, Daemon, LOG_FILTER};

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/shared";
const BUDGET: Duration = Duration::from_secs(90);
/// What a node logs, when it announces readiness, for each zone that has no
/// leader.
const NO_LEADER: &str = "serving without a leader for this zone";

#[tokio::test]
async fn a_node_restarted_without_its_zones_voter_is_ready_and_names_the_zone() {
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
    let mounts = format!("{MOUNT}={ZONE}");

    // ── founder mints a join token, then serves ───────────────────────────────
    let token = {
        let env = vec![
            ("NEXUS_DATA_DIR", fdata.as_str()),
            ("NEXUS_IDENTITY_DIR", fid.as_str()),
            ("NEXUS_ADVERTISE_ADDR", fadv.as_str()),
        ];
        let (ok, out, err) = cli(&env, &["enroll-token"]);
        assert!(ok, "enroll-token failed: {err}");
        out.trim().to_string()
    };

    let founder_env = vec![
        ("NEXUS_DATA_DIR", fdata.as_str()),
        ("NEXUS_IDENTITY_DIR", fid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", fadv.as_str()),
        ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("NEXUS_CLUSTER_INIT_MOUNTS", mounts.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut founder = Daemon::spawn(&["--bind-addr", &fadv], &founder_env);
    founder
        .wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("founder forms the zone");

    // ── joiner enrolls: the zone is now TWO voters ────────────────────────────
    let joiner_env = vec![
        ("NEXUS_DATA_DIR", jdata.as_str()),
        ("NEXUS_IDENTITY_DIR", jid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", jadv.as_str()),
        ("NEXUS_PEERS", fadv.as_str()),
        ("NEXUS_JOIN_TOKEN", token.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut joiner = Daemon::spawn(&["--bind-addr", &jadv], &joiner_env);

    joiner
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("a joiner with a reachable leader becomes ready");

    // ── the founder goes away, and the joiner restarts alone ──────────────────
    drop(founder);
    drop(joiner);

    let mut alone = Daemon::spawn(&["--bind-addr", &jadv], &joiner_env);

    alone
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("a node cut off from its zones' voter announces readiness");
    // The report precedes the readiness line. Which zones it names is not this
    // contract; here every zone the joiner learns has the founder as a voter,
    // and `root` has the joiner as its only one.
    let log = alone.drain();
    let reports: Vec<&str> = log.lines().filter(|l| l.contains(NO_LEADER)).collect();
    assert!(
        !reports.is_empty(),
        "a node cut off from its zones' voter named no zone without a leader:\n{log}"
    );
    for report in &reports {
        assert!(
            report.contains("zone=")
                && report.contains("voters=")
                && report.contains("votes_here="),
            "the report names the zone, its voters and whether this node is one; got: {report}"
        );
        assert!(
            !report.contains("zone=root "),
            "the node's own root zone was reported without a leader: {report}"
        );
    }
}

/// A node that is the only voter of every zone it hosts leads each of them from its
/// opening. Its restart announces readiness with a leader in every zone, and reports
/// none.
#[tokio::test]
async fn a_restarted_solo_node_is_ready_and_reports_no_zone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data").to_string_lossy().into_owned();
    let id = tmp.path().join("id").to_string_lossy().into_owned();
    let addr = format!("127.0.0.1:{}", free_port());
    let mounts = format!("{MOUNT}={ZONE}");
    let env = [
        ("NEXUS_DATA_DIR", data.as_str()),
        ("NEXUS_IDENTITY_DIR", id.as_str()),
        ("NEXUS_ADVERTISE_ADDR", addr.as_str()),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("NEXUS_CLUSTER_INIT_MOUNTS", mounts.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let mut founder = Daemon::spawn(&["--bind-addr", &addr], &env);
    founder
        .wait_ready(BUDGET)
        .await
        .expect("a solo founder becomes ready");
    founder.stop().await;

    let mut restarted = Daemon::spawn(&["--bind-addr", &addr], &env);
    restarted
        .wait_ready(BUDGET)
        .await
        .expect("a restarted solo node becomes ready");
    let log = restarted.drain();
    assert!(
        !log.contains(NO_LEADER),
        "a node that is every zone's only voter reported a zone without a leader:\n{log}"
    );
    assert!(
        log.contains("raft leadership changed") && log.contains("role=Leader"),
        "the restarted node reports the zones it leads:\n{log}"
    );
    for waiting in ["role=Follower", "role=PreCandidate", "role=Candidate"] {
        assert!(
            !log.contains(waiting),
            "a zone's only voter was seen as {waiting}:\n{log}"
        );
    }
}
