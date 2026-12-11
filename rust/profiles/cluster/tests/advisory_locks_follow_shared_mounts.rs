//! A lock on a shared subtree must contend across nodes and mount aliases,
//! while node-local root locks and other subtrees stay independent. A learner
//! must recover after losing a reply to a receiver lock or a mailbox append.
//! For rolling-upgrade checks, set NEXUS_LOCK_TEST_VOTER_BINARY and/or
//! NEXUS_LOCK_TEST_LEARNER_BINARY to the cluster executable for that role.
//! Cargo's current binary supplies each unspecified role.
mod common;
#[path = "../../../raft/tests/common/throttled_link.rs"]
mod throttled_link;

use std::time::Duration;

use common::{bin, cli_with_binary, free_port, Daemon, Vfs, ZoneRuntime, LOG_FILTER};
use tokio::{
    io,
    net::{TcpListener, TcpStream},
    sync::broadcast,
};

const BUDGET: Duration = Duration::from_secs(60);

struct SharedPair {
    founder: Vfs,
    learner: Vfs,
    founder_port: u16,
    learner_port: u16,
    _founder_process: Daemon,
    _learner_process: Daemon,
    _data: tempfile::TempDir,
}

async fn shared_pair(fp: u16, advertised_founder: &str) -> SharedPair {
    let jp = free_port();
    shared_pair_at(fp, advertised_founder, jp, &format!("127.0.0.1:{jp}")).await
}

async fn shared_pair_at(
    fp: u16,
    advertised_founder: &str,
    jp: u16,
    advertised_learner: &str,
) -> SharedPair {
    let temp = tempfile::tempdir().unwrap();
    let fdata = temp
        .path()
        .join("founder-data")
        .to_string_lossy()
        .into_owned();
    let fid = temp
        .path()
        .join("founder-id")
        .to_string_lossy()
        .into_owned();
    let jdata = temp
        .path()
        .join("joiner-data")
        .to_string_lossy()
        .into_owned();
    let jid = temp.path().join("joiner-id").to_string_lossy().into_owned();
    let faddr = format!("127.0.0.1:{fp}");
    let jaddr = format!("127.0.0.1:{jp}");
    let fenv = [
        ("NEXUS_DATA_DIR", fdata.as_str()),
        ("NEXUS_IDENTITY_DIR", fid.as_str()),
        ("NEXUS_ADVERTISE_ADDR", advertised_founder),
        ("NEXUS_CLUSTER_INIT", "sharedzone"),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/alias=sharedzone"),
        ("NEXUS_NO_TLS", "true"),
        ("RUST_LOG", LOG_FILTER),
    ];
    let jenv = [
        ("NEXUS_DATA_DIR", jdata.as_str()),
        ("NEXUS_IDENTITY_DIR", jid.as_str()),
        ("NEXUS_BIND_ADDR", jaddr.as_str()),
        ("NEXUS_ADVERTISE_ADDR", advertised_learner),
        ("NEXUS_PEERS", advertised_founder),
        ("NEXUS_NO_TLS", "true"),
        ("RUST_LOG", LOG_FILTER),
    ];
    let voter_binary =
        std::env::var("NEXUS_LOCK_TEST_VOTER_BINARY").unwrap_or_else(|_| bin().into());
    let learner_binary =
        std::env::var("NEXUS_LOCK_TEST_LEARNER_BINARY").unwrap_or_else(|_| bin().into());
    let mut founder = Daemon::spawn_binary(&voter_binary, &["--bind-addr", &faddr], &fenv);
    founder
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let (ok, _, err) = cli_with_binary(
        &learner_binary,
        &jenv,
        &[
            "join",
            advertised_founder,
            "sharedzone",
            "/sharedzone",
            "--as",
            "learner",
        ],
    );
    assert!(ok, "learner prejoin: {err}");
    let mut joiner = Daemon::spawn_binary(&learner_binary, &["--bind-addr", &jaddr], &jenv);
    joiner
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    SharedPair {
        founder: Vfs::dial_ready(fp, BUDGET).await,
        learner: Vfs::dial_ready(jp, BUDGET).await,
        founder_port: fp,
        learner_port: jp,
        _founder_process: founder,
        _learner_process: joiner,
        _data: temp,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_receiver_has_one_holder_across_nodes_and_aliases() {
    let port = free_port();
    let mut pair = shared_pair(port, &format!("127.0.0.1:{port}")).await;
    let (f, j) = (&mut pair.founder, &mut pair.learner);

    let path = "/agents/worker/receiver";
    let alias = "/alias/agents/worker/receiver";
    let holder = f.try_lock(path, "", 60_000).await.unwrap().unwrap();
    assert_eq!(
        j.try_lock(path, "", 60_000).await.unwrap(),
        None,
        "a second node must not acquire its own root-zone copy of the shared lock"
    );
    assert_eq!(
        j.try_lock(alias, "", 60_000).await.unwrap(),
        None,
        "another spelling of the same shared subtree must contend"
    );
    assert_eq!(
        j.try_lock(alias, &holder, 60_000).await.unwrap(),
        Some(holder.clone()),
        "renew must resolve the same domain and key as acquire"
    );

    // These prefixes expose different subtrees of ONE shared zone. Stripping
    // just the mount prefix would collapse both onto /worker/receiver.
    assert!(j
        .try_lock("/conversations/worker/receiver", "", 60_000)
        .await
        .unwrap()
        .is_some());

    assert!(j.unlock(alias, &holder).await.unwrap());
    let successor = j.try_lock(path, "", 60_000).await.unwrap().unwrap();
    assert_eq!(f.try_lock(alias, "", 60_000).await.unwrap(), None);
    assert_eq!(
        f.try_lock(path, &holder, 60_000).await.unwrap(),
        None,
        "the released holder cannot renew after takeover"
    );
    assert!(f.unlock(alias, &successor).await.unwrap());

    // Each daemon's SOLO root remains its own coordination domain.
    assert!(f
        .try_lock("/node-private/seat", "", 60_000)
        .await
        .unwrap()
        .is_some());
    assert!(j
        .try_lock("/node-private/seat", "", 60_000)
        .await
        .unwrap()
        .is_some());
}

// A link interruption can leave an established HTTP/2 connection unable to
// receive replies even when a new connection to the same endpoint works.
async fn relay(listener: TcpListener, port: u16, interrupt: broadcast::Sender<()>) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (incoming, _) = accepted.unwrap();
                let mut interrupted = interrupt.subscribe();
                connections.spawn(async move {
                    let Ok(upstream) = TcpStream::connect(("127.0.0.1", port)).await else { return };
                    let (mut request, mut reply) = incoming.into_split();
                    let (mut response, mut forward) = upstream.into_split();
                    let replies = async {
                        tokio::select! {
                            biased;
                            _ = interrupted.recv() => std::future::pending::<()>().await,
                            _ = io::copy(&mut response, &mut reply) => {},
                        }
                    };
                    tokio::select! {
                        _ = io::copy(&mut request, &mut forward) => {},
                        _ = replies => {},
                    }
                });
            }
            Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
        }
    }
}

async fn relayed_pair() -> (
    SharedPair,
    broadcast::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let founder_port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let advertised = listener.local_addr().unwrap().to_string();
    let (interrupt, _) = broadcast::channel(1);
    let router = tokio::spawn(relay(listener, founder_port, interrupt.clone()));
    let pair = shared_pair(founder_port, &advertised).await;
    (pair, interrupt, router)
}

async fn wait_for_replication(founder_port: u16, learner_port: u16) {
    let mut voter_status = ZoneRuntime::dial_ready(founder_port, BUDGET).await;
    let committed = voter_status
        .zone_status("sharedzone", "")
        .await
        .unwrap()
        .cluster
        .unwrap()
        .commit_index;
    let mut learner_status = ZoneRuntime::dial_ready(learner_port, BUDGET).await;
    tokio::time::timeout(BUDGET, async {
        loop {
            let status = learner_status.zone_status("sharedzone", "").await.unwrap();
            if status.cluster.unwrap().applied_index >= committed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the original learner must apply the observed voter commit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caught_up_learner_can_forward_a_new_lock_after_losing_a_reply() {
    let (mut pair, interrupt, router) = relayed_pair().await;
    let (leader, learner) = (&mut pair.founder, &mut pair.learner);
    let seat = "/agents/worker/receiver";

    let warm = learner.try_lock(seat, "", 60_000).await.unwrap().unwrap();
    assert!(learner.unlock(seat, &warm).await.unwrap());
    interrupt.send(()).unwrap();

    let lost = tokio::time::timeout(BUDGET, learner.try_lock(seat, "", 60_000))
        .await
        .expect("the RPC must return an outcome");
    assert!(lost.is_err(), "the reply should be unavailable: {lost:?}");
    assert_eq!(
        leader.try_lock(seat, "", 60_000).await.unwrap(),
        None,
        "the original acquisition must already hold the lock at the voter"
    );

    wait_for_replication(pair.founder_port, pair.learner_port).await;

    let other = "/agents/other/receiver";
    let holder = learner
        .try_lock(other, "", 60_000)
        .await
        .expect("the same learner must forward a fresh lock to the reachable voter")
        .unwrap();
    assert_eq!(
        leader
            .try_lock(other, &holder, 60_000)
            .await
            .unwrap()
            .as_deref(),
        Some(holder.as_str())
    );
    assert!(learner.unlock(other, &holder).await.unwrap());
    router.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_mailbox_append_remains_unknown_and_is_not_replayed() {
    let (mut pair, interrupt, router) = relayed_pair().await;
    let (leader, learner) = (&mut pair.founder, &mut pair.learner);
    // An acquisition can hide a second submission through contention. Stream
    // offsets expose every committed append, including an accidental replay.
    let path = "/conversations/transcript";
    let original = br#"{"send_id":"original"}"#;
    let later = br#"{"send_id":"later"}"#;
    learner.create_stream(path, "").await.unwrap();
    assert_eq!(learner.stream_write(path, b"ready", "").await.unwrap(), 0);
    interrupt.send(()).unwrap();
    let reply = tokio::time::timeout(BUDGET, learner.stream_write_raw(path, original, ""))
        .await
        .expect("the unanswered append must return")
        .unwrap();
    assert!(reply.is_error, "append with a lost reply: {reply:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&reply.error_payload).unwrap();
    assert_eq!(
        envelope["code"].as_i64(),
        Some(transport::grpc::RpcErrorCode::OutcomeUnknown as i64),
        "{envelope}"
    );
    let confirmed = leader.stream_read_at(path, 1, "").await.unwrap();
    assert!(!confirmed.is_error, "{}", confirmed.error_payload);
    assert_eq!(confirmed.data, original);

    assert_eq!(learner.stream_write(path, later, "").await.unwrap(), 2);
    wait_for_replication(pair.founder_port, pair.learner_port).await;
    for reader in [leader, learner] {
        assert_transcript(reader, path, &[b"ready", original, later]).await;
    }
    router.abort();
}

async fn assert_transcript(reader: &mut Vfs, path: &str, frames: &[&[u8]]) {
    for (offset, expected) in frames.iter().copied().enumerate() {
        let read = reader
            .stream_read_at(path, offset as u64, "")
            .await
            .unwrap();
        assert!(!read.is_error, "{}", read.error_payload);
        assert_eq!(read.data, expected);
        assert_eq!(read.next_offset, offset as u64 + 1);
    }
    let end = reader
        .stream_read_at(path, frames.len() as u64, "")
        .await
        .unwrap();
    assert!(!end.is_error, "{}", end.error_payload);
    assert!(end.eof && end.data.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_original_learner_can_append_after_a_two_way_partition() {
    let founder_port = free_port();
    let learner_port = free_port();
    let to_voter =
        throttled_link::ThrottledLink::start(&format!("127.0.0.1:{founder_port}"), 0).await;
    let to_learner =
        throttled_link::ThrottledLink::start(&format!("127.0.0.1:{learner_port}"), 0).await;
    let mut pair = shared_pair_at(
        founder_port,
        &to_voter.address().to_string(),
        learner_port,
        &to_learner.address().to_string(),
    )
    .await;
    let (voter, learner) = (&mut pair.founder, &mut pair.learner);
    let path = "/conversations/transcript";
    learner.create_stream(path, "").await.unwrap();
    assert_eq!(learner.stream_write(path, b"before", "").await.unwrap(), 0);
    wait_for_replication(founder_port, learner_port).await;
    assert!(to_voter.connections() > 0 && to_learner.connections() > 0);

    to_voter.set_down(true);
    to_learner.set_down(true);
    assert_eq!(voter.stream_write(path, b"partition", "").await.unwrap(), 1);
    let lost = tokio::time::timeout(
        BUDGET,
        learner.try_lock("/agents/partition/receiver", "", 60_000),
    )
    .await
    .expect("the isolated learner must return an outcome");
    assert!(lost.is_err(), "isolated learner lock: {lost:?}");
    let mut authority = ZoneRuntime::dial_ready(founder_port, BUDGET).await;
    let mut replica = ZoneRuntime::dial_ready(learner_port, BUDGET).await;
    let committed = authority
        .zone_status("sharedzone", "")
        .await
        .unwrap()
        .cluster
        .unwrap()
        .commit_index;
    let applied = replica
        .zone_status("sharedzone", "")
        .await
        .unwrap()
        .cluster
        .unwrap()
        .applied_index;
    assert!(
        applied < committed,
        "learner applied {applied}, voter committed {committed}"
    );

    to_voter.set_down(false);
    to_learner.set_down(false);
    wait_for_replication(founder_port, learner_port).await;
    // The first fresh append uses the same learner process and client as before the partition.
    assert_eq!(learner.stream_write(path, b"after", "").await.unwrap(), 2);
    wait_for_replication(founder_port, learner_port).await;
    for endpoint in [voter, learner] {
        assert_transcript(endpoint, path, &[b"before", b"partition", b"after"]).await;
    }
}
