//! A learner a few entries behind when the leader compacts is caught up by
//! appends, not by a snapshot.
//!
//! A single-voter zone commits and compacts on the leader's own append, so at
//! each compaction a learner's last few entries are typically still in
//! flight. A compaction of the whole log up to the applied index would put
//! those entries below `first_index`, and every compaction would then need an
//! InstallSnapshot of the whole zone. The leader keeps the entries a peer it
//! is still feeding needs, from that peer's `matched` index on, and one
//! compaction threshold behind it, and no more.
//!
//! Topology: a founder (sole voter, leader) and a learner behind a
//! [`LossyLink`]. Every write happens while the link starves the learner, so
//! every compaction happens with the learner behind, by at most `LAG` entries.
//! The link then heals, and the next write window opens once the learner has
//! caught up and the leader holds its acknowledgement: the leader compacts by
//! the `matched` index it has for the learner, which trails the learner's own
//! log by that acknowledgement's trip.
//! The link refuses any snapshot while starving and counts any it forwards, so
//! a snapshot attempt in either mode is visible.

#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "common/lossy_link.rs"]
mod lossy_link;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use lossy_link::{LossyLink, PASS, STARVE};
use nexus_raft::prelude::{Command, FullStateMachine, RaftStorage, ZoneConsensus};
use nexus_raft::transport::call_join_zone_rpc;
use nexus_raft::ZoneManager;
use tempfile::TempDir;

const ZONE: &str = "sharedzone";
const SNAPSHOT_THRESHOLD: u64 = 16;
/// Entries written per starved window.
const LAG: u64 = 3;
const BUDGET: Duration = Duration::from_secs(30);

fn node_dir() -> (TempDir, u64) {
    let dir = TempDir::new().expect("node dir");
    let id = loop {
        let id = rand::random::<u64>();
        if id != 0 {
            break id;
        }
    };
    std::fs::write(dir.path().join(".node_id"), id.to_be_bytes()).expect("write .node_id");
    (dir, id)
}

async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + BUDGET;
    while !done() {
        assert!(Instant::now() < deadline, "{what} within {BUDGET:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn write(node: &ZoneConsensus<FullStateMachine>, key: &str) {
    node.propose(Command::SetMetadata {
        key: key.to_string(),
        value: key.as_bytes().to_vec(),
    })
    .await
    .unwrap_or_else(|error| panic!("write {key}: {error}"));
}

/// The zone's raft log directory under a node's data directory.
fn raft_dir(root: &Path) -> PathBuf {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read node dir").flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if path.file_name().is_some_and(|name| name == "raft")
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|zone| zone == ZONE)
            {
                return path;
            }
            pending.push(path);
        }
    }
    panic!("no {ZONE}/raft under {}", root.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_behind_by_a_few_entries_at_compaction_catches_up_by_appends() {
    // This binary's own process: no other test reads the variable.
    std::env::set_var(
        "NEXUS_SC_SNAPSHOT_THRESHOLD",
        SNAPSHOT_THRESHOLD.to_string(),
    );

    let (leader_dir, leader_id) = node_dir();
    let leader_bind = common::node_bind_addr();
    let leader_zm = ZoneManager::with_node_id(
        "leader",
        leader_id,
        leader_dir.path().to_str().unwrap(),
        vec![],
        &leader_bind,
        None,
        Some(leader_bind.clone()),
        None,
    )
    .expect("leader");
    let leader = leader_zm
        .create_zone(ZONE)
        .expect("create zone")
        .consensus_node();
    eventually("the founder elects itself", || leader.is_leader()).await;

    let (learner_dir, learner_id) = node_dir();
    let learner_bind = common::node_bind_addr();
    let link_addr = common::node_bind_socket_addr();
    let link = LossyLink::start(link_addr, &learner_bind).await;
    let learner_zm = ZoneManager::with_node_id(
        "learner",
        learner_id,
        learner_dir.path().to_str().unwrap(),
        vec![],
        &learner_bind,
        None,
        Some(link_addr.to_string()),
        None,
    )
    .expect("learner");
    let learner = learner_zm
        .join_zone(ZONE, true)
        .expect("learner join_zone")
        .consensus_node();
    let joined = call_join_zone_rpc(
        &format!("http://{leader_bind}"),
        ZONE,
        learner_id,
        &format!("http://{link_addr}"),
        true,
        None,
        30,
    )
    .await
    .expect("JoinZone RPC");
    assert!(joined.success, "JoinZone: {:?}", joined.error);
    write(&leader, "/joined").await;
    let acknowledged = || {
        learner.applied_index() >= leader.applied_index()
            && leader
                .replication()
                .peers
                .iter()
                .any(|peer| peer.node_id == learner_id && peer.matched >= leader.last_index())
    };
    eventually(
        "the leader holds the learner's acknowledgement of its log",
        acknowledged,
    )
    .await;
    let forwarded_before = link.snapshots_forwarded.load(Ordering::SeqCst);

    // Enough windows for several compactions, each with the learner behind.
    let windows = 4 * SNAPSHOT_THRESHOLD / LAG + 1;
    for window in 0..windows {
        link.set(STARVE);
        for i in 0..LAG {
            write(&leader, &format!("/w{window}/{i}")).await;
        }
        link.set(PASS);
        eventually(
            "the leader holds the learner's acknowledgement of the window",
            acknowledged,
        )
        .await;
    }

    assert_eq!(
        link.snapshots_refused.load(Ordering::SeqCst),
        0,
        "no compaction left the starved learner needing a snapshot"
    );
    assert_eq!(
        link.snapshots_forwarded.load(Ordering::SeqCst),
        forwarded_before,
        "the learner was caught up by appends only"
    );

    let applied = leader.applied_index();
    learner_zm.shutdown();
    leader_zm.shutdown();
    // Release every handle on the leader's stores before reopening its log.
    drop((leader, learner, leader_zm, learner_zm));

    // The leader did compact, and kept exactly what the learner lacked at its
    // last compaction — at least one entry, at most the window's writes —
    // and the threshold of entries behind what it had acknowledged.
    let storage = RaftStorage::open(raft_dir(leader_dir.path())).expect("reopen leader log");
    let first = storage.first_index_impl().expect("first index");
    let snapshot = raft::Storage::snapshot(&storage, 0, 0).expect("stored snapshot");
    let snapshot_index = snapshot.get_metadata().index;
    assert!(
        first > 1,
        "the leader compacted its log (first index {first})"
    );
    let kept = snapshot_index + 1 - first;
    assert!(
        (SNAPSHOT_THRESHOLD + 1..=SNAPSHOT_THRESHOLD + LAG).contains(&kept),
        "kept {kept} entries before snapshot {snapshot_index} (first index {first}, applied {applied}); \
         expected the learner's lag of 1..={LAG} and the threshold behind it"
    );
    assert_eq!(
        raft::Storage::term(&storage, first - 1).expect("term(first_index - 1)"),
        snapshot.get_metadata().term,
        "the boundary's term stays answerable"
    );
}
