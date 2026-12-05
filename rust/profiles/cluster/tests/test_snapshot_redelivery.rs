//! A learner that misses the snapshot it needs converges without a restart.
//!
//! The leader writes past its retained-log bound while a learner is starved
//! of entries and compacts past it, so the only way to catch the learner up
//! is a snapshot — and that snapshot
//! is lost after the transport reported it delivered (the receiver accepted
//! the RPC and never installed it). raft-rs holds the learner's `Progress` in
//! `Snapshot`, where nothing but heartbeats is sent, until the application
//! reports the snapshot's outcome; without a `Finish` report the learner
//! waits forever. Heartbeats keep flowing and carry
//! `min(leader commit, matched)`, so the learner's own view looks healthy.
//!
//! Topology: a founder (sole voter, leader) and a learner whose advertised
//! address is a [`LossyLink`] in front of its real server, so every message
//! the leader sends the learner crosses the link; the learner reaches the
//! leader directly. The link starves the learner of entries and snapshots
//! while passing heartbeats, then swallows the next snapshot.
//!
//! What the test holds the system to:
//!   1. while starved, the lag is visible on both sides (leader per-peer
//!      progress; learner commit probe), a write submitted through the
//!      learner reports that it committed but is not visible there, and a
//!      read there reports the lag instead of answering stale;
//!   2. after the link heals but swallows the first snapshot, the learner
//!      converges within a bounded time with no restart, which requires the
//!      leader to send a SECOND snapshot;
//!   3. afterwards the learner's own write is visible to its reads and the
//!      leader sees the learner replicating again.

#[path = "../../../raft/tests/common/lossy_link.rs"]
mod lossy_link;
#[path = "common/ports.rs"]
mod ports;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use lossy_link::{LossyLink, STARVE, SWALLOW_NEXT_SNAPSHOT};
use nexus_raft::prelude::{Command, FullStateMachine, RaftError, ZoneConsensus};
use nexus_raft::raft::{ReplicationState, RETAINED_LOG_THRESHOLDS};
use nexus_raft::transport::call_join_zone_rpc;
use nexus_raft::ZoneManager;
use tempfile::TempDir;

const ZONE: &str = "sharedzone";
const SNAPSHOT_THRESHOLD: u64 = 16;
/// Entries written while the learner is starved: more than the leader keeps
/// for a peer it is still trying to feed.
const STARVED_WRITES: u64 = (RETAINED_LOG_THRESHOLDS + 2) * SNAPSHOT_THRESHOLD;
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

async fn has(node: &ZoneConsensus<FullStateMachine>, key: &str) -> bool {
    let key = key.to_string();
    node.with_state_machine(move |sm| sm.get_metadata(&key))
        .await
        .ok()
        .flatten()
        .is_some()
}

fn learner_progress(
    leader: &ZoneConsensus<FullStateMachine>,
    learner_id: u64,
) -> Option<nexus_raft::raft::PeerReplication> {
    leader
        .replication()
        .peers
        .into_iter()
        .find(|peer| peer.node_id == learner_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_that_misses_its_catch_up_snapshot_converges_without_restart() {
    // This binary's own process: no other test reads the variable.
    std::env::set_var(
        "NEXUS_SC_SNAPSHOT_THRESHOLD",
        SNAPSHOT_THRESHOLD.to_string(),
    );

    let (leader_dir, leader_id) = node_dir();
    let leader_bind = format!("127.0.0.1:{}", ports::free_port());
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
    let learner_bind = format!("127.0.0.1:{}", ports::free_port());
    let link_addr = std::net::SocketAddr::from(([127, 0, 0, 1], ports::free_port()));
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

    for i in 0..4 {
        write(&leader, &format!("/before/{i}")).await;
    }
    eventually("the learner replicates through the link", || {
        learner.applied_index() >= leader.applied_index()
    })
    .await;

    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::{Kernel, KernelError, OperationContext};
    use kernel::meta_store::{
        FileMetadata, MetaStoreError, MetadataVisibility, VisibilityError, DT_REG,
    };
    use nexus_raft::zone_meta_store::ZoneMetaStore;
    let runtime = tokio::runtime::Handle::current();
    let fs = Kernel::new();
    let ctx = OperationContext::new("test", "root", true, None, true);
    let view = ZoneMetaStore::new_arc(learner.clone(), runtime.clone(), "/shared".into());
    // This disk stays attached to the same live learner across snapshot install.
    // Its bytes and its Raft-backed metadata are independently observable.
    let disk = TempDir::new().unwrap();
    let file = "/shared/ledger";
    let stored = disk.path().join("ledger");
    fs.mount(
        "/shared",
        MountOptions::new(&ctx, "path-local")
            .with_backend(std::sync::Arc::new(
                backends::storage::path_local::PathLocalBackend::new(disk.path(), true).unwrap(),
            ))
            .with_metastore(view.clone()),
    )
    .unwrap();
    let published = ZoneMetaStore::new_arc(leader.clone(), runtime, "/shared".into());
    let original_body = b"before snapshot";
    let updated_body = b"disk image while learner is behind";
    let final_body = b"written through recovered mount";
    assert!(fs.write(file, &ctx, original_body, 0).unwrap().hit);
    assert_eq!(std::fs::read(&stored).unwrap(), original_body);
    let mut row = published.get(file).unwrap().unwrap();
    assert_eq!(row.size, original_body.len() as u64);
    assert_eq!(fs.try_stat(file, "root").unwrap().unwrap().size, row.size);

    let marker = "/shared/implicit/marker";
    let removed = "/shared/removed";
    let resized = "/shared/resized";
    let put_size = |path: &str, size| {
        published
            .put(
                path,
                FileMetadata {
                    path: path.into(),
                    entry_type: DT_REG,
                    size,
                    ..Default::default()
                },
            )
            .unwrap();
    };
    put_size(removed, 11);
    put_size(resized, 12);
    eventually("the learner applied both original files", || {
        learner.applied_index() >= leader.applied_index()
    })
    .await;
    assert_eq!(fs.try_stat(removed, "root").unwrap().unwrap().size, 11);
    assert_eq!(fs.try_stat(resized, "root").unwrap().unwrap().size, 12);
    // ── Starved: heartbeats only, while the leader compacts past it. ──
    link.set(STARVE);
    let behind = learner.applied_index();
    std::fs::write(&stored, updated_body).unwrap();
    row.size = updated_body.len() as u64;
    row.mime_type = Some("application/x-snapshot-ledger".into());
    published.put(file, row).unwrap();
    assert!(published.delete(removed).unwrap());
    put_size(resized, 27);
    put_size(marker, 41);
    // A writer on a different node set no read-your-writes floor here.
    assert!(matches!(
        fs.try_stat(marker, "root"),
        Err(KernelError::MetadataVisibility(VisibilityError {
            reason: MetadataVisibility::ReadBarrierTimeout,
            ..
        }))
    ));
    for i in 0..STARVED_WRITES {
        write(&leader, &format!("/during/{i}")).await;
    }
    let newest = format!("/during/{}", STARVED_WRITES - 1);
    eventually("the leader catches the learner up only by snapshot", || {
        link.snapshots_refused.load(Ordering::SeqCst) > 0
    })
    .await;

    eventually(
        "the leader sees the learner stalled behind its commit",
        || {
            learner_progress(&leader, learner_id).is_some_and(|peer| {
                peer.matched < leader.commit_index()
                    && peer.state != ReplicationState::Replicate
                    && peer.stalled_for >= Duration::from_secs(1)
            })
        },
    )
    .await;
    eventually("the learner learns the leader's real commit index", || {
        let status = learner.replication();
        status
            .leader_commit
            .is_some_and(|commit| commit.index > learner.applied_index())
            && status.stalled_for >= Duration::from_secs(1)
    })
    .await;
    assert_eq!(
        learner.commit_index(),
        learner.applied_index(),
        "heartbeats cannot tell the learner it lags: commit = applied, as in production"
    );
    assert_eq!(learner.applied_index(), behind);

    let via_learner = "/shared/forwarded";
    let before = learner.replication();
    let receipt = view.put(
        via_learner,
        FileMetadata {
            path: via_learner.into(),
            size: 17,
            ..Default::default()
        },
    );
    let committed = match receipt {
        Err(MetaStoreError::Visibility(VisibilityError {
            reason:
                MetadataVisibility::CommittedNotVisible {
                    committed: Some(index),
                    applied,
                },
            ..
        })) => {
            assert!(applied < index && index <= leader.commit_index());
            index
        }
        other => {
            panic!("a committed put must report the applied and covering indices, got {other:?}")
        }
    };
    assert_eq!(published.get(via_learner).unwrap().unwrap().size, 17);
    match learner.own_writes_visible().await {
        Err(RaftError::ReplicaBehind { required, applied }) => {
            assert!(required >= committed, "the floor covers the write");
            assert!(applied < committed);
        }
        other => panic!("a read after the learner's own write must report the lag, got {other:?}"),
    }
    let refused = learner.replication();
    assert_eq!(
        refused.replica_behind_total,
        before.replica_behind_total + 1
    );
    assert_eq!(
        refused.committed_not_visible_total,
        before.committed_not_visible_total + 1
    );

    // This time the learner itself submitted a committed, unapplied write.
    assert!(matches!(
        fs.try_stat_batch(&[marker.into(), "/shared/missing".into()], "root"),
        Err(KernelError::MetadataVisibility(VisibilityError {
            reason: MetadataVisibility::ReplicaBehind { required, applied }, ..
        })) if required >= committed && applied < committed
    ));
    let after_batch = learner.replication();
    assert_eq!(
        after_batch.replica_behind_total,
        refused.replica_behind_total + 1
    );
    // An admitted WAL append returns the offset assigned by the leader while
    // the originating learner still cannot read that offset.
    use kernel::core::stream::wal::WalStreamCore;
    let stream = "/transcript";
    let leader_wal = WalStreamCore::new(published.clone(), stream.into());
    let learner_wal = WalStreamCore::new(view.clone(), stream.into());
    assert_eq!(leader_wal.write_sync(b"existing frame").unwrap(), 0);
    let frame = b"one append from the learner";
    let offset = learner_wal.write_sync(frame).unwrap();
    assert_eq!(offset, 1);
    assert_eq!(
        leader_wal.read_at(offset).unwrap().as_deref(),
        Some(frame.as_slice())
    );
    assert_eq!(leader_wal.tail(), 2);
    assert_eq!(learner_wal.read_at(offset).unwrap(), None);
    let after_append = learner.replication();
    assert_eq!(
        after_append.committed_not_visible_total,
        after_batch.committed_not_visible_total + 1
    );
    // A caller already waiting for the write is released by the catch-up,
    // whichever of snapshot install or entry apply brings it.
    let parked = tokio::spawn({
        let learner = learner.clone();
        async move {
            learner
                .await_applied(committed, tokio::time::Instant::now() + BUDGET)
                .await
        }
    });

    // ── Healed, but the first snapshot after healing is lost. ──
    link.set(SWALLOW_NEXT_SNAPSHOT);
    eventually("the learner converges without a restart", || {
        learner.applied_index() >= leader.commit_index()
    })
    .await;
    assert_eq!(link.snapshots_swallowed.load(Ordering::SeqCst), 1);
    assert!(
        link.snapshots_forwarded.load(Ordering::SeqCst) >= 1,
        "converging required the leader to send another snapshot"
    );
    assert!(has(&learner, &newest).await, "{newest} reached the learner");
    tokio::time::timeout(Duration::from_secs(1), parked)
        .await
        .expect("the parked wait is released by the catch-up")
        .expect("wait task")
        .expect("applied through the learner's write");

    learner
        .own_writes_visible()
        .await
        .expect("the learner's own write is visible to its reads now");
    assert!(!has(&learner, "/removed").await);
    let after_install = [
        fs.try_stat(removed, "root").unwrap().map(|stat| stat.size),
        fs.try_stat(resized, "root").unwrap().map(|stat| stat.size),
    ];
    assert_eq!(
        after_install,
        [None, Some(27)],
        "mounted Stat after snapshot catch-up"
    );
    assert_eq!(fs.try_stat(marker, "root").unwrap().unwrap().size, 41);
    let rows = fs
        .try_stat_batch(
            &[
                "/shared/implicit".into(),
                "/shared/missing".into(),
                marker.into(),
                resized.into(),
                removed.into(),
                resized.into(),
            ],
            "root",
        )
        .unwrap();
    assert!(rows[0].as_ref().unwrap().is_directory);
    assert!(rows[1].is_none());
    assert_eq!(rows[2].as_ref().unwrap().size, 41);
    assert_eq!(rows[3].as_ref().unwrap().size, 27);
    assert!(rows[4].is_none());
    assert_eq!(rows[5].as_ref().unwrap().size, 27);
    let healed = learner.replication();
    assert_eq!(
        learner_wal.read_at(offset).unwrap().as_deref(),
        Some(frame.as_slice())
    );
    assert_eq!(learner_wal.tail(), 2);
    assert_eq!(
        healed.replica_behind_total,
        after_batch.replica_behind_total
    );
    assert_eq!(
        healed.committed_not_visible_total,
        after_append.committed_not_visible_total
    );
    assert_eq!(view.get(via_learner).unwrap().unwrap().size, 17);
    assert_eq!(
        view.get(file).unwrap().unwrap().mime_type.as_deref(),
        Some("application/x-snapshot-ledger")
    );
    assert_eq!(
        fs.try_stat(file, "root").unwrap().unwrap().size,
        updated_body.len() as u64
    );
    assert_eq!(
        fs.read(file, &ctx, 0, 0).unwrap().data.as_deref(),
        Some(updated_body.as_slice())
    );
    let written = fs.write(file, &ctx, final_body, 0).unwrap();
    assert!(written.hit);
    assert_eq!(written.size, final_body.len() as u64);
    assert_eq!(std::fs::read(&stored).unwrap(), final_body);
    assert_eq!(published.get(file).unwrap().unwrap().size, written.size);
    write(&leader, "/after").await;
    eventually("the leader sees the learner replicating again", || {
        learner_progress(&leader, learner_id).is_some_and(|peer| {
            peer.state == ReplicationState::Replicate
                && peer.matched == leader.commit_index()
                && peer.stalled_for == Duration::ZERO
        })
    })
    .await;
    eventually("the learner's lag closes", || {
        learner.replication().stalled_for == Duration::ZERO
            && learner
                .replication()
                .leader_commit
                .is_some_and(|commit| commit.index <= learner.applied_index())
    })
    .await;

    // Only the learner survives. It can still report an applied inode, while
    // a fresh negative observation requires a quorum that no longer exists.
    drop(published);
    leader_zm.shutdown();
    assert_eq!(fs.try_stat(marker, "root").unwrap().unwrap().size, 41);
    let started = std::time::Instant::now();
    assert!(matches!(
        fs.try_stat("/shared/never-published", "root"),
        Err(KernelError::MetadataVisibility(VisibilityError {
            reason: MetadataVisibility::ReadBarrierTimeout,
            ..
        }))
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    drop(fs);
    learner_zm.shutdown();
}
