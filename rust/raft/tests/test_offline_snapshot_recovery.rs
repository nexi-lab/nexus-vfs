//! A joined learner restarts from its own disk after the leader has compacted its missing log.

#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "common/zone_cluster.rs"]
mod zone_cluster;

use nexus_raft::raft::{RaftStorage, RETAINED_LOG_THRESHOLDS};
use zone_cluster::{
    await_leader, consensus, eventually, first_retained_index, found, has_key, join_as_learner,
    restart_member, stop, write, Node,
};

const SNAPSHOT_THRESHOLD: u64 = 16;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_learner_restores_from_snapshot_on_its_original_disk() {
    std::env::set_var(
        "NEXUS_SC_SNAPSHOT_THRESHOLD",
        SNAPSHOT_THRESHOLD.to_string(),
    );
    let founder = Node::new();
    let learner_node = Node::new();
    let leader = found(&founder, vec![]).await;
    let learner = learner_node.start(vec![founder.bind.clone()]).await;
    join_as_learner(&learner, &learner_node, &founder, &learner_node.endpoint()).await;

    write(&leader, "/before").await;
    eventually("the learner applies its original entry", || {
        has_key(&learner, "/before")
    })
    .await;
    stop(learner).await;
    // The stopped disk's last entry is the highest index a restart can replay locally.
    let offline_last = {
        let storage = RaftStorage::open(learner_node.raft_dir()).unwrap();
        raft::Storage::last_index(&storage).unwrap()
    };
    leader.create_zone("parent").unwrap();
    eventually("the mount parent elects its founder", || async {
        leader
            .get_zone("parent")
            .unwrap()
            .consensus_node()
            .leader_id()
            == Some(founder.id)
    })
    .await;
    leader
        .mount("parent", "/shared", zone_cluster::ZONE, true)
        .unwrap();
    assert_eq!(leader.get_links_count(zone_cluster::ZONE).unwrap(), Some(1));
    for i in 0..(RETAINED_LOG_THRESHOLDS + 2) * SNAPSHOT_THRESHOLD {
        write(&leader, &format!("/offline/{i}")).await;
    }
    write(&leader, "/end").await;
    let committed = consensus(&leader).commit_index();
    stop(leader).await;
    assert!(first_retained_index(&founder.raft_dir()) > offline_last + 1);

    let learner = restart_member(&learner_node, vec![founder.bind.clone()]).await;
    assert!(has_key(&learner, "/before").await);
    assert!(!has_key(&learner, "/end").await);
    let leader = restart_member(&founder, Vec::new()).await;
    await_leader(&leader, founder.id).await;
    eventually(
        "the returning learner applies the confirmed writes",
        || async { consensus(&learner).applied_index() >= committed },
    )
    .await;
    assert_eq!(
        learner.get_links_count(zone_cluster::ZONE).unwrap(),
        Some(1)
    );
    for key in ["/before", "/offline/0", "/end"] {
        let row = consensus(&learner)
            .with_state_machine(|sm| sm.get_metadata(key).unwrap())
            .await;
        assert_eq!(row.as_deref(), Some(key.as_bytes()));
    }
    stop(learner).await;
    stop(leader).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_surviving_state_machine_never_founds_a_new_raft_history() {
    let founder = Node::new();
    let running = found(&founder, vec![]).await;
    write(&running, "/before-recovery").await;
    let committed = consensus(&running).commit_index();
    stop(running).await;

    let history = founder.raft_dir();
    let machine = history.parent().unwrap().join("sm");
    let saved = tempfile::tempdir().unwrap();
    let original = saved.path().join("original-raft");
    std::fs::rename(&history, &original).unwrap();
    let before = std::fs::read(&machine).unwrap();

    let running = founder.start(vec![]).await;
    let result = running.create_zone(zone_cluster::ZONE);
    assert!(
        result.is_err(),
        "ZoneCreate must preserve the surviving replica"
    );
    stop(running).await;
    assert!(
        !history.exists(),
        "recovery initialized a replacement consensus history"
    );
    assert!(
        std::fs::read(&machine).unwrap() == before,
        "recovery opened the surviving state machine for writing"
    );

    std::fs::rename(original, history).unwrap();
    let restored = restart_member(&founder, vec![]).await;
    await_leader(&restored, founder.id).await;
    assert!(consensus(&restored).commit_index() >= committed);
    assert!(has_key(&restored, "/before-recovery").await);
    write(&restored, "/after-recovery").await;
    stop(restored).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn losing_both_databases_does_not_reallocate_a_replica() {
    let founder = Node::new();
    let running = found(&founder, vec![]).await;
    write(&running, "/original").await;
    let committed = consensus(&running).commit_index();
    stop(running).await;

    let raft = founder.raft_dir();
    let database = raft.join("raft.redb");
    let machine = raft.parent().unwrap().join("sm");
    let backup = tempfile::tempdir().unwrap();
    std::fs::rename(&database, backup.path().join("history")).unwrap();
    std::fs::rename(&machine, backup.path().join("machine")).unwrap();

    // First retain the Raft directory, then retain only the replica creation record.
    for keep_raft_dir in [true, false] {
        if !keep_raft_dir {
            std::fs::remove_dir(&raft).unwrap();
        }
        let node = founder.start(vec![]).await;
        assert!(node.hosts_zone(zone_cluster::ZONE));
        let result = node.create_zone(zone_cluster::ZONE);
        stop(node).await;
        assert!(result.is_err(), "damaged replica was accepted");
        assert!(!database.exists());
        assert!(!machine.exists());
        assert_eq!(raft.exists(), keep_raft_dir);
    }

    // Even if the last on-disk record disappears after cataloguing, a cold open
    // must not allocate a new group for the already known replica.
    let node = founder.start(vec![]).await;
    let zone = raft.parent().unwrap();
    let saved_zone = backup.path().join("allocation");
    std::fs::rename(zone, &saved_zone).unwrap();
    assert!(node.get_zone(zone_cluster::ZONE).is_none());
    assert!(node.create_zone(zone_cluster::ZONE).is_err());
    assert!(!zone.exists());
    stop(node).await;
    std::fs::rename(saved_zone, zone).unwrap();

    std::fs::create_dir(&raft).unwrap();
    std::fs::rename(backup.path().join("history"), database).unwrap();
    std::fs::rename(backup.path().join("machine"), machine).unwrap();
    let restored = restart_member(&founder, vec![]).await;
    await_leader(&restored, founder.id).await;
    assert!(consensus(&restored).commit_index() >= committed);
    assert!(has_key(&restored, "/original").await);
    write(&restored, "/after-restore").await;
    stop(restored).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_original_raft_history_can_rebuild_a_missing_state_machine() {
    let founder = Node::new();
    let running = found(&founder, vec![]).await;
    write(&running, "/retained-by-raft").await;
    stop(running).await;

    let machine = founder.raft_dir().parent().unwrap().join("sm");
    let saved = tempfile::tempdir().unwrap();
    std::fs::rename(machine, saved.path().join("old-state")).unwrap();
    let recovered = restart_member(&founder, vec![]).await;
    await_leader(&recovered, founder.id).await;
    assert!(has_key(&recovered, "/retained-by-raft").await);
    write(&recovered, "/after-replay").await;
    stop(recovered).await;
}
