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
