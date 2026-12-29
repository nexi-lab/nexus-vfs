//! A zone store lost under a kept node id: the zone's leader takes the node
//! out of the zone's membership before the node begins another replica.
#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;

use std::path::Path;
use std::sync::Arc;

use nexus_raft::distributed_coordinator::{join_zone_via_peers, BOUNDED_JOIN_ATTEMPTS};
use nexus_raft::raft::{RaftConfig, RaftStorage};
use nexus_raft::transport::{leave_zone_round, NodeAddress};
use nexus_raft::ZoneManager;
use raft::eraftpb::ConfChangeType::{AddLearnerNode, AddNode, RemoveNode};
use raft::eraftpb::{ConfChange, ConfChangeType, ConfChangeV2, EntryType};
use raft::Storage;

const HELD: &str = "/held";

/// A leader, and a learner that holds what the zone holds. The learner
/// stops, loses its store of the zone and nothing else, and starts again
/// under its id. The zone's leader goes on counting what the lost replica
/// acknowledged.
async fn learner_that_lost_its_store(
    leader: &cluster::Node,
    learner: &cluster::Node,
) -> (Arc<ZoneManager>, Arc<ZoneManager>) {
    let source = cluster::found(leader, Vec::new()).await;
    let target = learner.start(vec![leader.bind.clone()]).await;
    cluster::join_as_learner(&target, learner, leader, &learner.bind).await;
    cluster::write(&source, HELD).await;
    cluster::eventually("the learner to hold the zone", || async {
        cluster::has_key(&target, HELD).await
    })
    .await;
    cluster::stop(target).await;
    std::fs::remove_dir_all(learner.dir.path().join(cluster::ZONE))
        .expect("remove the learner's store of the zone");
    let target = learner.start(vec![leader.bind.clone()]).await;
    assert_eq!(target.lost_stores().unwrap(), [cluster::ZONE]);
    (source, target)
}

/// The membership changes that name `node` in a stopped member's log of the
/// zone, in the order the zone committed them.
fn changes_naming(raft_dir: &Path, node: u64) -> Vec<ConfChangeType> {
    let log = RaftStorage::open(raft_dir).expect("a stopped node releases its raft storage");
    let first = log.first_index().expect("first index");
    let last = log.last_index().expect("last index");
    log.entries(first, last + 1, None, raft::GetEntriesContext::empty(false))
        .expect("the zone's log")
        .iter()
        .flat_map(|entry| match entry.get_entry_type() {
            EntryType::EntryNormal => Vec::new(),
            EntryType::EntryConfChange => {
                let change: ConfChange =
                    protobuf::Message::parse_from_bytes(&entry.data).expect("a membership change");
                vec![(change.get_change_type(), change.node_id)]
            }
            EntryType::EntryConfChangeV2 => {
                let change: ConfChangeV2 =
                    protobuf::Message::parse_from_bytes(&entry.data).expect("a membership change");
                let changes = change.changes.iter();
                changes
                    .map(|single| (single.get_change_type(), single.node_id))
                    .collect()
            }
        })
        .filter_map(|(kind, named)| (named == node).then_some(kind))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leader_takes_a_node_that_lost_its_store_out_and_reports_its_term() {
    let (leader, learner) = (cluster::Node::new(), cluster::Node::new());
    let (source, target) = learner_that_lost_its_store(&leader, &learner).await;
    let before = cluster::consensus(&source).membership().await.unwrap();
    assert_eq!(before.learners, [learner.id]);

    // The leader goes on sending to the member it counts, and its messages
    // begin no replica there.
    tokio::time::sleep(RaftConfig::default().shortest_election_timeout()).await;
    let store = learner.dir.path().join(cluster::ZONE);
    assert!(!target.hosts_zone(cluster::ZONE) && !store.exists());

    let ask = || async {
        leave_zone_round(
            [leader.endpoint()],
            cluster::ZONE,
            learner.id,
            &target.registry().shared_tls(),
            5,
        )
        .await
    };
    let left = ask().await.expect("the leader takes the learner out");
    assert_eq!(
        (left.term, left.leader),
        (cluster::consensus(&source).term(), leader.id)
    );
    let after = cluster::consensus(&source).membership().await.unwrap();
    assert_eq!(after.voters, before.voters);
    assert!(
        after.learners.is_empty(),
        "the learners the leader counts after the removal: {:?}",
        after.learners
    );
    // The request begins no replica either: that is the join's next step.
    assert!(!target.hosts_zone(cluster::ZONE) && !store.exists());

    // A zone that does not name the node answers as one that removed it, so
    // a node that stopped after the removal asks again and goes on.
    assert_eq!(ask().await, Ok(left));
    cluster::stop(target).await;
    cluster::stop(source).await;
}

/// The node joins the zone again, as a learner or for a vote. The zone's log
/// holds the node's removal ahead of its second admission, so the leader
/// counts nothing the lost replica acknowledged: it sends the member it
/// admitted the zone's log from the start, and gives it a vote only once
/// that member holds the log.
async fn joins_anew(as_learner: bool) {
    let (leader, learner) = (cluster::Node::new(), cluster::Node::new());
    let (source, target) = learner_that_lost_its_store(&leader, &learner).await;
    let term = cluster::consensus(&source).term();

    let joining = Arc::clone(&target);
    let (id, advertised) = (learner.id, learner.bind.clone());
    let seed = NodeAddress::parse(&leader.bind, false).expect("the leader's address");
    tokio::task::spawn_blocking(move || {
        join_zone_via_peers(
            &joining,
            cluster::ZONE,
            id,
            &advertised,
            &[seed],
            Some(BOUNDED_JOIN_ATTEMPTS),
            as_learner,
        )
    })
    .await
    .unwrap()
    .expect("the node joins the zone anew");
    cluster::eventually("the node to hold the zone again", || async {
        cluster::has_key(&target, HELD).await
    })
    .await;
    assert!(target.lost_stores().unwrap().is_empty());
    let members = cluster::consensus(&source).membership().await.unwrap();
    let (voters, learners) = if as_learner {
        (vec![leader.id], vec![learner.id])
    } else {
        let mut voters = vec![leader.id, learner.id];
        voters.sort_unstable();
        (voters, Vec::new())
    };
    assert_eq!((members.voters, members.learners), (voters, learners));

    // The node kept no record of the votes it gave in the zone, so its new
    // replica began in the term the leader had reached, with its vote of
    // that term given.
    cluster::stop(target).await;
    let promise = RaftStorage::open(learner.raft_dir())
        .expect("a stopped node releases its raft storage")
        .initial_state()
        .expect("the stored raft state")
        .hard_state;
    assert_eq!((promise.term, promise.vote), (term, leader.id));

    cluster::stop(source).await;
    let mut expected = vec![AddLearnerNode, RemoveNode, AddLearnerNode];
    if !as_learner {
        expected.push(AddNode);
    }
    assert_eq!(changes_naming(&leader.raft_dir(), learner.id), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_learner_that_lost_its_store_is_removed_from_the_zone_before_it_is_admitted_anew() {
    joins_anew(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_lost_its_store_gets_a_vote_only_as_a_member_admitted_anew() {
    joins_anew(false).await;
}
