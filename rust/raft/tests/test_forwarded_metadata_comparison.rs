#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;

use cluster::{consensus, eventually, found, join_as_learner, stop, Node, ZONE};
use nexus_raft::Consistency;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_returns_the_applied_comparison_and_its_version() {
    let founder = Node::new();
    let follower = Node::new();
    let leader = found(&founder, vec![]).await;
    let peer = follower.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer, &follower, &founder, &follower.bind).await;
    eventually("the learner to see the leader", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;

    let primary = leader.get_zone(ZONE).unwrap();
    let learner = peer.get_zone(ZONE).unwrap();
    let (matched, stale, absent) = tokio::task::spawn_blocking(move || {
        let path = "/comparison";
        let image = |version| format!(r#"{{"version":{version}}}"#).into_bytes();
        assert_eq!(
            primary
                .cas_set_metadata(path, image(1), 0, Consistency::Sc)
                .unwrap(),
            (true, 1)
        );
        let matched = learner.cas_set_metadata(path, image(2), 1, Consistency::Sc);
        assert_eq!(primary.get_metadata(path).unwrap(), Some(image(2)));
        assert_eq!(
            primary
                .cas_set_metadata(path, image(3), 2, Consistency::Sc)
                .unwrap(),
            (true, 3)
        );
        let stale = learner.cas_set_metadata(path, image(4), 1, Consistency::Sc);
        let absent = learner.cas_set_metadata("/never-written", image(4), 3, Consistency::Sc);
        assert_eq!(primary.get_metadata(path).unwrap(), Some(image(3)));
        assert_eq!(primary.get_metadata("/never-written").unwrap(), None);
        (matched, stale, absent)
    })
    .await
    .unwrap();
    assert_eq!(consensus(&peer).leader_id(), Some(founder.id));
    stop(peer).await;
    stop(leader).await;
    assert_eq!(
        (matched.unwrap(), stale.unwrap(), absent.unwrap()),
        ((true, 2), (false, 3), (false, 0))
    );
}
