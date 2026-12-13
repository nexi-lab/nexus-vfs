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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_only_keeps_versionless_rows_on_the_leader_and_via_a_learner() {
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let founder = Node::new();
    let follower = Node::new();
    let leader = found(&founder, vec![]).await;
    let peer = follower.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer, &follower, &founder, &follower.bind).await;
    eventually("learner has a leader for forwarded CAS", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;
    let primary = leader.get_zone(ZONE).unwrap();
    let learner = peer.get_zone(ZONE).unwrap();
    let observations = tokio::task::spawn_blocking(move || {
        let mut observations = Vec::new();
        for (path, writer) in [("/direct", &primary), ("/forwarded", &learner)] {
            let file = FileMetadata {
                path: path.into(),
                zone_id: ZONE.into(),
                ..Default::default()
            };
            let original = file.encode_to_vec();
            primary
                .set_metadata(path, original.clone(), Consistency::Sc)
                .unwrap();
            let directory = FileMetadata {
                entry_type: 1,
                ..file
            }
            .encode_to_vec();
            let result = writer
                .cas_set_metadata(path, directory, 0, Consistency::Sc)
                .unwrap();
            let preserved = primary.get_metadata(path).unwrap() == Some(original);
            observations.push((result, preserved));
        }
        observations
    })
    .await
    .unwrap();
    stop(peer).await;
    stop(leader).await;
    assert_eq!(observations, [((false, 0), true); 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_creators_commit_one_image_and_an_offline_learner_does_not_block_the_next_key() {
    use std::sync::{Arc, Barrier};

    let founder = Node::new();
    let follower = Node::new();
    let leader = found(&founder, vec![]).await;
    let peer = follower.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer, &follower, &founder, &follower.bind).await;
    eventually("a leader for the learner", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;
    let primary = leader.get_zone(ZONE).unwrap();
    let learner = peer.get_zone(ZONE).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let create = |zone: Arc<nexus_raft::zone_handle::ZoneHandle>, byte, barrier: Arc<Barrier>| {
        tokio::task::spawn_blocking(move || {
            barrier.wait();
            zone.cas_set_metadata("/race", vec![byte], 0, Consistency::Sc)
        })
    };
    let a = create(primary.clone(), 1, barrier.clone());
    let b = create(learner.clone(), 2, barrier);
    let a = a.await.unwrap().unwrap();
    let b = b.await.unwrap().unwrap();
    assert!(matches!(
        (a, b),
        ((true, 1), (false, 0)) | ((false, 0), (true, 1))
    ));
    let winner = vec![if a.0 { 1 } else { 2 }];
    tokio::task::spawn_blocking(move || {
        assert_eq!(learner.get_metadata("/race").unwrap(), Some(winner))
    })
    .await
    .unwrap();
    stop(peer).await;
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            primary
                .cas_set_metadata("/next", vec![3], 0, Consistency::Sc)
                .unwrap(),
            (true, 1)
        );
    })
    .await
    .unwrap();
    stop(leader).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn learner_joining_after_create_recovers_the_original_bytes_and_refuses_replacement() {
    let founder = Node::new();
    let leader = found(&founder, vec![]).await;
    let primary = leader.get_zone(ZONE).unwrap();
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            primary
                .cas_set_metadata("/original", vec![42], 0, Consistency::Sc)
                .unwrap(),
            (true, 1)
        );
    })
    .await
    .unwrap();
    let follower = Node::new();
    let peer = follower.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer, &follower, &founder, &follower.bind).await;
    eventually("the learner to apply the original", || async {
        use nexus_raft::raft::StateMachine;
        consensus(&peer)
            .with_state_machine(|state| state.get_metadata("/original").unwrap() == Some(vec![42]))
            .await
    })
    .await;
    let learner = peer.get_zone(ZONE).unwrap();
    tokio::task::spawn_blocking(move || {
        assert_eq!(
            learner
                .cas_set_metadata("/original", vec![99], 0, Consistency::Sc)
                .unwrap(),
            (false, 0)
        );
        assert_eq!(learner.get_metadata("/original").unwrap(), Some(vec![42]));
    })
    .await
    .unwrap();
    stop(peer).await;
    stop(leader).await;
}
