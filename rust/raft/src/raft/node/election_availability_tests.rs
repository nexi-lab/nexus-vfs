use super::{
    test_cluster::{campaign, Cluster},
    Command, CommandResult,
};

#[tokio::test]
async fn a_voter_with_blocked_inbound_traffic_leaves_the_working_majority_available() {
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let term = cluster.handles[0].term();
    for _ in 0..3 {
        campaign(&cluster.handles[2], &mut cluster.drivers[2]);
        for _ in 0..8 {
            cluster.round(|msg| msg.to != 3).await;
        }
        assert_eq!(
            cluster.handles[0].term(),
            term,
            "an unanswered campaign interrupted the healthy majority"
        );
        assert!(cluster.handles[0].is_leader());
    }
    let mut receipt = cluster.handles[0]
        .submit_to_channel(&Command::SetMetadata {
            key: "/working-majority".to_owned(),
            value: vec![42],
        })
        .unwrap();
    for _ in 0..12 {
        cluster.round(|msg| msg.to != 3).await;
    }
    assert!(matches!(receipt.try_recv(), Ok(Ok(CommandResult::Success))));
    assert!(
        cluster.handles[2]
            .with_state_machine(|sm| sm.get_metadata("/working-majority").unwrap().is_none())
            .await
    );
    for _ in 0..20 {
        cluster.drivers[0].raw_node.tick();
        cluster.round(|_| true).await;
    }
    for member in &cluster.handles {
        assert_eq!(
            member
                .with_state_machine(|sm| sm.get_metadata("/working-majority").unwrap())
                .await,
            Some(vec![42])
        );
    }
}

#[tokio::test]
async fn voters_using_either_campaign_mode_can_elect_with_one_legacy_peer() {
    for candidate_pre_votes in [true, false] {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        cluster.drivers[1].raw_node.raft.pre_vote = candidate_pre_votes;
        cluster.drivers[2].raw_node.raft.pre_vote = !candidate_pre_votes;
        campaign(&cluster.handles[1], &mut cluster.drivers[1]);
        for _ in 0..12 {
            cluster.round(|msg| msg.to != 1 && msg.from != 1).await;
        }
        assert!(cluster.handles[1].is_leader());
        let mut receipt = cluster.handles[1]
            .submit_to_channel(&Command::SetMetadata {
                key: "/mixed-majority".to_owned(),
                value: vec![7],
            })
            .unwrap();
        for _ in 0..12 {
            cluster.round(|msg| msg.to != 1 && msg.from != 1).await;
        }
        assert!(matches!(receipt.try_recv(), Ok(Ok(CommandResult::Success))));
        assert_eq!(
            cluster.handles[2]
                .with_state_machine(|sm| sm.get_metadata("/mixed-majority").unwrap())
                .await,
            Some(vec![7])
        );
    }
}

#[tokio::test]
async fn founder_loss_before_and_after_the_survivors_apply_a_promotion() {
    use super::{
        test_cluster::{open_node, poll},
        ConfChangeType,
    };
    use raft::eraftpb::MessageType;

    let schedules: &[&[u64]] = &[&[], &[2], &[3], &[2, 3]];
    for &informed in schedules {
        let mut cluster = Cluster::with_voters(&[1, 2]);
        let founder = cluster.handles[0].clone();
        campaign(&founder, &mut cluster.drivers[0]);
        for _ in 0..12 {
            cluster.round(|_| true).await;
        }
        let mut join =
            Box::pin(founder.propose_conf_change(ConfChangeType::AddLearnerNode, 3, Vec::new()));
        assert!(poll(&mut join).is_pending());
        for _ in 0..16 {
            cluster.round(|_| true).await;
        }
        assert_eq!(join.await.unwrap().learners, [3]);
        for handle in &cluster.handles {
            assert_eq!(handle.applied_index(), founder.applied_index());
        }
        let promotion_index = founder.applied_index() + 1;
        let mut promote =
            Box::pin(founder.propose_conf_change(ConfChangeType::AddNode, 3, Vec::new()));
        assert!(poll(&mut promote).is_pending());
        for _ in 0..16 {
            cluster
                .round(|msg| match msg.get_msg_type() {
                    MessageType::MsgAppend => msg.from == 1 && msg.commit < promotion_index,
                    MessageType::MsgAppendResponse => msg.to == 1,
                    _ => false,
                })
                .await;
        }
        assert_eq!(promote.await.unwrap().voters.len(), 3);
        for driver in &cluster.drivers[1..] {
            let log = &driver.raw_node.raft.raft_log;
            assert_eq!(log.last_index(), promotion_index);
            assert!(log.applied < promotion_index);
        }
        cluster.drivers[0].raw_node.raft.bcast_heartbeat();
        for _ in 0..4 {
            cluster
                .round(|msg| msg.from == 1 && informed.contains(&msg.to))
                .await;
        }
        for i in 1..3 {
            let log = &cluster.drivers[i].raw_node.raft.raft_log;
            assert_eq!(log.last_index(), promotion_index);
            assert_eq!(
                log.applied >= promotion_index,
                informed.contains(&cluster.handles[i].id()),
                "informed={informed:?} node={}",
                cluster.handles[i].id()
            );
        }
        let surviving = |msg: &raft::eraftpb::Message| msg.from != 1 && msg.to != 1;
        // A voter that learned the new configuration can solicit both
        // survivors. With no notification, member 2 still needs founder 1.
        let candidate = informed.first().copied().unwrap_or(2) as usize - 1;
        campaign(&cluster.handles[candidate], &mut cluster.drivers[candidate]);
        for _ in 0..16 {
            cluster.round(surviving).await;
        }
        assert_eq!(
            cluster.handles[candidate].is_leader(),
            !informed.is_empty(),
            "informed={informed:?}"
        );
        if informed.is_empty() {
            drop(founder);
            drop(cluster.handles.remove(0));
            drop(cluster.drivers.remove(0));
            let (handle, driver) = open_node(1, &[], cluster._dirs[0].path());
            cluster.handles.insert(0, handle);
            cluster.drivers.insert(0, driver);
            campaign(&cluster.handles[0], &mut cluster.drivers[0]);
            for _ in 0..24 {
                cluster.round(|_| true).await;
            }
            for handle in &cluster.handles {
                assert!(handle.voters().contains(&3));
            }
            campaign(&cluster.handles[candidate], &mut cluster.drivers[candidate]);
            for _ in 0..16 {
                cluster.round(surviving).await;
            }
        }
        assert!(cluster.handles[candidate].is_leader());
        let mut receipt = cluster.handles[candidate]
            .submit_to_channel(&Command::SetMetadata {
                key: "/after-promotion".into(),
                value: vec![7],
            })
            .unwrap();
        for _ in 0..12 {
            cluster.round(surviving).await;
        }
        assert!(matches!(receipt.try_recv(), Ok(Ok(CommandResult::Success))));
        for survivor in &cluster.handles[1..] {
            assert_eq!(
                survivor
                    .with_state_machine(|sm| sm.get_metadata("/after-promotion").unwrap())
                    .await,
                Some(vec![7])
            );
        }
    }
}
