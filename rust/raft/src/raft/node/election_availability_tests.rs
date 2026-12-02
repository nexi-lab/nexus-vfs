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
