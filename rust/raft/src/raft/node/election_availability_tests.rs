use super::{
    test_cluster::{campaign, node, Cluster},
    Command, CommandResult, RaftConfig, RaftMsg, ZoneConsensus,
};
use crate::raft::state_machine::FullStateMachine;
use crate::raft::storage::{LogWrite, RaftStorage};
use crate::storage::RedbStore;
use raft::eraftpb::{ConfState, Message, MessageType};
use raft::StateRole;
use std::time::Duration;

/// A leader is heard every 30 ms and waited for 1 to 2 s. A witness has no
/// wait to run out.
#[test]
fn a_member_waits_one_to_two_seconds_for_a_leader_it_hears_every_thirty_milliseconds() {
    let config = RaftConfig::default();
    assert_eq!(config.shortest_election_timeout(), Duration::from_secs(1));
    let ticks = |count: usize| config.tick_interval * u32::try_from(count).unwrap();
    let raft = config.to_raft_config();
    raft.validate().unwrap();
    assert_eq!(ticks(raft.min_election_tick()), Duration::from_secs(1));
    assert_eq!(ticks(raft.max_election_tick()), Duration::from_secs(2));
    assert_eq!(ticks(raft.heartbeat_tick), Duration::from_millis(30));

    let witness = RaftConfig::witness(1);
    witness.to_raft_config().validate().unwrap();
    assert!(witness.shortest_election_timeout() > Duration::from_secs(24 * 60 * 60));
}

/// A wait that an election may fall into is counted from the longest wait
/// for a leader: a read has it once and its own rounds, with a repeat of a
/// lost round halfway through them, and a proposal looking for its leader has
/// it twice and a second.
#[test]
fn the_waits_an_election_falls_into_follow_its_timing() {
    let config = RaftConfig::default();
    let longest =
        config.tick_interval * u32::try_from(config.to_raft_config().max_election_tick()).unwrap();
    assert_eq!(super::LONGEST_ELECTION_WAIT, longest);
    assert_eq!(
        super::REPLICA_READ_BUDGET,
        longest + super::READ_ROUNDS_BUDGET
    );
    assert_eq!(super::REPLICA_READ_BUDGET, Duration::from_secs(4));
    assert_eq!(
        super::read_index::READ_RETRY_INTERVAL,
        super::READ_ROUNDS_BUDGET / 2
    );
    assert_eq!(
        super::read_index::READ_RETRY_INTERVAL,
        Duration::from_secs(1)
    );
    #[cfg(all(feature = "grpc", has_protos))]
    assert_eq!(
        super::super::proposal::LEADER_DISCOVERY_TIMEOUT,
        2 * longest + Duration::from_secs(1)
    );
}

/// A leader whose round takes 600 ms is silent for sixty ticks of its
/// followers' clocks, three times the longest wait of a 100 to 200 ms
/// timeout. The followers wait for it, and hearing it starts their wait over:
/// round after slow round the zone keeps its leader and its term.
#[tokio::test]
async fn a_leader_silent_for_a_slow_round_keeps_its_zone() {
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let term = cluster.handles[0].term();
    let heartbeat_tick = RaftConfig::default().heartbeat_tick;
    // Four rounds hold 240 ticks of silence, more than any member's wait.
    for _ in 0..4 {
        for follower in &mut cluster.drivers[1..] {
            for _ in 0..60 {
                follower.raw_node.tick();
            }
        }
        cluster.round(|msg| msg.from != 1).await;
        for driver in &cluster.drivers[1..] {
            assert_eq!(driver.raw_node.raft.state, StateRole::Follower);
        }
        // The round ends, and the leader's next heartbeat is due.
        for _ in 0..heartbeat_tick {
            cluster.drivers[0].raw_node.tick();
        }
        for _ in 0..2 {
            cluster.round(|_| true).await;
        }
        for driver in &cluster.drivers {
            assert_eq!(driver.raw_node.raft.term, term);
            assert_eq!(driver.raw_node.raft.leader_id, 1);
        }
        for driver in &cluster.drivers[1..] {
            assert_eq!(driver.raw_node.raft.election_elapsed, 0);
        }
    }
    let mut receipt = cluster.handles[0]
        .submit_to_channel(&Command::SetMetadata {
            key: "/after-slow-rounds".to_owned(),
            value: vec![1],
        })
        .unwrap();
    for _ in 0..12 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(receipt.try_recv(), Ok(Ok(CommandResult::Success))));
    assert!(cluster.handles[0].is_leader());
    assert_eq!(cluster.handles[0].term(), term);
}

/// A follower campaigns on the tick that completes its wait, drawn from
/// `election_tick..2 * election_tick`, and a reachable majority elects it.
#[tokio::test]
async fn a_follower_campaigns_when_its_wait_for_the_leader_runs_out() {
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let term = cluster.handles[0].term();
    let election_tick = RaftConfig::default().election_tick;
    // The wait counts from the last thing the follower heard. A follower asks
    // its leader for the commit index once a second by the wall clock, and the
    // leader answers with a heartbeat round, so one may be waiting here.
    cluster.drivers[1].process_messages();
    let follower = &mut cluster.drivers[1].raw_node;
    let wait = follower.raft.randomized_election_timeout();
    assert!((election_tick..2 * election_tick).contains(&wait));
    assert_eq!(follower.raft.election_elapsed, 0);
    for _ in 1..wait {
        follower.tick();
    }
    assert_eq!(follower.raft.state, StateRole::Follower);
    follower.tick();
    assert_eq!(follower.raft.state, StateRole::PreCandidate);
    // The leader stays silent. The other follower answers.
    for _ in 0..12 {
        cluster.round(|msg| msg.from != 1 && msg.to != 1).await;
    }
    assert!(cluster.handles[1].is_leader());
    assert_eq!(cluster.handles[1].term(), term + 1);
}

/// A member late for its round counts one tick for it, however late, after
/// it has stepped what arrived meanwhile: its own lateness is never its
/// leader's silence.
#[tokio::test]
async fn a_member_late_for_its_round_counts_one_tick_after_what_it_was_sent() {
    let dir = tempfile::TempDir::new().unwrap();
    let storage = RaftStorage::open(dir.path()).unwrap();
    storage
        .write(LogWrite::conf_state(&ConfState {
            voters: vec![1, 2],
            ..Default::default()
        }))
        .unwrap();
    let store = RedbStore::open(dir.path().join("sm")).unwrap();
    let config = RaftConfig {
        id: 1,
        skip_bootstrap: true,
        ..Default::default()
    };
    let late = 50 * config.tick_interval;
    let longest_wait = 2 * config.election_tick;
    let (handle, mut driver) = ZoneConsensus::new(
        config,
        storage,
        FullStateMachine::new(&store).unwrap(),
        None,
    )
    .unwrap();

    driver.last_tick = driver.last_tick.checked_sub(late).unwrap();
    driver.process_messages();
    driver.advance().await.unwrap();
    assert_eq!(driver.raw_node.raft.election_elapsed, 1);

    // One tick short of its wait and late again, with its leader's heartbeat
    // delivered during the round.
    driver.raw_node.raft.election_elapsed = longest_wait - 1;
    driver.last_tick = driver.last_tick.checked_sub(late).unwrap();
    let mut heartbeat = Message::default();
    heartbeat.set_msg_type(MessageType::MsgHeartbeat);
    heartbeat.from = 2;
    heartbeat.to = 1;
    heartbeat.term = 1;
    handle
        .msg_tx
        .try_send(RaftMsg::Step { msg: heartbeat })
        .unwrap();
    driver.process_messages();
    let sent = driver.advance().await.unwrap();
    assert!(sent.iter().all(|msg| !matches!(
        msg.get_msg_type(),
        MessageType::MsgRequestPreVote | MessageType::MsgRequestVote
    )));
    assert_eq!(driver.raw_node.raft.state, StateRole::Follower);
    assert_eq!(driver.raw_node.raft.leader_id, 2);
    assert_eq!(driver.raw_node.raft.election_elapsed, 1);
}

/// A learner cannot campaign. It hears no leader while the zone names none,
/// and when the one it names has sent nothing for the shortest election wait:
/// its rounds count that silence and nothing but the leader ends the count. A
/// voter in the same position campaigns.
#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test]
async fn a_learner_hears_no_leader_until_one_reaches_it() {
    let member = |id: u64| {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = RaftStorage::open(dir.path()).unwrap();
        storage
            .write(LogWrite::conf_state(&ConfState {
                voters: vec![2, 3],
                learners: vec![1],
                ..Default::default()
            }))
            .unwrap();
        let store = RedbStore::open(dir.path().join("sm")).unwrap();
        let config = RaftConfig {
            id,
            skip_bootstrap: true,
            ..Default::default()
        };
        let state = FullStateMachine::new(&store).unwrap();
        let (handle, driver) = ZoneConsensus::new(config, storage, state, None).unwrap();
        (dir, handle, driver)
    };
    let (_dir, learner, mut driver) = member(1);
    let silence = driver.raw_node.raft.election_timeout();
    let heartbeat = || {
        let mut heartbeat = Message::default();
        heartbeat.set_msg_type(MessageType::MsgHeartbeat);
        heartbeat.from = 2;
        heartbeat.to = 1;
        heartbeat.term = 1;
        RaftMsg::Step { msg: heartbeat }
    };

    // The zone names no leader.
    assert_eq!(driver.raw_node.raft.leader_id, 0);
    assert!(driver.learner_hears_no_leader());

    // The leader is heard.
    learner.msg_tx.try_send(heartbeat()).unwrap();
    driver.process_messages();
    driver.advance().await.unwrap();
    assert_eq!(driver.raw_node.raft.leader_id, 2);
    assert!(!driver.learner_hears_no_leader());

    // The leader sends nothing more. Each round that is due counts a tick,
    // and the learner hears no leader when they make an election timeout.
    let tick = driver.config.tick_interval;
    while driver.raw_node.raft.election_elapsed < silence {
        assert!(!driver.learner_hears_no_leader());
        driver.last_tick = driver.last_tick.checked_sub(tick).unwrap();
        driver.process_messages();
        driver.advance().await.unwrap();
    }
    assert_eq!(driver.raw_node.raft.election_elapsed, silence);
    assert_eq!(driver.raw_node.raft.leader_id, 2);
    assert!(driver.learner_hears_no_leader());
    // The count goes on: a learner's own wait running out starts nothing.
    for _ in 0..silence {
        driver.last_tick = driver.last_tick.checked_sub(tick).unwrap();
        driver.process_messages();
        let sent = driver.advance().await.unwrap();
        assert!(sent.is_empty());
    }
    assert_eq!(driver.raw_node.raft.election_elapsed, 2 * silence);
    assert!(driver.learner_hears_no_leader());

    // The same leader is heard again.
    learner.msg_tx.try_send(heartbeat()).unwrap();
    driver.process_messages();
    driver.advance().await.unwrap();
    assert!(!driver.learner_hears_no_leader());

    // A voter that names no leader campaigns for itself.
    let (_dir, _voter, driver) = member(2);
    assert_eq!(driver.raw_node.raft.leader_id, 0);
    assert!(!driver.learner_hears_no_leader());
}

/// A zone's only voter that gave up its term has nobody to hear from. Its
/// wait runs out and it leads again.
#[tokio::test]
async fn a_sole_voter_that_stepped_down_leads_again_when_its_wait_runs_out() {
    let (handle, mut driver, _dir) = node(1, &[]);
    while driver.has_ready() {
        driver.advance().await.unwrap();
    }
    let term = driver.raw_node.raft.term;
    driver
        .raw_node
        .raft
        .become_follower(term + 1, raft::INVALID_ID);
    while driver.has_ready() {
        driver.advance().await.unwrap();
    }
    assert!(!handle.is_leader());
    let wait = driver.raw_node.raft.randomized_election_timeout();
    for _ in 1..wait {
        driver.raw_node.tick();
    }
    assert_eq!(driver.raw_node.raft.state, StateRole::Follower);
    driver.raw_node.tick();
    while driver.has_ready() {
        driver.advance().await.unwrap();
    }
    assert!(handle.is_leader());
    assert_eq!(handle.term(), term + 2);
}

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
