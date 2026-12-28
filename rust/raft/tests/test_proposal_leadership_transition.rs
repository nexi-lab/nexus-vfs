//! A queued write must recheck leadership in the actor that owns Raft.
//! Real storage and Raft messages; the queue order makes the handoff deterministic.
#![cfg(feature = "consensus")]

use nexus_raft::raft::{
    Command, FullStateMachine, RaftConfig, RaftError, RaftStorage, ZoneConsensus,
    ZoneConsensusDriver,
};
use nexus_raft::storage::RedbStore;
use raft::eraftpb::{ConfChangeType, Message, MessageType};
use std::time::Duration;

async fn leader_with_two_voters() -> (
    tempfile::TempDir,
    ZoneConsensus<FullStateMachine>,
    ZoneConsensusDriver<FullStateMachine>,
) {
    let directory = tempfile::tempdir().unwrap();
    let storage = RaftStorage::open(directory.path().join("raft")).unwrap();
    let store = RedbStore::open(directory.path().join("state")).unwrap();
    let state = FullStateMachine::new(&store).unwrap();
    let (handle, mut driver) =
        ZoneConsensus::new(RaftConfig::default(), storage, state, None).unwrap();

    assert!(handle.is_leader());
    driver.advance().await.unwrap();

    // Admit node 2 while the founder still has a one-voter quorum. Its vote
    // request below is from a real member, rather than an unknown sender.
    let admission = {
        let handle = handle.clone();
        tokio::spawn(async move {
            handle
                .propose_conf_change(ConfChangeType::AddNode, 2, vec![])
                .await
        })
    };
    assert!(driver.recv_and_handle().await);
    driver.advance().await.unwrap();
    admission.await.unwrap().unwrap();
    assert_eq!(driver.voter_ids(), vec![1, 2]);
    (directory, handle, driver)
}

#[tokio::test]
async fn queued_write_reports_a_definite_refusal_after_leadership_changes() {
    let (_directory, handle, mut driver) = leader_with_two_voters().await;
    let last_index = handle.last_index();

    let mut vote = Message::default();
    vote.set_msg_type(MessageType::MsgRequestVote);
    vote.from = 2;
    vote.to = 1;
    vote.term = handle.term() + 1;
    vote.index = last_index;
    vote.log_term = handle.term();
    handle.step(vote).await.unwrap();
    let proposal = {
        let handle = handle.clone();
        tokio::spawn(async move {
            handle
                .propose(Command::SetMetadata {
                    key: "/handoff-refusal".into(),
                    value: b"must-not-append".to_vec(),
                })
                .await
        })
    };
    // The step is ahead of the proposal in the actor queue. It changes the
    // actual role before the next Ready refreshes the handle's cached view.
    assert!(driver.recv_and_handle().await);
    assert!(!driver.is_leader());
    assert!(driver.recv_and_handle().await);
    driver.advance().await.unwrap();

    let error = tokio::time::timeout(Duration::from_secs(2), proposal)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, RaftError::NotLeader { .. }),
        "a write rejected before submission must retain its routing meaning: {error}"
    );
    assert!(!error.proposal_outcome_unknown());
    assert_eq!(
        handle.last_index(),
        last_index,
        "a refused write appended an entry"
    );
}

#[tokio::test]
async fn losing_the_reply_after_log_append_keeps_the_outcome_unknown() {
    let (_directory, handle, mut driver) = leader_with_two_voters().await;
    let last_index = handle.last_index();
    let proposal = {
        let handle = handle.clone();
        tokio::spawn(async move {
            handle
                .propose(Command::SetMetadata {
                    key: "/accepted-write".into(),
                    value: b"reply-will-be-lost".to_vec(),
                })
                .await
        })
    };
    assert!(driver.recv_and_handle().await);
    driver.advance().await.unwrap();
    assert_eq!(handle.last_index(), last_index + 1);
    assert!(
        !proposal.is_finished(),
        "a second voter has not acknowledged"
    );

    // The command reached the real log. Losing its response is different
    // from refusing it before submission, and must not trigger forwarding.
    drop(driver);
    let error = tokio::time::timeout(Duration::from_secs(2), proposal)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, RaftError::ProposalDropped), "{error}");
    assert!(error.proposal_outcome_unknown());
    assert_eq!(handle.last_index(), last_index + 1);
}

#[cfg(all(feature = "grpc", has_protos))]
#[path = "common/zone_cluster.rs"]
mod cluster;
#[cfg(all(feature = "grpc", has_protos))]
mod common;

#[cfg(all(feature = "grpc", has_protos))]
async fn three_voters() -> [(cluster::Node, std::sync::Arc<nexus_raft::ZoneManager>); 3] {
    use cluster::{consensus, eventually, found, join_as_learner, Node, ZONE};
    use nexus_raft::transport::call_join_zone_rpc;

    let [a, b, c] = [Node::new(), Node::new(), Node::new()];
    let founder = found(&a, vec![]).await;
    let second = b.start(vec![a.bind.clone()]).await;
    let third = c.start(vec![a.bind.clone(), b.bind.clone()]).await;
    for (node, manager) in [(&b, &second), (&c, &third)] {
        join_as_learner(manager, node, &a, &node.endpoint()).await;
        eventually("promote the caught-up voter", || async {
            call_join_zone_rpc(
                &a.endpoint(),
                ZONE,
                node.id,
                &node.endpoint(),
                false,
                None,
                5,
            )
            .await
            .is_ok_and(|reply| reply.success)
        })
        .await;
    }
    eventually(
        "all three voters to apply the original election and membership",
        || async {
            [&founder, &second, &third].iter().all(|member| {
                let local = consensus(member);
                local.leader_id() == Some(a.id) && local.voters().len() == 3
            })
        },
    )
    .await;
    [(a, founder), (b, second), (c, third)]
}

#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsent_counter_commits_once_through_a_replacement_leader() {
    use cluster::{consensus, stop, ZONE};
    use nexus_raft::transport::{NodeAddress, PeerMap, RaftClientPool};
    use std::sync::{Arc, RwLock};

    let [(a, founder), (b, second), (c, third)] = three_voters().await;

    // Only this proposal handle's connection to the current leader is unavailable.
    // The voters still exchange Raft messages until the founder actually stops.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut routes = PeerMap::new(c.id);
    routes.observe(
        a.id,
        NodeAddress::new(a.id, format!("http://{}", closed.local_addr().unwrap())),
    );
    routes.observe(b.id, NodeAddress::new(b.id, b.endpoint()));
    let mut writer = consensus(&third);
    writer.set_forward_ctx(
        RaftClientPool::new(),
        Arc::new(RwLock::new(routes)),
        ZONE.into(),
    );
    let key = "/failover-counter";
    let mut proposal = Box::pin(writer.propose(Command::AdjustCounter {
        key: key.into(),
        delta: 1,
    }));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), proposal.as_mut())
            .await
            .is_err(),
        "a failed dial ended the request before an election"
    );
    assert_eq!(
        consensus(&founder)
            .read_linearizable(|sm| sm.get_metadata(key))
            .await
            .unwrap()
            .unwrap(),
        None
    );
    let ((), result) = tokio::join!(stop(founder), proposal);
    result.unwrap();
    for survivor in [&second, &third] {
        let node = consensus(survivor);
        assert_ne!(node.leader_id().unwrap(), a.id);
        let bytes = node
            .read_linearizable(|sm| sm.get_metadata(key))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(i64::from_be_bytes(bytes.try_into().unwrap()), 1);
    }
    stop(third).await;
    stop(second).await;
}

/// Retry both writes after the original authority has gone away. The new
/// leader must retain the request key, the consumed prefix and the lease.
#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_append_and_progress_survive_a_replacement_leader() {
    use cluster::{consensus, eventually, stop};
    use kernel::kernel::stream_delivery::StreamLease;
    use nexus_raft::prelude::CommandResult;

    let [(a, founder), (b, second), (c, third)] = three_voters().await;
    let prefix = kernel::core::stream::wal::wal_stream_prefix("/log");
    let consumer = [7; 32];
    let resource = "/receiver";
    let append = |id: u8, body: &[u8]| Command::AppendStreamOnce {
        stream_prefix: prefix.clone(),
        request: [id; 32],
        data: body.to_vec(),
    };
    let claim = |holder: &str| Command::AcquireExclusiveLease {
        path: resource.into(),
        lock_id: holder.into(),
        ttl_secs: 300,
        holder_info: StreamLease::tag(&consumer),
        now_secs: 0,
    };
    let commit = |holder: &str, expected| Command::CommitStreamFrame {
        stream_prefix: prefix.clone(),
        consumer,
        lock_key: resource.into(),
        lock_id: holder.into(),
        expected,
        now_secs: 0,
    };
    let first = consensus(&founder);
    assert!(matches!(
        first.propose(claim("one")).await.unwrap(),
        CommandResult::LockResult(r) if r.acquired
    ));
    let original = append(1, b"first");
    let progress = commit("one", 0);
    assert!(
        matches!(first.propose(original.clone()).await.unwrap(), CommandResult::Value(v) if v == 0u64.to_be_bytes())
    );
    assert!(matches!(
        first.propose(progress.clone()).await.unwrap(),
        CommandResult::Success
    ));
    drop(first);
    stop(founder).await;
    eventually("surviving voters to agree on a new leader", || async {
        let elected = consensus(&second).leader_id();
        elected == consensus(&third).leader_id()
            && elected.is_some_and(|id| id != a.id && (id == b.id || id == c.id))
    })
    .await;

    let leader = if consensus(&second).is_leader() {
        consensus(&second)
    } else {
        consensus(&third)
    };
    assert!(leader.is_leader());
    assert!(matches!(
        leader.propose(original).await.unwrap(),
        CommandResult::StreamReplay(0)
    ));
    assert!(matches!(
        leader.propose(append(1, b"changed")).await.unwrap(),
        CommandResult::Error(_)
    ));
    assert!(
        matches!(leader.propose(append(2, b"next")).await.unwrap(), CommandResult::Value(v) if v == 1u64.to_be_bytes())
    );
    // A delayed retry of the first commit cannot consume the new tail.
    assert!(matches!(
        leader.propose(progress).await.unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        leader.propose(claim("two")).await.unwrap(),
        CommandResult::LockResult(r) if !r.acquired
    ));
    let release = Command::ReleaseLock {
        path: resource.into(),
        lock_id: "one".into(),
    };
    assert!(matches!(
        leader.propose(release).await.unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        leader.propose(claim("two")).await.unwrap(),
        CommandResult::LockResult(r) if r.acquired
    ));
    assert!(matches!(
        leader.propose(commit("one", 1)).await.unwrap(),
        CommandResult::Error(_)
    ));
    let state = |sm: &FullStateMachine| {
        let now = kernel::lock_manager::lock_now_secs();
        (
            sm.stream_tail(&prefix).unwrap(),
            sm.stream_cursor(&prefix, &consumer, resource, "two", now)
                .unwrap(),
        )
    };
    for expected in [1, 2] {
        if expected == 2 {
            assert!(matches!(
                leader.propose(commit("two", 1)).await.unwrap(),
                CommandResult::Success
            ));
        }
        for member in [&second, &third] {
            let observed = consensus(member).read_linearizable(state).await.unwrap();
            assert_eq!(observed, (2, expected));
        }
    }
    drop(leader);
    stop(third).await;
    stop(second).await;
}
