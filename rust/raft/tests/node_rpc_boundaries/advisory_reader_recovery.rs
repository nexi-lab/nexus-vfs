//! Retry a partial reader rollout after replacing a prepared voting member.
use super::member_preparation::{leader, routes};
use super::reader_preparation::{node_tls, pool};
use super::replica_transport::RunningNode;
use super::*;
use nexus_raft::raft::{
    CommandResult, FullStateMachine, RaftStorage, ReplicaPreparationError, StateMachine,
    ZoneConsensus,
};
use raft::eraftpb::ConfChangeType;

const ZONE: &str = "partial-lease-rollout";
const SEAT: &str = "/receiver";

async fn promote(node: &ZoneConsensus<FullStateMachine>, id: u64, address: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !node.membership().await.unwrap().is_caught_up_learner(id) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("learner reaches the leader's committed position");
    node.propose_conf_change(ConfChangeType::AddNode, id, address.as_bytes().to_vec())
        .await
        .unwrap();
}

fn reader_required(directory: &tempfile::TempDir) -> bool {
    RaftStorage::open(directory.path().join(ZONE).join("raft"))
        .unwrap()
        .advisory_lease_reader_required()
        .unwrap()
}

async fn catch_up(node: &ZoneConsensus<FullStateMachine>, cut: u64) {
    node.await_applied(cut, tokio::time::Instant::now() + Duration::from_secs(10))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_a_partially_prepared_voter_and_finish_on_the_surviving_quorum() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let tls = |id| node_tls(&ca, &key, id);
    let returning_tls = tls(3);
    let founder = RunningNode::start(1, tls(1)).await;
    let retiring = RunningNode::start(2, tls(2)).await;
    let returning = RunningNode::start(3, returning_tls.clone()).await;
    let runtime = tokio::runtime::Handle::current();
    let second = retiring.registry.join_zone(ZONE, false, &runtime).unwrap();
    let third = returning.registry.join_zone(ZONE, false, &runtime).unwrap();
    let mut node = leader(&founder, ZONE, &[2, 3]).await;
    for (id, address) in [(2, &retiring.address), (3, &returning.address)] {
        assert!(founder.registry.learn_peer_address(ZONE, id, address));
        promote(&node, id, address).await;
    }
    let clients = pool(tls(1));
    node.set_forward_ctx(
        clients.clone(),
        routes(1, &[(2, 2, &retiring.address), (3, 3, &returning.address)]),
        ZONE.into(),
    );
    let acquire = |owner: &str| Command::AcquireLock {
        path: SEAT.into(),
        lock_id: owner.into(),
        max_holders: 1,
        ttl_secs: 600,
        holder_info: owner.into(),
        now_secs: FullStateMachine::now(),
    };
    let CommandResult::LockResult(grant) = node.propose(acquire("original")).await.unwrap() else {
        panic!("expected the original grant");
    };
    assert!(grant.acquired);
    catch_up(&second, node.applied_index()).await;
    catch_up(&third, node.applied_index()).await;
    drop(third);
    let address = returning.address.clone();
    let original_disk = returning.stop().await;
    let failure = node.prepare_advisory_lease_members().await.unwrap_err();
    assert!(
        matches!(failure, ReplicaPreparationError::Member { member: 3, .. }),
        "{failure:?}"
    );
    assert!(!reader_required(&original_disk));

    node.propose(Command::ExtendLock {
        path: SEAT.into(),
        lock_id: "original".into(),
        new_ttl_secs: 900,
        now_secs: FullStateMachine::now(),
    })
    .await
    .unwrap();
    catch_up(&second, node.applied_index()).await;
    let renewed = second
        .with_state_machine(|sm| sm.get_lock(SEAT).unwrap().unwrap())
        .await;
    assert_eq!(renewed.holders.len(), 1);
    assert_eq!(renewed.holders[0].lock_id, "original");
    assert_eq!(renewed.holders[0].acquired_at, grant.holders[0].acquired_at);
    assert!(renewed.holders[0].expires_at > grant.holders[0].expires_at);

    let returning = RunningNode::open(3, returning_tls, original_disk, address).await;
    let third = returning.registry.join_zone(ZONE, false, &runtime).unwrap();
    catch_up(&third, node.applied_index()).await;
    drop(second);
    let retired_disk = retiring.stop().await;
    assert!(reader_required(&retired_disk));
    node.propose_conf_change(ConfChangeType::RemoveNode, 2, Vec::new())
        .await
        .unwrap();
    let CommandResult::LockResult(competing) = node.propose(acquire("other")).await.unwrap() else {
        panic!("expected a competing acquire decision");
    };
    assert!(!competing.acquired);
    assert_eq!(competing.holders, renewed.holders);

    let fresh = RunningNode::start(4, tls(4)).await;
    let fourth = fresh.registry.join_zone(ZONE, false, &runtime).unwrap();
    node.propose_conf_change(
        ConfChangeType::AddLearnerNode,
        4,
        fresh.address.as_bytes().to_vec(),
    )
    .await
    .unwrap();
    promote(&node, 4, &fresh.address).await;
    catch_up(&fourth, node.applied_index()).await;
    assert_eq!(
        fourth
            .with_state_machine(|sm| sm.get_lock(SEAT).unwrap().unwrap().holders)
            .await,
        renewed.holders
    );
    node.set_forward_ctx(
        clients,
        routes(1, &[(3, 3, &returning.address), (4, 4, &fresh.address)]),
        ZONE.into(),
    );
    assert_eq!(
        node.prepare_advisory_lease_members()
            .await
            .unwrap()
            .member_ids(),
        vec![1, 3, 4]
    );
    for replica in [&node, &third, &fourth] {
        assert!(!replica
            .with_state_machine(|sm| sm.snapshot().unwrap())
            .await
            .starts_with(&u64::MAX.to_le_bytes()));
    }
    drop((node, third, fourth));
    for server in [founder, returning, fresh] {
        assert!(reader_required(&server.stop().await));
    }
}
