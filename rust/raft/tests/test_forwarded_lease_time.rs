#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;

use cluster::{await_leader, consensus, eventually, found, join_as_learner, stop, Node};
use contracts::Locks;
use nexus_raft::federation::DistributedLocks;
use nexus_raft::raft::{Command, CommandResult, FullStateMachine};
use nexus_raft::ZoneManager;
use std::sync::Arc;

async fn start_pair(founder: &Node, follower: &Node) -> (Arc<ZoneManager>, Arc<ZoneManager>) {
    let leader = found(founder, vec![]).await;
    let peer = follower.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer, follower, founder, &follower.bind).await;
    let origin = consensus(&peer);
    eventually("the learner to see the leader", || async {
        origin.leader_id() == Some(founder.id)
    })
    .await;
    (leader, peer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_grant_and_renewal_start_at_the_accepting_leader() {
    let founder = Node::new();
    let follower = Node::new();
    let (leader, peer) = start_pair(&founder, &follower).await;
    let origin = consensus(&peer);

    const PATH: &str = "/receiver";
    const ID: &str = "holder-1";
    let created = FullStateMachine::now();
    let acquire = Command::AcquireLock {
        path: PATH.into(),
        lock_id: ID.into(),
        max_holders: 2,
        holder_info: "receiver instance".into(),
        ttl_secs: 180,
        now_secs: created,
    };
    // Delay a valid request before submission. Both processes can use the
    // host's normal clock and still distinguish origin time from admission.
    eventually("time to advance before grant submission", || async {
        FullStateMachine::now() > created
    })
    .await;
    let grant_start = FullStateMachine::now();
    origin.propose(acquire).await.unwrap();
    let grant_end = FullStateMachine::now();
    let primary = consensus(&leader);
    let read = |sm: &FullStateMachine| sm.get_lock(PATH).unwrap().unwrap();
    let grant = primary.with_state_machine(read).await;
    assert_eq!(origin.with_state_machine(read).await, grant);

    let created = FullStateMachine::now();
    let renew = Command::ExtendLock {
        path: PATH.into(),
        lock_id: ID.into(),
        new_ttl_secs: 120,
        now_secs: created,
    };
    eventually("time to advance before renewal submission", || async {
        FullStateMachine::now() > created
    })
    .await;
    let renew_start = FullStateMachine::now();
    origin.propose(renew).await.unwrap();
    let renew_end = FullStateMachine::now();
    let renewed = primary.with_state_machine(read).await;
    assert_eq!(origin.with_state_machine(read).await, renewed);
    drop((primary, origin));
    stop(peer).await;
    stop(leader).await;
    let recovered = founder.start(vec![]).await;
    await_leader(&recovered, founder.id).await;
    let reopened = consensus(&recovered);
    assert_eq!(reopened.with_state_machine(read).await, renewed);
    reopened
        .propose(Command::ReleaseLock {
            path: PATH.into(),
            lock_id: ID.into(),
        })
        .await
        .unwrap();
    stop(recovered).await;

    assert_eq!(grant.max_holders, 2);
    assert_eq!(grant.holders.len(), 1);
    let holder = &grant.holders[0];
    assert_eq!(holder.lock_id, ID);
    assert_eq!(holder.holder_info, "receiver instance");
    assert!(
        (grant_start..=grant_end).contains(&holder.acquired_at),
        "grant must start during admission: {grant_start}..={grant_end}, got {holder:?}"
    );
    assert_eq!(holder.expires_at, holder.acquired_at + 180);
    assert_eq!(renewed.holders[0].acquired_at, holder.acquired_at);
    assert!(
        (renew_start + 120..=renew_end + 120).contains(&renewed.holders[0].expires_at),
        "renewal must start during its own admission: {renewed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarded_renewal_preserves_exclusive_ownership_against_a_leader_side_contender() {
    let founder = Node::new();
    let follower = Node::new();
    let (leader, peer) = start_pair(&founder, &follower).await;
    let primary = consensus(&leader);
    let term = primary.term();
    let locks = DistributedLocks::new(primary.clone(), leader.runtime_handle());
    const SEAT: &str = "/receiver";
    const TTL: u32 = 30;
    tokio::task::block_in_place(|| {
        assert!(locks.acquire(SEAT, "owner", 1, TTL, "").unwrap());
    });

    // The two hosts can have different clocks throughout one uninterrupted term.
    let renewal = consensus(&peer)
        .propose(Command::ExtendLock {
            path: SEAT.into(),
            lock_id: "owner".into(),
            new_ttl_secs: TTL,
            now_secs: FullStateMachine::now() - u64::from(TTL) * 2,
        })
        .await
        .unwrap();
    assert!(matches!(renewal, CommandResult::Success));
    tokio::task::block_in_place(|| {
        assert!(!locks.acquire(SEAT, "contender", 1, TTL, "").unwrap());
        assert!(locks.extend(SEAT, "owner", TTL).unwrap());
        assert!(locks.release(SEAT, "owner").unwrap());
        assert!(locks.acquire(SEAT, "contender", 1, TTL, "").unwrap());
        assert!(!locks.extend(SEAT, "owner", TTL).unwrap());
        assert!(locks.release(SEAT, "contender").unwrap());
    });
    assert_eq!(primary.term(), term);
    drop((locks, primary));
    stop(peer).await;
    stop(leader).await;
}
