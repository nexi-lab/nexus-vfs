#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;

use cluster::{
    consensus, eventually, found, has_key, join_as_learner, restart_member, stop, write, Node,
};
use nexus_raft::raft::{Command, CommandResult, FullStateMachine, RaftStorage};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepared_learner_recovers_writes_committed_while_it_was_offline() {
    let voter = Node::new();
    let learner = Node::new();
    let leader = found(&voter, vec![]).await;
    let follower = learner.start(vec![voter.endpoint()]).await;
    join_as_learner(&follower, &learner, &voter, &learner.bind).await;
    const SEAT: &str = "/receiver";
    const OWNER: &str = "original";
    let primary = consensus(&leader);
    let grant = primary
        .propose(Command::AcquireLock {
            path: SEAT.into(),
            lock_id: OWNER.into(),
            max_holders: 1,
            ttl_secs: 600,
            holder_info: "receiver".into(),
            now_secs: FullStateMachine::now(),
        })
        .await
        .unwrap();
    assert!(matches!(grant, CommandResult::LockResult(ref result) if result.acquired));
    eventually("original grant applied on the learner", || async {
        consensus(&follower)
            .with_state_machine(|s| s.get_lock(SEAT).unwrap().is_some())
            .await
    })
    .await;
    stop(follower).await;
    {
        let disk = RaftStorage::open(learner.raft_dir()).unwrap();
        disk.prepare_advisory_lease_reader().unwrap();
        assert!(!disk.replica_control_reader_required().unwrap());
    }

    write(&leader, "/while-offline").await;
    primary
        .propose(Command::ExtendLock {
            path: SEAT.into(),
            lock_id: OWNER.into(),
            new_ttl_secs: 900,
            now_secs: FullStateMachine::now(),
        })
        .await
        .unwrap();
    let read = |s: &FullStateMachine| s.get_lock(SEAT).unwrap();
    let renewed = primary.with_state_machine(read).await.unwrap();
    let original = match grant {
        CommandResult::LockResult(result) => result.holders,
        _ => unreachable!(),
    };
    assert_eq!(renewed.holders[0].acquired_at, original[0].acquired_at);
    assert!(renewed.holders[0].expires_at > original[0].expires_at);
    let follower = restart_member(&learner, vec![voter.bind.clone()]).await;
    eventually("offline write and original renewal applied", || async {
        has_key(&follower, "/while-offline").await
            && consensus(&follower).with_state_machine(read).await.as_ref() == Some(&renewed)
    })
    .await;
    let released = consensus(&follower)
        .propose(Command::ReleaseLock {
            path: SEAT.into(),
            lock_id: OWNER.into(),
        })
        .await
        .unwrap();
    assert!(matches!(released, CommandResult::Success));
    assert!(primary.with_state_machine(read).await.is_none());
    drop(primary);
    stop(follower).await;
    stop(leader).await;
    for (member, prepared) in [(&learner, true), (&voter, false)] {
        let disk = RaftStorage::open(member.raft_dir()).unwrap();
        assert_eq!(disk.advisory_lease_reader_required().unwrap(), prepared);
        assert!(!disk.replica_control_reader_required().unwrap());
    }
}
