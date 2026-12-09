//! Only a committed grant or renewal can establish advisory ownership.
#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;

use cluster::{consensus, found, stop, Node};
use nexus_raft::raft::{Command, CommandResult, FullStateMachine};

fn acquire() -> Command {
    Command::AcquireLock {
        path: "/receiver".into(),
        lock_id: "owner".into(),
        max_holders: 1,
        ttl_secs: 180,
        holder_info: String::new(),
        now_secs: FullStateMachine::now(),
    }
}

fn mutations() -> [Command; 4] {
    [
        acquire(),
        Command::ExtendLock {
            path: "/receiver".into(),
            lock_id: "owner".into(),
            new_ttl_secs: 60,
            now_secs: FullStateMachine::now(),
        },
        Command::ReleaseLock {
            path: "/receiver".into(),
            lock_id: "owner".into(),
        },
        Command::ForceReleaseLock {
            path: "/receiver".into(),
        },
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advisory_commands_require_a_commit_receipt() {
    let founder = Node::new();
    let manager = found(&founder, vec![]).await;
    let node = consensus(&manager);
    let grant = node.propose(acquire()).await.unwrap();
    assert!(matches!(grant, CommandResult::LockResult(result) if result.acquired));
    let read = |sm: &FullStateMachine| sm.get_lock("/receiver").unwrap();
    let owner = node.with_state_machine(read).await.unwrap();
    for command in mutations() {
        assert!(
            node.propose_ec(command).await.is_err(),
            "a lease needs a receipt"
        );
    }
    // A subsequent committed command covers anything enqueued before it.
    node.propose(Command::Noop).await.unwrap();
    assert_eq!(node.with_state_machine(read).await, Some(owner));
    stop(manager).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_local_leases_allocate_no_ec_sequence() {
    let founder = Node::new();
    let manager = found(&founder, vec![]).await;
    let node = consensus(&manager);
    let next = node.ec_wal_bounds().unwrap().1;
    for command in mutations() {
        assert!(node.propose_ec_local(command).await.is_err());
        assert_eq!(
            node.ec_wal_bounds().unwrap().1,
            next,
            "refusal precedes sequence allocation"
        );
    }
    let first = node
        .propose_ec_local(Command::SetMetadata {
            key: "/ordinary".into(),
            value: b"local".to_vec(),
        })
        .await
        .unwrap();
    assert_eq!(first, next);
    assert!(
        node.with_state_machine(|sm| sm.get_lock("/receiver").unwrap().is_none())
            .await
    );
    stop(manager).await;
}
