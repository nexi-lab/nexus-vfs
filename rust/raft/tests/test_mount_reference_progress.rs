//! Comparison for the zone mount reference design. Each fixture row has an
//! explicit positive CAS version. The experiment runs both transition rules
//! on stock Raft groups without introducing a serving command or disk format.
#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;
#[path = "mount_reference_progress/ordered.rs"]
mod ordered;

use cluster::{consensus, eventually, found, has_key, join_as_learner, stop, Node, ZONE};
use nexus_raft::raft::{Command, CommandResult, FullStateMachine, StateMachine, ZoneConsensus};
use nexus_raft::transport::call_join_zone_rpc;
use nexus_raft::ZoneManager;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::time::Instant;

type Group = ZoneConsensus<FullStateMachine>;

#[derive(Deserialize, Serialize)]
struct Row<T> {
    version: u32,
    state: T,
}

async fn write<T: Serialize>(group: &Group, path: &str, state: T) {
    group
        .propose(Command::SetMetadata {
            key: path.into(),
            value: serde_json::to_vec(&Row { version: 1, state }).unwrap(),
        })
        .await
        .unwrap();
}

// Sample the entire value and its Raft index under the same read guard.
async fn read<T: DeserializeOwned>(group: &Group, path: &str) -> (u64, Row<T>) {
    group
        .read_linearizable(|sm| {
            let value = sm.get_metadata(path).unwrap().expect("initialized fixture");
            (
                sm.last_applied_index(),
                serde_json::from_slice(&value).unwrap(),
            )
        })
        .await
        .unwrap()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Applied,
    Replayed,
    Superseded,
    FenceChanged,
    Pending,
    MissingPredecessor,
    Conflict,
}

async fn update<T: DeserializeOwned + Serialize>(
    target: &Group,
    path: &str,
    change: impl Fn(&mut T) -> Outcome,
) -> Outcome {
    loop {
        let (_, mut row) = read::<T>(target, path).await;
        let outcome = change(&mut row.state);
        if outcome != Outcome::Applied {
            return outcome;
        }
        let expected_version = row.version;
        row.version += 1;
        let result = target
            .propose(Command::CasSetMetadata {
                key: path.into(),
                value: serde_json::to_vec(&row).unwrap(),
                expected_version,
            })
            .await
            .unwrap();
        match result {
            CommandResult::CasResult { success: true, .. } => return Outcome::Applied,
            CommandResult::CasResult { success: false, .. } => continue,
            other => panic!("unexpected proposal result {other:?}"),
        }
    }
}

// Slow and busy parents own distinct generations even when both use the
// same alias. A release, including one for an absent grant, advances fence.
#[derive(Default, Deserialize, Serialize)]
struct Global {
    fence: u64,
    slow: bool,
    busy: bool,
}

#[derive(Default, Debug, PartialEq, Eq, Deserialize, Serialize)]
struct Projection {
    source_index: u64,
    generations: BTreeSet<u64>,
}

async fn observe(parent: &Group) -> Projection {
    let (source_index, row) = read(parent, "/desired").await;
    Projection {
        source_index,
        generations: row.state,
    }
}

// Each row represents one fixed (parent incarnation, target incarnation).
// A complete projection can skip a lost intermediate message.
async fn deliver(target: &Group, path: &str, observed: &Projection) -> Outcome {
    update(target, path, |current: &mut Projection| {
        if observed.source_index == current.source_index {
            assert_eq!(observed.generations, current.generations);
            return Outcome::Replayed;
        }
        if observed.source_index < current.source_index {
            return Outcome::Superseded;
        }
        current.source_index = observed.source_index;
        current.generations.clone_from(&observed.generations);
        Outcome::Applied
    })
    .await
}

async fn set_busy(target: &Group, held: bool) {
    let result = update(target, "/global", |state: &mut Global| {
        assert_ne!(state.busy, held);
        state.busy = held;
        if !held {
            state.fence += 1;
        }
        Outcome::Applied
    })
    .await;
    assert_eq!(result, Outcome::Applied);
}

async fn try_slow_grant(target: &Group, sampled: u64) -> Outcome {
    update(target, "/global", |state: &mut Global| {
        if state.fence != sampled {
            return Outcome::FenceChanged;
        }
        state.slow = true;
        Outcome::Applied
    })
    .await
}

async fn voter(node: &Node, founder: &Node, manager: &ZoneManager) -> Arc<ZoneManager> {
    let peer = node.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer, node, founder, &node.bind).await;
    cluster::write(manager, "/promotion-barrier").await;
    eventually("the learner to apply its barrier", || {
        has_key(&peer, "/promotion-barrier")
    })
    .await;
    eventually("the learner to become a voter", || async {
        let join = call_join_zone_rpc(
            &founder.endpoint(),
            ZONE,
            node.id,
            &node.bind,
            false,
            None,
            5,
        )
        .await
        .unwrap();
        assert!(join.success || join.catching_up, "{:?}", join.error);
        join.success
    })
    .await;
    peer
}

async fn surviving_follower(a: &ZoneManager, b: &ZoneManager) -> Group {
    let (left, right) = (consensus(a), consensus(b));
    eventually("both survivors to confirm the new quorum", || async {
        left.leader_id().is_some()
            && left.leader_id() == right.leader_id()
            && left.is_leader() != right.is_leader()
            && left.read_linearizable(|_| ()).await.is_ok()
            && right.read_linearizable(|_| ()).await.is_ok()
    })
    .await;
    if left.is_leader() {
        right
    } else {
        left
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_parent_releases_and_delayed_images_across_target_failover() {
    let founder = Node::new();
    let a = Node::new();
    let b = Node::new();
    let leader = found(&founder, vec![]).await;
    let peer_a = voter(&a, &founder, &leader).await;
    let peer_b = voter(&b, &founder, &leader).await;
    let target = consensus(&leader);
    assert_eq!(target.voters().len(), 3);
    let parent_a = peer_a
        .create_zone(contracts::ROOT_ZONE_ID)
        .unwrap()
        .consensus_node();
    let parent_b = peer_b
        .create_zone(contracts::ROOT_ZONE_ID)
        .unwrap()
        .consensus_node();
    for (parent, id) in [(&parent_a, a.id), (&parent_b, b.id)] {
        eventually("independent parent quorum", || async { parent.is_leader() }).await;
        assert_eq!(parent.voters(), vec![id]);
    }
    write(&target, "/global", Global::default()).await;
    for path in ["/from-a", "/from-b"] {
        write(&target, path, Projection::default()).await;
    }

    write(&parent_a, "/desired", BTreeSet::from([1u64])).await;
    let mut refused = 0;
    let mut first_delivery = None;
    let started = Instant::now();
    for generation in 1..=6u64 {
        write(&parent_b, "/desired", BTreeSet::from([generation])).await;
        let busy = observe(&parent_b).await;
        assert_eq!(deliver(&target, "/from-b", &busy).await, Outcome::Applied);
        set_busy(&target, true).await;

        let sampled = read::<Global>(&target, "/global").await.1.state.fence;
        let slow = observe(&parent_a).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        write(&parent_b, "/desired", BTreeSet::<u64>::new()).await;
        let release = observe(&parent_b).await;
        assert_eq!(
            deliver(&target, "/from-b", &release).await,
            Outcome::Applied
        );
        set_busy(&target, false).await;
        assert_eq!(
            try_slow_grant(&target, sampled).await,
            Outcome::FenceChanged
        );
        refused += 1;
        if generation == 1 {
            assert_eq!(deliver(&target, "/from-a", &slow).await, Outcome::Applied);
            first_delivery = Some(started.elapsed());
        }
        assert_eq!(
            deliver(&target, "/from-b", &busy).await,
            Outcome::Superseded
        );
    }
    assert_eq!(refused, 6);
    let (_, global) = read::<Global>(&target, "/global").await;
    assert!(!global.state.slow);
    let sampled = global.state.fence;
    let old_a = observe(&parent_a).await;
    assert_eq!(try_slow_grant(&target, sampled).await, Outcome::Applied);
    eprintln!(
        "6 intervening releases: global grant after {:?}, first parent projection after {:?}",
        started.elapsed(),
        first_delivery.unwrap()
    );

    // Delay A's release and deliver the replacement first. Retry the
    // replacement after leader loss as if its reply had been lost.
    write(&parent_a, "/desired", BTreeSet::<u64>::new()).await;
    let removed = observe(&parent_a).await;
    write(&parent_a, "/desired", BTreeSet::from([2u64, 3])).await;
    let replacement = observe(&parent_a).await;
    assert_eq!(
        deliver(&target, "/from-a", &replacement).await,
        Outcome::Applied
    );
    let old_grant = ordered::before_leader_loss(&parent_a, &parent_b, &target).await;
    drop(target);
    stop(leader).await;
    let survivor = surviving_follower(&peer_a, &peer_b).await;
    assert_eq!(
        deliver(&survivor, "/from-a", &removed).await,
        Outcome::Superseded
    );
    assert_eq!(
        deliver(&survivor, "/from-a", &old_a).await,
        Outcome::Superseded
    );
    assert_eq!(
        deliver(&survivor, "/from-a", &replacement).await,
        Outcome::Replayed
    );
    assert_eq!(
        read::<Projection>(&survivor, "/from-a").await.1.state,
        replacement
    );
    assert!(read::<Projection>(&survivor, "/from-b")
        .await
        .1
        .state
        .generations
        .is_empty());
    drop(survivor);
    drop(parent_a);
    stop(peer_a).await;
    let peer_a = cluster::restart_member(&a, vec![b.endpoint()]).await;
    let reopened = peer_a
        .create_zone(contracts::ROOT_ZONE_ID)
        .unwrap()
        .consensus_node();
    eventually("reopened private root to lead", || async {
        reopened.is_leader()
    })
    .await;
    let survivor = surviving_follower(&peer_a, &peer_b).await;
    ordered::after_restart(&reopened, &survivor, old_grant).await;
    drop(survivor);
    drop(reopened);
    drop(parent_b);
    stop(peer_a).await;
    stop(peer_b).await;
}
