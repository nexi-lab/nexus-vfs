//! One change in flight per parent/target pair. The target retains the last
//! receipt even when it has no grants from this parent.
use super::{read, update, write, Group, Outcome};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Change {
    sequence: u64,
    generation: u64,
    held: bool,
}

#[derive(Default, Deserialize, Serialize)]
struct Sender {
    operations: BTreeMap<u64, Change>,
    settled: u64,
    outstanding: VecDeque<u64>,
}

#[derive(Default, Deserialize, Serialize)]
struct Receiver {
    last: Option<Change>,
    grants: BTreeSet<u64>,
}

async fn begin(parent: &Group, operation: u64, generation: u64, held: bool) -> Outcome {
    update(parent, "/outgoing", |s: &mut Sender| {
        if let Some(previous) = s.operations.get(&operation) {
            if (previous.generation, previous.held) != (generation, held) {
                return Outcome::Conflict;
            }
            return if previous.sequence > s.settled {
                Outcome::Pending
            } else {
                Outcome::Replayed
            };
        }
        let tail = s
            .outstanding
            .back()
            .map_or(s.settled, |id| s.operations[id].sequence);
        let change = Change {
            sequence: tail.checked_add(1).unwrap(),
            generation,
            held,
        };
        s.operations.insert(operation, change);
        s.outstanding.push_back(operation);
        Outcome::Applied
    })
    .await
}

async fn pending(parent: &Group) -> Change {
    let s = read::<Sender>(parent, "/outgoing").await.1.state;
    s.operations[s.outstanding.front().unwrap()]
}

async fn receive(target: &Group, row: &str, change: Change) -> Outcome {
    update(target, row, |s: &mut Receiver| {
        let last = s.last.map_or(0, |m| m.sequence);
        if change.sequence < last {
            return Outcome::Superseded;
        }
        if change.sequence == last {
            return if s.last == Some(change) {
                Outcome::Replayed
            } else {
                Outcome::Conflict
            };
        }
        if last.checked_add(1) != Some(change.sequence) {
            return Outcome::MissingPredecessor;
        }
        if change.held {
            s.grants.insert(change.generation);
        } else {
            s.grants.remove(&change.generation);
        }
        s.last = Some(change);
        Outcome::Applied
    })
    .await
}

async fn settle(parent: &Group, acknowledged: Change) -> Outcome {
    update(parent, "/outgoing", |s: &mut Sender| {
        if s.outstanding.front().map(|id| s.operations[id]) != Some(acknowledged) {
            return Outcome::Superseded;
        }
        s.settled = acknowledged.sequence;
        s.outstanding.pop_front();
        Outcome::Applied
    })
    .await
}

async fn confirm(parent: &Group, target: &Group, row: &str) -> Change {
    let sent = pending(parent).await;
    assert_eq!(receive(target, row, sent).await, Outcome::Applied);
    assert_eq!(settle(parent, sent).await, Outcome::Applied);
    sent
}

pub async fn before_leader_loss(parent_a: &Group, parent_b: &Group, target: &Group) -> Change {
    for (parent, row) in [(parent_a, "/ordered-a"), (parent_b, "/ordered-b")] {
        write(parent, "/outgoing", Sender::default()).await;
        write(target, row, Receiver::default()).await;
    }
    assert_eq!(begin(parent_a, 41, 1, true).await, Outcome::Applied);
    let waiting = pending(parent_a).await;
    let future = Change {
        sequence: 2,
        held: false,
        ..waiting
    };
    assert_eq!(
        receive(target, "/ordered-a", future).await,
        Outcome::MissingPredecessor
    );
    for n in 1..=6 {
        assert_eq!(begin(parent_b, 2 * n, n, true).await, Outcome::Applied);
        confirm(parent_b, target, "/ordered-b").await;
        assert_eq!(begin(parent_b, 2 * n + 1, n, false).await, Outcome::Applied);
        confirm(parent_b, target, "/ordered-b").await;
        if n == 1 {
            assert_eq!(confirm(parent_a, target, "/ordered-a").await, waiting);
        }
    }
    assert_eq!(begin(parent_a, 42, 1, false).await, Outcome::Applied);
    let release = pending(parent_a).await;
    assert_eq!(
        receive(target, "/ordered-a", release).await,
        Outcome::Applied
    );
    // Lose this reply before parent settlement. A different B operation can
    // still finish, and a delayed A receipt cannot acknowledge the release.
    // Enqueue a different alias on A. Only the unresolved release can be sent.
    assert_eq!(begin(parent_a, 44, 99, true).await, Outcome::Applied);
    assert_eq!(pending(parent_a).await, release);
    assert_eq!(settle(parent_a, waiting).await, Outcome::Superseded);
    assert_eq!(begin(parent_b, 14, 7, true).await, Outcome::Applied);
    confirm(parent_b, target, "/ordered-b").await;
    waiting
}

pub async fn after_restart(parent: &Group, target: &Group, old_grant: Change) {
    let release = pending(parent).await;
    assert!(!release.held);
    assert_eq!(begin(parent, 42, 1, false).await, Outcome::Pending);
    assert_eq!(
        receive(target, "/ordered-a", old_grant).await,
        Outcome::Superseded
    );
    assert_eq!(
        receive(
            target,
            "/ordered-a",
            Change {
                held: true,
                ..release
            }
        )
        .await,
        Outcome::Conflict
    );
    assert_eq!(
        receive(target, "/ordered-a", release).await,
        Outcome::Replayed
    );
    assert_eq!(settle(parent, release).await, Outcome::Applied);
    let queued = confirm(parent, target, "/ordered-a").await;
    assert_eq!(queued.generation, 99);
    assert_eq!(begin(parent, 43, 2, true).await, Outcome::Applied);
    confirm(parent, target, "/ordered-a").await;
    assert_eq!(
        receive(target, "/ordered-a", release).await,
        Outcome::Superseded
    );
    assert_eq!(begin(parent, 41, 1, true).await, Outcome::Replayed);
    assert_eq!(begin(parent, 42, 1, false).await, Outcome::Replayed);
    assert_eq!(begin(parent, 42, 2, false).await, Outcome::Conflict);
    let sender = read::<Sender>(parent, "/outgoing").await.1.state;
    assert!(sender.outstanding.is_empty());
    assert_eq!(sender.settled, 4);
    for (row, expected) in [
        ("/ordered-a", BTreeSet::from([2, 99])),
        ("/ordered-b", BTreeSet::from([7])),
    ] {
        let receiver = read::<Receiver>(target, row).await.1.state;
        assert_eq!(receiver.grants, expected);
    }
}

#[test]
fn wire_size_of_one_change_and_a_complete_source_image() {
    // Payloads only. Both protocols also name the source and target incarnation.
    let change = Change {
        sequence: 8192,
        generation: 4096,
        held: true,
    };
    let delta = bincode::serialized_size(&change).unwrap();
    for count in [1, 256, 4096] {
        let image = super::Projection {
            source_index: 8192,
            generations: (1..=count).collect(),
        };
        let bytes = bincode::serialized_size(&image).unwrap();
        eprintln!(
            "active grants={count} complete image={bytes} bytes ordered change={delta} bytes"
        );
        assert_eq!(bytes, 16 + 8 * count);
    }
    assert_eq!(delta, 17);
}
