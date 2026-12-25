//! What a power cut after each flush of a round leaves in the two stores, and
//! what a flush that fails or an entry that does not decode does to the round.

use super::super::committed::{Committed, RUN_BYTES};
use super::super::test_cluster::{campaign, poll, write, Cost, Disk, Driver, Member, Zone};
use super::super::{RaftConfig, ZoneConsensus};
use crate::raft::member_address::transition_effects;
use crate::raft::state_machine::{FullStateMachine, StateMachine};
use crate::raft::Command;
use crate::storage::RedbStore;
use raft::eraftpb::{ConfChange, ConfChangeType, Entry};
use std::collections::BTreeMap;
use std::path::Path;
use std::task::Poll;
use tempfile::TempDir;

fn lock(holder: &str) -> Command {
    Command::AcquireLock {
        path: "/locked".into(),
        lock_id: holder.into(),
        max_holders: 2,
        ttl_secs: 60,
        holder_info: String::new(),
        now_secs: 0,
    }
}

fn learner(id: u64) -> ConfChange {
    let mut change = ConfChange::default();
    change.set_change_type(ConfChangeType::AddLearnerNode);
    change.node_id = id;
    change
}

/// Panic with where two state images part, when they do.
fn assert_same_image(found: &[u8], expected: &[u8], what: &str) {
    if found == expected {
        return;
    }
    let at = found
        .iter()
        .zip(expected)
        .position(|(found, expected)| found != expected)
        .unwrap_or(found.len().min(expected.len()));
    let around = |image: &[u8]| {
        let window = &image[at.saturating_sub(48)..image.len().min(at + 48)];
        String::from_utf8_lossy(window).into_owned()
    };
    panic!(
        "{what}: images of {} and {} bytes part at byte {at}: {:?} and {:?}",
        found.len(),
        expected.len(),
        around(found),
        around(expected)
    );
}

/// What a node that never stops holds after each entry of `history`.
struct Reference {
    /// The state machine's image after each entry, applied one at a time.
    states: BTreeMap<u64, Vec<u8>>,
    /// Index of the membership entry, when the history has one.
    membership: Option<u64>,
}

impl Reference {
    fn of(history: &BTreeMap<u64, Entry>) -> Self {
        let directory = TempDir::new().unwrap();
        let store = RedbStore::open(directory.path().join("sm")).unwrap();
        let mut state = FullStateMachine::new(&store).unwrap();
        let mut states = BTreeMap::from([(0, state.ordered_image().unwrap())]);
        let mut membership = None;
        for (index, entry) in history {
            assert_eq!(*index, states.len() as u64, "the history has every entry");
            match Committed::decode(entry).unwrap() {
                Committed::Empty => {
                    state.apply(*index, &Command::Noop).unwrap();
                }
                Committed::Command(command) => {
                    state.apply(*index, &command).unwrap();
                }
                Committed::Membership(change) => {
                    state
                        .apply_membership(*index, &transition_effects(&change))
                        .unwrap();
                    assert_eq!(membership.replace(*index), None);
                }
            }
            states.insert(*index, state.ordered_image().unwrap());
        }
        Self { states, membership }
    }

    /// Open the node directory at `directory` as a restart does. The
    /// directory holds a commit index that covers what it holds applied, a
    /// store that has reached the entry before its log's first, and the
    /// learner once its entry is applied. The node has applied
    /// everything it holds committed, and its state and its learners are the
    /// ones of that index. Returns the node, and how many committed entries
    /// the directory held unapplied.
    async fn restart(
        &self,
        directory: &Path,
        config: &RaftConfig,
        learner: u64,
    ) -> (ZoneConsensus<FullStateMachine>, Driver, u64) {
        let (_, storage, store) = Disk::open(directory);
        let state = FullStateMachine::new(&store).unwrap();
        let stored = state.last_applied_index();
        let found = storage.initial_state_impl().unwrap();
        assert!(
            stored <= found.hard_state.commit,
            "the directory holds applied {stored} above its commit {}",
            found.hard_state.commit
        );
        let first = storage.first_index_impl().unwrap();
        assert!(
            stored + 1 >= first,
            "the directory holds applied {stored} behind its log's first entry {first}"
        );
        if self.membership.is_some_and(|at| stored >= at) {
            assert_eq!(found.conf_state.learners, [learner], "stored at {stored}");
        }
        let (handle, driver) = ZoneConsensus::new(config.clone(), storage, state, None).unwrap();
        let commit = driver.raw_node.raft.raft_log.committed;
        {
            let state = driver.state_machine.read().await;
            assert_eq!(state.last_applied_index(), commit);
            assert_same_image(
                &state.ordered_image().unwrap(),
                &self.states[&commit],
                &format!("the restart at {commit}"),
            );
        }
        let learners = driver.raw_node.store().conf_state().unwrap().learners;
        let expected = if self.membership.is_some_and(|at| commit >= at) {
            vec![learner]
        } else {
            Vec::new()
        };
        assert_eq!(learners, expected, "learners at {commit}");
        (handle, driver, commit - stored)
    }
}

/// Open every image recorded for `member`, whose voters stayed the same
/// meanwhile, as a restart does. Each directory holds a commit index that
/// covers what it holds applied. Each restart has applied everything its
/// directory held committed, keeps the member's voters and, when the
/// directory held the member's last entry committed, holds the member's
/// state. Returns how many committed entries each directory held unapplied.
async fn restart_each_image(images: &Path, member: &Member) -> Vec<u64> {
    let config = member.driver.config().clone();
    let voters = |driver: &Driver| driver.raw_node.store().conf_state().unwrap().voters;
    let (last, expected) = {
        let state = member.driver.state_machine.read().await;
        (state.last_applied_index(), state.ordered_image().unwrap())
    };
    assert_eq!(last, member.handle.last_index());
    let mut unapplied = Vec::new();
    for image in 1..=member.disk.images() {
        let (_, storage, store) = Disk::open(&images.join(image.to_string()));
        let state = FullStateMachine::new(&store).unwrap();
        let stored = state.last_applied_index();
        let found = storage.initial_state_impl().unwrap().hard_state.commit;
        assert!(
            stored <= found,
            "image {image}: applied {stored} above commit {found}"
        );
        let (_handle, driver) = ZoneConsensus::new(config.clone(), storage, state, None).unwrap();
        let commit = driver.raw_node.raft.raft_log.committed;
        unapplied.push(commit - stored);
        assert_eq!(voters(&driver), voters(&member.driver), "image {image}");
        let state = driver.state_machine.read().await;
        assert_eq!(state.last_applied_index(), commit, "image {image}");
        if commit == last {
            assert_same_image(
                &state.ordered_image().unwrap(),
                &expected,
                &format!("image {image}"),
            );
        }
    }
    unapplied
}

/// A sole voter leads again and commits one more command.
async fn leads_again(handle: &ZoneConsensus<FullStateMachine>, driver: &mut Driver) {
    campaign(handle, driver);
    let mut request = Box::pin(handle.propose(write("/after-restart")));
    assert!(poll(&mut request).is_pending());
    for _ in 0..8 {
        driver.process_messages();
        driver.advance().await.unwrap();
    }
    assert!(matches!(poll(&mut request), Poll::Ready(Ok(_))));
}

#[tokio::test]
async fn a_sole_voter_cut_after_any_flush_restarts_into_the_state_of_its_commit() {
    let images = TempDir::new().unwrap();
    let mut leader = Member::sole_leader().await;
    leader.disk.record_images(images.path());
    let handle = leader.handle.clone();
    let queue = |command: Command| {
        let mut request = Box::pin(handle.propose(command));
        assert!(poll(&mut request).is_pending());
        request
    };

    // Commands alone.
    let mut requests: Vec<_> = (0..3)
        .map(|n| queue(write(&format!("/plain-{n}"))))
        .collect();
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (2, 1, 3));

    // A round that ends on a lock command. The command before each lock
    // commits before the lock applies.
    requests.push(queue(write("/before-the-locks")));
    requests.push(queue(lock("first")));
    requests.push(queue(write("/between-the-locks")));
    requests.push(queue(lock("second")));
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (2, 2, 4));

    // A round that compacts.
    leader.driver.set_snapshot_threshold(4);
    let first = leader.driver.raw_node.store().first_index_impl().unwrap();
    requests.push(queue(write("/compacting")));
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (3, 1, 1));
    assert!(leader.driver.raw_node.store().first_index_impl().unwrap() > first);

    // A round that compacts at a lock command: the store takes the index of
    // the cut, then the log is cut.
    leader.driver.set_snapshot_threshold(1);
    let first = leader.driver.raw_node.store().first_index_impl().unwrap();
    requests.push(queue(lock("third")));
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (3, 1, 1));
    assert!(leader.driver.raw_node.store().first_index_impl().unwrap() > first);
    leader.driver.set_snapshot_threshold(0);

    // A membership entry between two commands: the light ready's hard
    // state, the run before the entry, the entry's configuration state, its
    // effects, and the run after it.
    requests.push(queue(write("/before-membership")));
    leader.take_messages();
    leader
        .driver
        .raw_node
        .propose_conf_change(vec![], learner(2))
        .unwrap();
    requests.push(queue(write("/after-membership")));
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (3, 3, 3));

    requests.push(queue(write("/last")));
    leader.round().await;
    for request in &mut requests {
        assert!(matches!(poll(request), Poll::Ready(Ok(_))));
    }

    let reference = Reference::of(&leader.history);
    let config = leader.driver.config().clone();
    {
        let state = leader.driver.state_machine.read().await;
        let applied = state.last_applied_index();
        assert_eq!(applied, *reference.states.keys().last().unwrap());
        assert_same_image(
            &state.ordered_image().unwrap(),
            &reference.states[&applied],
            "the member that never stopped",
        );
    }
    // Every flush of the rounds above is a cut.
    assert_eq!(leader.disk.images(), 24);
    let mut unapplied = Vec::new();
    for image in 1..=leader.disk.images() {
        let directory = images.path().join(image.to_string());
        let (handle, mut driver, pending) = reference.restart(&directory, &config, 2).await;
        unapplied.push(pending);
        leads_again(&handle, &mut driver).await;
    }
    // Cuts fall before an apply, between the runs of one, and after it.
    for pending in [0, 1, 2, 3, 4] {
        assert!(unapplied.contains(&pending), "{unapplied:?}");
    }
}

/// A log's first compaction, at a lock command: there is no earlier
/// snapshot to recover the store from. After each flush of these rounds the
/// store has reached the entry before the log's first, and a restart holds
/// the state of its commit.
#[tokio::test]
async fn a_cut_at_a_lock_command_never_leaves_the_store_behind_the_log_s_first_entry() {
    let images = TempDir::new().unwrap();
    let mut leader = Member::sole_leader().await;
    leader.driver.set_snapshot_threshold(4);
    leader.disk.record_images(images.path());
    let handle = leader.handle.clone();
    let mut cut = None;
    for n in 0..12 {
        let first = leader.driver.raw_node.store().first_index_impl().unwrap();
        let mut request = Box::pin(handle.propose(lock(&format!("holder-{n}"))));
        assert!(poll(&mut request).is_pending());
        let (cost, _) = leader.round().await;
        assert!(matches!(poll(&mut request), Poll::Ready(Ok(_))));
        if leader.driver.raw_node.store().first_index_impl().unwrap() > first {
            cut = Some((cost.log, cost.state));
            break;
        }
    }
    assert_eq!(cut, Some((3, 1)));
    for image in 1..=leader.disk.images() {
        let (_, storage, store) = Disk::open(&images.path().join(image.to_string()));
        let stored = FullStateMachine::new(&store).unwrap().last_applied_index();
        let first = storage.first_index_impl().unwrap();
        assert!(
            stored + 1 >= first,
            "image {image}: applied {stored} behind the log's first entry {first}"
        );
    }
    restart_each_image(images.path(), &leader).await;
}

/// A state store that cannot take the index of a cut ends the driver, as it
/// does when it cannot take a command. The log keeps its entries, and a
/// restart holds the state of its commit.
#[tokio::test]
async fn a_store_that_refuses_the_index_of_a_cut_ends_the_driver_with_its_log_whole() {
    const THRESHOLD: u64 = 4;
    // The index the round applies and cuts at, from the run nothing refuses.
    let mut cut = None;
    for refused in [false, true] {
        let mut leader = Member::sole_leader().await;
        leader.driver.set_snapshot_threshold(THRESHOLD);
        let handle = leader.handle.clone();
        let first = leader.driver.raw_node.store().first_index_impl().unwrap();
        // Lock rounds up to the one whose lock reaches the threshold.
        while handle.applied_index() + 1 < THRESHOLD {
            let mut request = Box::pin(handle.propose(lock("holder")));
            assert!(poll(&mut request).is_pending());
            let (cost, _) = leader.round().await;
            assert!(matches!(poll(&mut request), Poll::Ready(Ok(_))));
            assert_eq!((cost.log, cost.state, cost.applied), (2, 0, 1));
        }
        let mut request = Box::pin(handle.propose(lock("holder")));
        assert!(poll(&mut request).is_pending());
        if !refused {
            let (cost, _) = leader.round().await;
            assert_eq!((cost.log, cost.state, cost.applied), (3, 1, 1));
            assert!(leader.driver.raw_node.store().first_index_impl().unwrap() > first);
            cut = Some(handle.applied_index());
            continue;
        }
        // The entry and its commit go to the log; the third flush is the
        // state store's.
        leader.take_messages();
        leader.disk.fail_flush(3);
        let reference = Reference::of(&leader.history);
        let config = leader.driver.config().clone();
        let Member {
            handle: node,
            mut driver,
            directory,
            ..
        } = leader;
        let round = tokio::spawn(async move { driver.advance().await.map(drop) }).await;
        assert!(round
            .expect_err("the round ends in the store's failure")
            .is_panic());
        drop(request);
        drop((handle, node));

        {
            let (_, storage, _) = Disk::open(directory.path());
            assert_eq!(storage.first_index_impl().unwrap(), first);
        }
        // The history adds no learner.
        let (_handle, driver, _) = reference.restart(directory.path(), &config, 0).await;
        assert_eq!(Some(driver.raw_node.raft.raft_log.committed), cut);
    }
}

#[tokio::test]
async fn a_follower_cut_after_any_flush_restarts_into_the_state_of_its_commit() {
    let images = TempDir::new().unwrap();
    let mut zone = Zone::elected().await;
    zone.members[2].disk.record_images(images.path());
    let leader = zone.members[0].handle.clone();
    let queue = |command: Command| {
        let mut request = Box::pin(leader.propose(command));
        assert!(poll(&mut request).is_pending());
        request
    };
    let mut follower = Vec::new();

    // Replication with every member answering: the follower appends, then
    // applies what the leader tells it is committed. A membership entry
    // sits between two commands.
    let mut requests = vec![queue(write("/before-membership"))];
    zone.members[0].take_messages();
    zone.members[0]
        .driver
        .raw_node
        .propose_conf_change(vec![], learner(4))
        .unwrap();
    requests.push(queue(write("/after-membership")));
    for _ in 0..8 {
        follower.push(zone.round(|msg| msg.to <= 3).await[2]);
    }
    assert!(
        follower.contains(&Cost {
            log: 2,
            state: 3,
            appended: 0,
            applied: 3,
        }),
        "{follower:?}"
    );

    // Catching up on what it missed, the follower appends and applies in
    // one round; the last entry is a lock command.
    requests.push(queue(write("/missed")));
    requests.push(queue(lock("holder")));
    for _ in 0..6 {
        follower.push(zone.round(|msg| msg.to < 3 && msg.from != 3).await[2]);
    }
    zone.members[0].driver.raw_node.raft.ping();
    for _ in 0..8 {
        follower.push(zone.round(|msg| msg.to <= 3).await[2]);
    }
    assert!(
        follower.contains(&Cost {
            log: 1,
            state: 1,
            appended: 2,
            applied: 2,
        }),
        "{follower:?}"
    );
    for request in &mut requests {
        assert!(matches!(poll(request), Poll::Ready(Ok(_))));
    }

    let member = &zone.members[2];
    let reference = Reference::of(&member.history);
    let config = member.driver.config().clone();
    let flushes: usize = follower.iter().map(|cost| cost.log + cost.state).sum();
    assert_eq!(member.disk.images(), flushes);
    let mut unapplied = Vec::new();
    for image in 1..=member.disk.images() {
        let directory = images.path().join(image.to_string());
        let (_handle, mut driver, pending) = reference.restart(&directory, &config, 4).await;
        unapplied.push(pending);
        for _ in 0..3 {
            driver.process_messages();
            driver.advance().await.unwrap();
        }
    }
    for pending in [0, 1, 2, 3] {
        assert!(unapplied.contains(&pending), "{unapplied:?}");
    }
}

#[tokio::test]
async fn a_membership_entry_raft_rs_refuses_applies_as_an_empty_command() {
    let images = TempDir::new().unwrap();
    let mut leader = Member::sole_leader().await;
    leader.disk.record_images(images.path());
    let handle = leader.handle.clone();
    let queue = |command: Command| {
        let mut request = Box::pin(handle.propose(command));
        assert!(poll(&mut request).is_pending());
        request
    };
    let mut requests = vec![queue(write("/before-the-refused-entry"))];
    leader.take_messages();
    // raft-rs appends the removal of the only voter and refuses it when the
    // entry applies.
    let mut removal = ConfChange::default();
    removal.set_change_type(ConfChangeType::RemoveNode);
    removal.node_id = 1;
    leader
        .driver
        .raw_node
        .propose_conf_change(vec![], removal)
        .unwrap();
    requests.push(queue(write("/after-the-refused-entry")));
    // The run before the entry, then the entry with the command after it.
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (2, 2, 3));
    for request in &mut requests {
        assert!(matches!(poll(request), Poll::Ready(Ok(_))));
    }
    let voters = leader.driver.raw_node.store().conf_state().unwrap().voters;
    assert_eq!(voters, [1]);

    // Every flush of the round is a cut: a restart replays the entries the
    // directory holds committed into the state of the member that never
    // stopped.
    assert_eq!(leader.disk.images(), 4);
    assert_eq!(
        restart_each_image(images.path(), &leader).await,
        [0, 3, 2, 0]
    );
}

#[tokio::test]
async fn a_cut_between_the_runs_of_a_round_restarts_into_the_state_of_its_commit() {
    let images = TempDir::new().unwrap();
    let mut leader = Member::sole_leader().await;
    leader.disk.record_images(images.path());
    let handle = leader.handle.clone();
    // Two commands of more than half the run budget each: a run apiece.
    let mut requests: Vec<_> = (0..2u8)
        .map(|n| {
            Box::pin(handle.propose(Command::SetMetadata {
                key: format!("/large-{n}"),
                value: vec![n; RUN_BYTES / 2 + 1],
            }))
        })
        .collect();
    for request in &mut requests {
        assert!(poll(request).is_pending());
    }
    let (cost, _) = leader.round().await;
    assert_eq!((cost.log, cost.state, cost.applied), (2, 2, 2));
    for request in &mut requests {
        assert!(matches!(poll(request), Poll::Ready(Ok(_))));
    }

    // The entries, the commit, then each run.
    assert_eq!(
        restart_each_image(images.path(), &leader).await,
        [0, 2, 1, 0]
    );
}

#[tokio::test]
async fn an_entry_that_does_not_decode_stops_the_round_after_the_run_before_it() {
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    let mut before = Box::pin(handle.propose(write("/before-the-unreadable-entry")));
    assert!(poll(&mut before).is_pending());
    leader.take_messages();
    leader
        .driver
        .raw_node
        .propose(vec![], Command::frame_log_data(0, &[0xff; 8]))
        .unwrap();
    let mut after = Box::pin(handle.propose(write("/after-the-unreadable-entry")));
    assert!(poll(&mut after).is_pending());
    leader.take_messages();
    let applied = handle.applied_index();

    assert!(leader.driver.advance().await.is_err());
    assert!(
        leader.driver.advance().await.is_err(),
        "the driver is closed"
    );
    // The command before the entry is applied and answered. The one after
    // it is neither.
    assert!(matches!(poll(&mut before), Poll::Ready(Ok(_))));
    assert!(!matches!(poll(&mut after), Poll::Ready(Ok(_))));
    let state = leader.driver.state_machine.read().await;
    assert_eq!(state.last_applied_index(), applied + 1);
}

/// The round of [`a_flush_that_fails_stops_the_round`]: a membership entry
/// between commands, in a log long enough to compact.
const FLUSHES: [&str; 7] = [
    "entries and hard state",
    "the light ready's hard state",
    "the run before the membership entry",
    "the configuration state",
    "the membership entry's effects",
    "the run after the membership entry",
    "compaction",
];

#[tokio::test]
async fn a_flush_that_fails_stops_the_round() {
    for failing in 0..=FLUSHES.len() {
        let mut leader = Member::sole_leader().await;
        leader.driver.set_snapshot_threshold(4);
        let handle = leader.handle.clone();
        let queue = |command: Command| {
            let mut request = Box::pin(handle.propose(command));
            assert!(poll(&mut request).is_pending());
            request
        };
        let mut requests = vec![queue(write("/before-membership"))];
        leader.take_messages();
        leader
            .driver
            .raw_node
            .propose_conf_change(vec![], learner(2))
            .unwrap();
        requests.push(queue(write("/after-membership")));
        requests.push(queue(write("/last")));
        leader.take_messages();
        let reference = Reference::of(&leader.history);
        let config = leader.driver.config().clone();

        // Without a failure the round flushes once for each name above.
        if failing == 0 {
            let (cost, _) = leader.round().await;
            assert_eq!((cost.log, cost.state, cost.applied), (4, 3, 4));
            continue;
        }
        let name = FLUSHES[failing - 1];
        leader.disk.fail_flush(failing);
        let Member {
            handle: node,
            mut driver,
            directory,
            ..
        } = leader;
        let round = tokio::spawn(async move {
            let outcome = driver.advance().await.map(drop);
            let closed = driver.advance().await.is_err();
            (outcome, closed)
        })
        .await;
        match name {
            // A log write the round depends on fails the round and closes
            // the driver.
            "entries and hard state"
            | "the light ready's hard state"
            | "the configuration state" => {
                let (outcome, closed) = round.unwrap();
                let error = outcome.expect_err(name).to_string();
                assert!(error.contains("injected flush failure"), "{name}: {error}");
                assert!(closed, "{name}");
            }
            // The log stays as it is when its compaction fails.
            "compaction" => {
                let (outcome, _) = round.unwrap();
                outcome.expect(name);
            }
            // A state machine that cannot commit an apply panics, which
            // ends the driver's task.
            _ => assert!(round.expect_err(name).is_panic(), "{name}"),
        }
        // A proposer has its answer once the run of its command committed.
        let answered = requests
            .iter_mut()
            .map(|request| matches!(poll(request), Poll::Ready(Ok(_))))
            .filter(|answered| *answered)
            .count();
        assert_eq!(answered, [0, 0, 0, 1, 1, 1, 3][failing - 1], "{name}");
        drop(requests);
        drop((handle, node));

        let (handle, mut driver, _) = reference.restart(directory.path(), &config, 2).await;
        leads_again(&handle, &mut driver).await;
    }
}
