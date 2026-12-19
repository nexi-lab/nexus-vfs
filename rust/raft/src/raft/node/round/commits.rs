//! Flushes one round asks of each store, counted where redb reaches the file.

use super::super::test_cluster::{campaign, counted_node, poll, Disk, Driver};
use super::super::{RaftMsg, ZoneConsensus};
use crate::raft::state_machine::{FullStateMachine, StateMachine};
use crate::raft::{Command, LogWrite};
use raft::eraftpb::{ConfChange, ConfChangeType, ConfState, Message};
use std::task::Poll;
use tempfile::TempDir;

/// What one round cost a member and did for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cost {
    /// Flushes of the log store.
    log: usize,
    /// Flushes of the state-machine store.
    state: usize,
    /// Entries the round added to the log.
    appended: u64,
    /// Entries the round applied.
    applied: usize,
}

const IDLE: Cost = Cost {
    log: 0,
    state: 0,
    appended: 0,
    applied: 0,
};

struct Member {
    handle: ZoneConsensus<FullStateMachine>,
    driver: Driver,
    disk: Disk,
    _directory: TempDir,
}

impl Member {
    fn new(id: u64, voters: &[u64]) -> Self {
        let directory = TempDir::new().unwrap();
        let (handle, driver, disk) = counted_node(id, voters, directory.path());
        Self {
            handle,
            driver,
            disk,
            _directory: directory,
        }
    }

    /// A member that is its own quorum, elected and with nothing left to do.
    async fn sole_leader() -> Self {
        let mut member = Self::new(1, &[1]);
        campaign(&member.handle, &mut member.driver);
        for _ in 0..8 {
            member.round().await;
        }
        assert!(member.handle.is_leader());
        assert_eq!(member.round().await.0, IDLE);
        member
    }

    async fn round(&mut self) -> (Cost, Vec<Message>) {
        self.driver.process_messages();
        let flushed = self.disk.flushes();
        let last = self.handle.last_index();
        let messages = self.driver.advance().await.unwrap();
        let now = self.disk.flushes();
        let cost = Cost {
            log: now.0 - flushed.0,
            state: now.1 - flushed.1,
            appended: self.handle.last_index() - last,
            applied: self.driver.round().applied,
        };
        (cost, messages)
    }
}

struct Zone {
    members: Vec<Member>,
}

impl Zone {
    /// Three voters, the first of them elected, with nothing left to do.
    async fn elected() -> Self {
        let mut zone = Self {
            members: (1..=3).map(|id| Member::new(id, &[1, 2, 3])).collect(),
        };
        let leader = &mut zone.members[0];
        campaign(&leader.handle, &mut leader.driver);
        for _ in 0..12 {
            zone.round(|_| true).await;
        }
        assert!(zone.members[0].handle.is_leader());
        assert_eq!(zone.round(|_| true).await, [IDLE; 3]);
        zone
    }

    /// One round of every member, then the delivery of what they sent.
    async fn round(&mut self, mut deliver: impl FnMut(&Message) -> bool) -> Vec<Cost> {
        let mut costs = Vec::new();
        let mut outgoing = Vec::new();
        for member in &mut self.members {
            let (cost, messages) = member.round().await;
            costs.push(cost);
            outgoing.extend(messages);
        }
        for msg in outgoing {
            if deliver(&msg) {
                self.members[msg.to as usize - 1]
                    .handle
                    .msg_tx
                    .try_send(RaftMsg::Step { msg })
                    .unwrap();
            }
        }
        costs
    }
}

fn write(key: &str) -> Command {
    Command::SetMetadata {
        key: key.into(),
        value: key.as_bytes().to_vec(),
    }
}

#[tokio::test]
async fn one_commit_is_one_flush() {
    let directory = TempDir::new().unwrap();
    let (disk, storage, store) = Disk::open(directory.path());
    let mut state = FullStateMachine::new(&store).unwrap();
    let before = disk.flushes();
    storage
        .write(LogWrite::conf_state(&ConfState {
            voters: vec![1],
            ..Default::default()
        }))
        .unwrap();
    assert_eq!(disk.flushes(), (before.0 + 1, before.1));
    state.apply(1, &write("/key")).unwrap();
    assert_eq!(disk.flushes(), (before.0 + 1, before.1 + 1));
}

#[tokio::test]
async fn a_sole_voter_round_costs_three_flushes_however_many_commands_it_carries() {
    for commands in [1usize, 5, 40] {
        let mut leader = Member::sole_leader().await;
        let handle = leader.handle.clone();
        let mut writes: Vec<_> = (0..commands)
            .map(|n| Box::pin(handle.propose(write(&format!("/key-{n}")))))
            .collect();
        for write in &mut writes {
            assert!(poll(write).is_pending());
        }
        let (cost, _) = leader.round().await;
        assert_eq!(
            cost,
            Cost {
                log: 2,
                state: 1,
                appended: commands as u64,
                applied: commands,
            }
        );
        for write in &mut writes {
            assert!(matches!(poll(write), Poll::Ready(Ok(_))));
        }
        assert_eq!(leader.round().await.0, IDLE);
    }
}

#[tokio::test]
async fn a_sole_voter_membership_round_costs_three_flushes() {
    let mut leader = Member::sole_leader().await;
    let mut learner = ConfChange::default();
    learner.set_change_type(ConfChangeType::AddLearnerNode);
    learner.node_id = 2;
    leader
        .driver
        .raw_node
        .propose_conf_change(vec![], learner)
        .unwrap();
    let (cost, _) = leader.round().await;
    assert_eq!(
        cost,
        Cost {
            log: 2,
            state: 1,
            appended: 1,
            applied: 1,
        }
    );
    let membership = leader.driver.raw_node.store().conf_state().unwrap();
    assert_eq!(membership.learners, [2]);
}

#[tokio::test]
async fn a_round_of_lock_commands_leaves_the_state_store_alone() {
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    let mut locks: Vec<_> = ["first", "second"]
        .into_iter()
        .map(|holder| {
            Box::pin(handle.propose(Command::AcquireLock {
                path: "/locked".into(),
                lock_id: holder.into(),
                max_holders: 2,
                ttl_secs: 60,
                holder_info: String::new(),
                now_secs: 0,
            }))
        })
        .collect();
    for lock in &mut locks {
        assert!(poll(lock).is_pending());
    }
    let (cost, _) = leader.round().await;
    assert_eq!(
        cost,
        Cost {
            log: 2,
            state: 0,
            appended: 2,
            applied: 2,
        }
    );
}

#[tokio::test]
async fn a_heartbeat_round_flushes_nothing() {
    let mut zone = Zone::elected().await;
    zone.members[0].driver.raw_node.raft.ping();
    for _ in 0..4 {
        assert_eq!(zone.round(|_| true).await, [IDLE; 3]);
    }
}

#[tokio::test]
async fn a_follower_catching_up_costs_one_flush_per_store_however_far_behind() {
    for behind in [1usize, 4, 16] {
        let mut zone = Zone::elected().await;
        let leader = zone.members[0].handle.clone();
        let mut writes: Vec<_> = (0..behind)
            .map(|n| Box::pin(leader.propose(write(&format!("/key-{n}")))))
            .collect();
        for write in &mut writes {
            assert!(poll(write).is_pending());
        }
        for _ in 0..6 {
            zone.round(|msg| msg.to != 3 && msg.from != 3).await;
        }
        for write in &mut writes {
            assert!(matches!(poll(write), Poll::Ready(Ok(_))));
        }

        // Hearing from the follower again, the leader sends what it missed.
        zone.members[0].driver.raw_node.raft.ping();
        let mut catching_up = Vec::new();
        for _ in 0..8 {
            let cost = zone.round(|_| true).await[2];
            if cost != IDLE {
                catching_up.push(cost);
            }
        }
        assert_eq!(
            catching_up,
            [Cost {
                log: 1,
                state: 1,
                appended: behind as u64,
                applied: behind,
            }],
            "{behind} entries behind"
        );
    }
}

#[tokio::test]
async fn a_round_that_appends_and_applies_costs_one_flush_per_store() {
    let mut zone = Zone::elected().await;
    let leader = zone.members[0].handle.clone();
    let mut writes = Vec::new();
    let mut rounds = Vec::new();
    for n in 0..6 {
        let mut write = Box::pin(leader.propose(write(&format!("/key-{n}"))));
        assert!(poll(&mut write).is_pending());
        writes.push(write);
        rounds.push(zone.round(|_| true).await);
    }
    for _ in 0..6 {
        rounds.push(zone.round(|_| true).await);
    }
    for write in &mut writes {
        assert!(matches!(poll(write), Poll::Ready(Ok(_))));
    }
    for member in 0..3 {
        let costs: Vec<Cost> = rounds.iter().map(|round| round[member]).collect();
        assert!(
            costs
                .iter()
                .any(|cost| cost.appended > 0 && cost.applied > 0),
            "member {member} never appended and applied in one round: {costs:?}"
        );
        assert!(
            costs.iter().all(|cost| cost.log <= 1 && cost.state <= 1),
            "member {member}: {costs:?}"
        );
    }
}

#[tokio::test]
async fn applying_what_a_quorum_acknowledged_costs_one_flush_per_store() {
    let mut zone = Zone::elected().await;
    let leader = zone.members[0].handle.clone();
    let mut writes: Vec<_> = (0..8)
        .map(|n| Box::pin(leader.propose(write(&format!("/key-{n}")))))
        .collect();
    for write in &mut writes {
        assert!(poll(write).is_pending());
    }
    let mut applying: [Vec<Cost>; 3] = Default::default();
    for _ in 0..8 {
        for (member, cost) in zone.round(|_| true).await.into_iter().enumerate() {
            if cost.applied > 0 {
                applying[member].push(cost);
            }
        }
    }
    let acknowledged = Cost {
        log: 1,
        state: 1,
        appended: 0,
        applied: 8,
    };
    for costs in applying {
        assert_eq!(costs, [acknowledged]);
    }
}

#[tokio::test]
async fn compaction_adds_one_log_flush() {
    let mut leader = Member::sole_leader().await;
    leader.driver.set_snapshot_threshold(4);
    let handle = leader.handle.clone();
    let mut compacting = None;
    for n in 0..12 {
        let first = leader.driver.raw_node.store().first_index_impl().unwrap();
        let mut write = Box::pin(handle.propose(write(&format!("/key-{n}"))));
        assert!(poll(&mut write).is_pending());
        let (cost, _) = leader.round().await;
        if leader.driver.raw_node.store().first_index_impl().unwrap() > first {
            compacting = Some((cost.log, cost.state));
            break;
        }
        assert_eq!((cost.log, cost.state), (2, 1));
    }
    assert_eq!(compacting, Some((3, 1)));
}

#[tokio::test]
async fn a_restart_applies_its_pending_entries_in_one_state_flush() {
    const PENDING: usize = 5;
    let images = TempDir::new().unwrap();
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    let mut writes: Vec<_> = (0..PENDING)
        .map(|n| Box::pin(handle.propose(write(&format!("/key-{n}")))))
        .collect();
    for write in &mut writes {
        assert!(poll(write).is_pending());
    }
    leader.disk.record_images(images.path());
    let (cost, _) = leader.round().await;
    assert_eq!(cost.applied, PENDING);
    let config = leader.driver.config().clone();

    // One image holds the round's commit index with its entries still to apply.
    for image in 1..=leader.disk.images() {
        let (disk, storage, store) = Disk::open(&images.path().join(image.to_string()));
        let state = FullStateMachine::new(&store).unwrap();
        let commit = storage.initial_state_impl().unwrap().hard_state.commit;
        if commit != state.last_applied_index() + PENDING as u64 {
            continue;
        }
        let before = disk.flushes();
        let (_reopened, driver) = ZoneConsensus::new(config, storage, state, None).unwrap();
        let after = disk.flushes();
        let applied = driver.state_machine.read().await.last_applied_index();
        assert_eq!(applied, commit);
        assert_eq!((after.0 - before.0, after.1 - before.1), (0, 1));
        return;
    }
    panic!("no image held the commit index ahead of its entries");
}
