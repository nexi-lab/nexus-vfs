//! Flushes one round asks of each store, counted where redb reaches the file.

use super::super::committed::RUN_BYTES;
use super::super::test_cluster::{poll, write, Cost, Disk, Member, Zone, IDLE};
use super::super::ZoneConsensus;
use crate::raft::state_machine::{FullStateMachine, StateMachine};
use crate::raft::{Command, LogWrite};
use raft::eraftpb::{ConfChange, ConfChangeType, ConfState};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use tempfile::TempDir;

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
async fn a_sole_voter_membership_round_costs_four_flushes() {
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
    // The entry and the hard state, the commit raft-rs shows once they are
    // durable, the configuration state; then the entry's effects.
    assert_eq!(
        cost,
        Cost {
            log: 3,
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
async fn stored_commands_commit_before_a_lock_command_that_follows_them() {
    let acquire = |holder: &str| Command::AcquireLock {
        path: "/locked".into(),
        lock_id: holder.into(),
        max_holders: 4,
        ttl_secs: 60,
        holder_info: String::new(),
        now_secs: 0,
    };
    // (commands of one round, state flushes)
    let rounds = [
        (vec![acquire("first"), write("/a"), write("/b")], 1),
        (vec![write("/c"), write("/d"), acquire("second")], 1),
        (vec![write("/e"), acquire("third"), write("/f")], 2),
    ];
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    for (commands, state) in rounds {
        let applied = commands.len();
        let mut requests: Vec<_> = commands
            .into_iter()
            .map(|command| Box::pin(handle.propose(command)))
            .collect();
        for request in &mut requests {
            assert!(poll(request).is_pending());
        }
        let (cost, _) = leader.round().await;
        assert_eq!(
            cost,
            Cost {
                log: 2,
                state,
                appended: applied as u64,
                applied,
            }
        );
        for request in &mut requests {
            assert!(matches!(poll(request), Poll::Ready(Ok(_))));
        }
    }
}

#[tokio::test]
async fn observers_hear_of_a_command_once_it_is_durable_and_before_it_shows_as_applied() {
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    // (command, applied index, state flushes) at each notification.
    let heard = Arc::new(Mutex::new(Vec::new()));
    let _subscription = {
        let (node, disk, heard) = (handle.clone(), leader.disk.clone(), Arc::clone(&heard));
        handle
            .subscribe_apply_observer(move |entry| {
                heard
                    .lock()
                    .unwrap()
                    .push((entry.index, node.applied_index(), disk.flushes().1));
            })
            .unwrap()
    };
    let first = handle.last_index() + 1;
    let flushed = leader.disk.flushes().1;
    let commands = [
        write("/before-the-lock"),
        Command::AcquireLock {
            path: "/locked".into(),
            lock_id: "holder".into(),
            max_holders: 1,
            ttl_secs: 60,
            holder_info: String::new(),
            now_secs: 0,
        },
        write("/after-the-lock"),
        write("/last"),
    ];
    let mut requests: Vec<_> = commands
        .into_iter()
        .map(|command| Box::pin(handle.propose(command)))
        .collect();
    for request in &mut requests {
        assert!(poll(request).is_pending());
    }
    let (cost, _) = leader.round().await;
    assert_eq!((cost.state, cost.applied), (2, 4));
    // Each command is heard of after the flush of its transaction and while
    // the applied index is still the one before that transaction: the lock
    // and the transaction after it have yet to apply when the command before
    // the lock is heard of.
    assert_eq!(
        *heard.lock().unwrap(),
        [
            (first, first - 1, flushed + 1),
            (first + 2, first + 1, flushed + 2),
            (first + 3, first + 1, flushed + 2),
        ]
    );
    assert_eq!(handle.applied_index(), first + 3);
}

#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test]
async fn a_command_the_driver_reads_back_ends_its_run() {
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    let mut requests = vec![Box::pin(handle.propose(write("before-the-format")))];
    assert!(poll(&mut requests[0]).is_pending());
    leader.take_messages();
    let enable = bincode::serialize(&Command::EnableFileFormat).unwrap();
    leader
        .driver
        .raw_node
        .propose(vec![], Command::frame_log_data(0, &enable))
        .unwrap();
    requests.push(Box::pin(handle.propose(write("after-the-format"))));
    assert!(poll(&mut requests[1]).is_pending());
    let active = |leader: &Member| {
        leader
            .driver
            .file_format_active
            .load(std::sync::atomic::Ordering::Acquire)
    };
    assert!(!active(&leader));
    // The command with the one before it, then the one after it.
    let (cost, _) = leader.round().await;
    assert_eq!((cost.state, cost.applied), (2, 3));
    assert!(active(&leader));
    for request in &mut requests {
        assert!(matches!(poll(request), Poll::Ready(Ok(_))));
    }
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
async fn a_round_past_the_run_budget_costs_one_state_flush_per_run() {
    const COMMANDS: usize = 10;
    let mut leader = Member::sole_leader().await;
    let handle = leader.handle.clone();
    let mut writes: Vec<_> = (0..COMMANDS)
        .map(|n| {
            Box::pin(handle.propose(Command::SetMetadata {
                key: format!("/large-{n}"),
                value: vec![n as u8; RUN_BYTES / 4],
            }))
        })
        .collect();
    for write in &mut writes {
        assert!(poll(write).is_pending());
    }
    let (cost, _) = leader.round().await;

    // An entry joins the run it fits in; the next run starts with the entry
    // that would take the run past the budget.
    let mut runs = 0;
    let mut held = 0;
    let appended = leader.history.len() - COMMANDS;
    for entry in leader.history.values().skip(appended) {
        if held == 0 || held + entry.data.len() > RUN_BYTES {
            runs += 1;
            held = 0;
        }
        held += entry.data.len();
    }
    assert_eq!(runs, 4);
    assert_eq!(
        cost,
        Cost {
            log: 2,
            state: runs,
            appended: COMMANDS as u64,
            applied: COMMANDS,
        }
    );
    for write in &mut writes {
        assert!(matches!(poll(write), Poll::Ready(Ok(_))));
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

/// A lock command applies without a state flush. The round that cuts the log
/// at one stores the index of the cut, and the store holds it after a stop.
#[tokio::test]
async fn compaction_at_a_lock_command_adds_one_flush_to_each_store() {
    let mut leader = Member::sole_leader().await;
    leader.driver.set_snapshot_threshold(4);
    let handle = leader.handle.clone();
    let mut cut = None;
    for n in 0..12 {
        let first = leader.driver.raw_node.store().first_index_impl().unwrap();
        let mut lock = Box::pin(handle.propose(Command::AcquireLock {
            path: format!("/locked-{n}"),
            lock_id: "holder".into(),
            max_holders: 1,
            ttl_secs: 60,
            holder_info: String::new(),
            now_secs: 0,
        }));
        assert!(poll(&mut lock).is_pending());
        let (cost, _) = leader.round().await;
        if leader.driver.raw_node.store().first_index_impl().unwrap() > first {
            assert_eq!((cost.log, cost.state), (3, 1));
            cut = Some(handle.applied_index());
            break;
        }
        assert_eq!((cost.log, cost.state), (2, 0));
    }
    let cut = cut.expect("twelve lock commands reach a threshold of four");
    drop(handle);
    let Member {
        handle,
        driver,
        directory,
        ..
    } = leader;
    drop((handle, driver));
    let (_, storage, store) = Disk::open(directory.path());
    assert_eq!(storage.first_index_impl().unwrap(), cut + 1);
    let state = FullStateMachine::new(&store).unwrap();
    assert_eq!(state.last_applied_index(), cut);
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
