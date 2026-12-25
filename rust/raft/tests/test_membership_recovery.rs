//! Cold startup must recover the membership and the application at the same committed cut.
#![cfg(feature = "consensus")]

use nexus_raft::{
    raft::{
        Command, FullStateMachine, LogWrite, RaftConfig, RaftStorage, StateMachine, ZoneConsensus,
    },
    storage::RedbStore,
};
use protobuf::Message;
use raft::eraftpb::{
    ConfChange, ConfChangeType, ConfChangeV2, ConfState, Entry, EntryType, HardState, Snapshot,
};
use raft_proto::new_conf_change_single;

fn normal(index: u64, command: &Command) -> Entry {
    let mut data = 0u64.to_be_bytes().to_vec();
    data.extend(bincode::serialize(command).unwrap());
    Entry {
        index,
        term: 2,
        data: data.into(),
        ..Default::default()
    }
}

fn lock(path: &str) -> Command {
    Command::AcquireLock {
        path: path.into(),
        lock_id: "holder".into(),
        max_holders: 1,
        ttl_secs: 300,
        holder_info: "original holder".into(),
        now_secs: 100,
    }
}

fn address(value: &[u8], if_absent: bool) -> Command {
    Command::PutControlState {
        namespace: contracts::constants::CONTROL_NS_MEMBER_ADDRESS.into(),
        key: "2".into(),
        value: value.to_vec(),
        if_absent,
    }
}

#[test]
fn legacy_light_ready_recovers_only_a_provable_applied_prefix() {
    let single = ConfState {
        voters: vec![1],
        learners: vec![2],
        ..Default::default()
    };
    let joint = ConfState {
        voters: vec![1],
        voters_outgoing: vec![1, 2],
        learners_next: vec![2],
        ..Default::default()
    };
    let business = Command::SetMetadata {
        key: "/acknowledged".into(),
        value: vec![7],
    };
    let entry = normal(2, &business);
    let old_term = Entry {
        term: 1,
        ..entry.clone()
    };
    let change = ConfChange {
        node_id: 2,
        change_type: ConfChangeType::AddNode,
        ..Default::default()
    };
    let membership = Entry {
        entry_type: EntryType::EntryConfChange,
        data: change.write_to_bytes().unwrap().into(),
        ..entry.clone()
    };
    for (conf, vote, suffix, allowed) in [
        (single.clone(), 1, Some(entry.clone()), true),
        (joint, 1, Some(entry.clone()), false),
        (single.clone(), 2, Some(entry), false),
        (single.clone(), 1, Some(old_term), false),
        (single.clone(), 1, Some(membership), false),
        (single, 1, None, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let log = RaftStorage::open(dir.path()).unwrap();
        let db = RedbStore::open(dir.path().join("sm")).unwrap();
        let mut app = FullStateMachine::new(&db).unwrap();
        app.apply(1, &Command::Noop).unwrap();
        let mut snap = Snapshot {
            data: app.snapshot().unwrap().into(),
            ..Default::default()
        };
        snap.mut_metadata().index = 1;
        snap.mut_metadata().term = 1;
        snap.mut_metadata().set_conf_state(conf);
        log.apply_snapshot(&snap).unwrap();
        if let Some(suffix) = suffix {
            log.write(LogWrite::entries(&[
                suffix,
                normal(3, &address(b"uncommitted:9000", false)),
            ]))
            .unwrap();
        }
        let hard = HardState {
            term: 2,
            vote,
            commit: 1,
            ..Default::default()
        };
        log.write(LogWrite::hard_state(&hard)).unwrap();
        // Even a persisted singleton cache cannot supply the outgoing quorum.
        log.write(LogWrite::conf_state(&ConfState {
            voters: vec![1],
            ..Default::default()
        }))
        .unwrap();
        app.apply(2, &business).unwrap();
        let config = RaftConfig {
            id: 1,
            skip_bootstrap: true,
            ..Default::default()
        };
        let opened = ZoneConsensus::new(config, log, app, None);
        assert_eq!(opened.is_ok(), allowed, "{:?}", opened.as_ref().err());
        drop(opened);
        let stored = RaftStorage::open(dir.path())
            .unwrap()
            .initial_state_impl()
            .unwrap();
        let expected = HardState {
            commit: if allowed { 2 } else { 1 },
            ..hard
        };
        assert_eq!(stored.hard_state, expected);
        let app = FullStateMachine::new(&db).unwrap();
        assert_eq!(app.last_applied_index(), 2);
        assert_eq!(app.get_metadata("/acknowledged").unwrap(), Some(vec![7]));
        assert!(app.member_addresses().unwrap().unwrap().is_empty());
    }
}

#[tokio::test]
async fn snapshot_rebuilds_locks_and_keeps_newer_working_data() {
    let dir = tempfile::tempdir().unwrap();
    let conf = ConfState {
        voters: vec![1, 2],
        ..Default::default()
    };
    {
        let db = RedbStore::open(dir.path().join("sm")).unwrap();
        let mut app = FullStateMachine::new(&db).unwrap();
        let donor_db = RedbStore::open_temporary().unwrap();
        let mut donor = FullStateMachine::new(&donor_db).unwrap();
        donor.apply(1, &lock("/before")).unwrap();
        donor
            .apply_membership(2, &[address(b"from-snapshot:9000", false)])
            .unwrap();
        // The old local replay consumed the same configuration entry as a no-op.
        app.apply(2, &Command::Noop).unwrap();
        let mut snapshot = Snapshot {
            data: donor.snapshot().unwrap().into(),
            ..Default::default()
        };
        snapshot.mut_metadata().index = 2;
        snapshot.mut_metadata().term = 2;
        snapshot.mut_metadata().set_conf_state(conf);
        let log = RaftStorage::open(dir.path()).unwrap();
        log.apply_snapshot(&snapshot).unwrap();
        let tail = [
            (3, lock("/after")),
            (
                4,
                Command::ReleaseLock {
                    path: "/before".into(),
                    lock_id: "holder".into(),
                },
            ),
            (
                5,
                Command::AcquireLock {
                    path: "/before".into(),
                    lock_id: "replacement".into(),
                    holder_info: "resumed receiver".into(),
                    max_holders: 1,
                    now_secs: 110,
                    ttl_secs: 30,
                },
            ),
            (
                6,
                Command::ExtendLock {
                    path: "/before".into(),
                    lock_id: "replacement".into(),
                    now_secs: 120,
                    new_ttl_secs: 45,
                },
            ),
            (7, Command::Noop),
        ];
        for (index, command) in tail {
            log.write(LogWrite::entries(&[normal(index, &command)]))
                .unwrap();
            app.apply(index, &command).unwrap();
        }
        // A release reached this disk but did not reach a quorum.
        let uncommitted = Command::ReleaseLock {
            path: "/before".into(),
            lock_id: "replacement".into(),
        };
        log.write(LogWrite::entries(&[normal(8, &uncommitted)]))
            .unwrap();
        log.write(LogWrite::hard_state(&HardState {
            commit: 7,
            term: 2,
            ..Default::default()
        }))
        .unwrap();
        app.apply_local(&Command::SetMetadata {
            key: "/working".into(),
            value: b"post-snapshot".to_vec(),
        })
        .unwrap();
    }
    // A subsequent quorum acknowledgement commits the release already on disk.
    for committed in [7, 8] {
        if committed == 8 {
            RaftStorage::open(dir.path())
                .unwrap()
                .write(LogWrite::hard_state(&HardState {
                    commit: committed,
                    term: 2,
                    ..Default::default()
                }))
                .unwrap();
        }
        for _ in 0..2 {
            let db = RedbStore::open(dir.path().join("sm")).unwrap();
            let state = FullStateMachine::new(&db).unwrap();
            let (node, _driver) = ZoneConsensus::new(
                RaftConfig {
                    id: 1,
                    ..Default::default()
                },
                RaftStorage::open(dir.path()).unwrap(),
                state,
                None,
            )
            .unwrap();
            node.with_state_machine(|app| {
                let recovered = app.get_lock("/before").unwrap();
                if committed == 7 {
                    let lease = recovered.expect("replacement holder survived recovery");
                    let [holder] = lease.holders.as_slice() else {
                        panic!("expected exactly one recovered receiver");
                    };
                    assert_eq!(lease.max_holders, 1);
                    assert_eq!(holder.lock_id, "replacement");
                    assert_eq!(holder.holder_info, "resumed receiver");
                    assert_eq!(holder.acquired_at, 110);
                    assert_eq!(holder.expires_at, 165);
                } else {
                    assert!(
                        recovered.is_none(),
                        "committed release must survive recovery"
                    );
                }
                assert!(app.get_lock("/after").unwrap().is_some());
                assert_eq!(
                    app.get_metadata("/working").unwrap().as_deref(),
                    Some(b"post-snapshot".as_slice())
                );
                assert_eq!(
                    app.member_addresses().unwrap().unwrap(),
                    [(2, "from-snapshot:9000".into())]
                );
                assert_eq!(app.last_applied_index(), committed);
            })
            .await;
        }
    }
}

#[tokio::test]
async fn committed_member_address_respects_subsequent_registration_and_removal() {
    for (stored, suffix, expected) in [
        (true, vec![], Some("joint:9000")),
        (false, vec![], Some("joint:9000")),
        (
            false,
            vec![address(b"conditional:9000", true)],
            Some("joint:9000"),
        ),
        (
            false,
            vec![address(b"replacement:9000", false)],
            Some("replacement:9000"),
        ),
        (
            false,
            vec![Command::DeleteControlState {
                namespace: contracts::constants::CONTROL_NS_MEMBER_ADDRESS.into(),
                key: "2".into(),
            }],
            None,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let log = RaftStorage::open(dir.path()).unwrap();
        let db = RedbStore::open(dir.path().join("sm")).unwrap();
        let mut app = FullStateMachine::new(&db).unwrap();
        let founder = ConfChange {
            node_id: 1,
            change_type: ConfChangeType::AddNode,
            ..Default::default()
        };
        let mut joint = ConfChangeV2::default();
        joint.set_transition(raft::eraftpb::ConfChangeTransition::Explicit);
        joint
            .changes
            .push(new_conf_change_single(2, ConfChangeType::AddNode));
        joint.context = b"joint:9000".to_vec().into();
        let mut entries = vec![
            Entry {
                index: 1,
                term: 1,
                entry_type: EntryType::EntryConfChange,
                data: founder.write_to_bytes().unwrap().into(),
                ..Default::default()
            },
            Entry {
                index: 2,
                term: 2,
                entry_type: EntryType::EntryConfChangeV2,
                data: joint.write_to_bytes().unwrap().into(),
                ..Default::default()
            },
        ];
        if stored {
            app.apply_membership(2, &[address(b"joint:9000", false)])
                .unwrap();
        } else {
            // Replaying the original joint entry against its result used to skip its put.
            app.apply(2, &Command::Noop).unwrap();
        }
        for (idx, cmd) in suffix.iter().enumerate() {
            let index = idx as u64 + 3;
            entries.push(normal(index, cmd));
            app.apply(index, cmd).unwrap();
        }
        let commit = entries.last().unwrap().index;
        log.write(LogWrite::entries(&entries)).unwrap();
        log.write(LogWrite::hard_state(&HardState {
            commit,
            term: 2,
            ..Default::default()
        }))
        .unwrap();
        log.write(LogWrite::conf_state(&ConfState {
            voters: vec![1, 2],
            voters_outgoing: vec![1],
            ..Default::default()
        }))
        .unwrap();
        let (node, _driver) = ZoneConsensus::new(
            RaftConfig {
                id: 1,
                ..Default::default()
            },
            log,
            app,
            None,
        )
        .unwrap();
        node.with_state_machine(|s| {
            assert_eq!(
                s.get_control_state(contracts::constants::CONTROL_NS_MEMBER_ADDRESS, "2")
                    .unwrap()
                    .as_deref(),
                expected.map(str::as_bytes)
            );
            assert_eq!(s.last_applied_index(), commit);
        })
        .await;
    }
}

#[test]
fn founding_request_checks_committed_membership_before_applying_or_bootstrapping() {
    for (requester, cached, permitted) in
        [(1, vec![9], true), (9, vec![9], false), (1, vec![], true)]
    {
        let dir = tempfile::tempdir().unwrap();
        let db = RedbStore::open(dir.path().join("sm")).unwrap();
        let log = RaftStorage::open(dir.path()).unwrap();
        let founder = ConfChange {
            node_id: 1,
            context: b"founder:9000".to_vec().into(),
            change_type: ConfChangeType::AddNode,
            ..Default::default()
        };
        let entries = [
            Entry {
                index: 1,
                term: 1,
                entry_type: EntryType::EntryConfChange,
                data: founder.write_to_bytes().unwrap().into(),
                ..Default::default()
            },
            normal(
                2,
                &Command::SetMetadata {
                    key: "/committed".into(),
                    value: vec![7],
                },
            ),
        ];
        log.write(LogWrite::entries(&entries)).unwrap();
        log.write(LogWrite::hard_state(&HardState {
            term: 2,
            commit: 2,
            ..Default::default()
        }))
        .unwrap();
        log.write(LogWrite::conf_state(&ConfState {
            voters: cached.clone(),
            ..Default::default()
        }))
        .unwrap();
        let opened = ZoneConsensus::new(
            RaftConfig {
                id: requester,
                ..Default::default()
            },
            log,
            FullStateMachine::new(&db).unwrap(),
            None,
        );
        if permitted {
            let (node, _driver) = opened.unwrap();
            assert_eq!(node.voters(), [1]);
            assert_eq!(
                FullStateMachine::new(&db)
                    .unwrap()
                    .member_addresses()
                    .unwrap()
                    .unwrap(),
                [(1, "founder:9000".to_owned())]
            );
            assert_eq!(node.applied_index(), 2);
            assert_eq!(
                FullStateMachine::new(&db)
                    .unwrap()
                    .get_metadata("/committed")
                    .unwrap(),
                Some(vec![7])
            );
        } else {
            let error = opened
                .err()
                .expect("a different founding identity opened this disk");
            assert!(error.to_string().contains("partial wipe"), "{error}");
            let state = FullStateMachine::new(&db).unwrap();
            assert_eq!(state.last_applied_index(), 0);
            assert!(state.get_metadata("/committed").unwrap().is_none());
            let log = RaftStorage::open(dir.path()).unwrap();
            assert_eq!(log.conf_state().unwrap().voters, cached);
            assert_eq!(log.initial_state_impl().unwrap().hard_state.commit, 2);
        }
    }
}

#[tokio::test]
async fn unjournaled_joint_requires_an_authoritative_starting_membership() {
    let dir = tempfile::tempdir().unwrap();
    let db = RedbStore::open(dir.path().join("sm")).unwrap();
    let config = RaftConfig {
        id: 1,
        skip_bootstrap: true,
        ..Default::default()
    };
    let log = RaftStorage::open(dir.path()).unwrap();
    let mut joint = ConfChangeV2::default();
    joint.set_transition(raft::eraftpb::ConfChangeTransition::Explicit);
    joint
        .changes
        .push(new_conf_change_single(2, ConfChangeType::AddNode));
    joint.context = b"peer:9000".to_vec().into();
    let conf = ConfState {
        voters: vec![1, 2],
        voters_outgoing: vec![1],
        ..Default::default()
    };
    log.write(LogWrite::entries(&[
        normal(1, &Command::Noop),
        Entry {
            index: 2,
            term: 2,
            entry_type: EntryType::EntryConfChangeV2,
            data: joint.write_to_bytes().unwrap().into(),
            ..Default::default()
        },
    ]))
    .unwrap();
    log.write(LogWrite::conf_state(&conf)).unwrap();
    log.write(LogWrite::hard_state(&HardState {
        term: 2,
        commit: 2,
        ..Default::default()
    }))
    .unwrap();
    let mut local = FullStateMachine::new(&db).unwrap();
    local.apply(2, &Command::Noop).unwrap();
    let error = ZoneConsensus::new(config.clone(), log, local, None)
        .err()
        .unwrap();
    assert!(error.to_string().contains("original voter configuration"));
    let local = FullStateMachine::new(&db).unwrap();
    assert_eq!(local.last_applied_index(), 2);
    assert!(local.member_addresses().unwrap().unwrap().is_empty());

    let donor_db = RedbStore::open_temporary().unwrap();
    let mut donor = FullStateMachine::new(&donor_db).unwrap();
    donor
        .apply_membership(2, &[address(b"peer:9000", false)])
        .unwrap();
    let mut image = Snapshot {
        data: donor.snapshot().unwrap().into(),
        ..Default::default()
    };
    image.mut_metadata().index = 2;
    image.mut_metadata().term = 2;
    image.mut_metadata().set_conf_state(conf);
    let log = RaftStorage::open(dir.path()).unwrap();
    log.apply_snapshot(&image).unwrap();
    let (node, _driver) = ZoneConsensus::new(config, log, local, None).unwrap();
    node.with_state_machine(|app| {
        assert_eq!(
            app.member_addresses().unwrap().unwrap(),
            [(2, "peer:9000".into())]
        );
        assert_eq!(app.last_applied_index(), 2);
    })
    .await;
}

#[test]
fn full_member_needs_the_file_codec_to_reopen_prepared_storage() {
    for prepared in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let log = RaftStorage::open(directory.path()).unwrap();
        log.write(LogWrite::conf_state(&ConfState {
            voters: vec![1],
            ..Default::default()
        }))
        .unwrap();
        if prepared {
            log.prepare_file_reader().unwrap();
        }
        let before = log.initial_state_impl().unwrap();
        let store = RedbStore::open(directory.path().join("application.redb")).unwrap();
        let app = FullStateMachine::new(&store).unwrap();
        let config = RaftConfig {
            id: 1,
            skip_bootstrap: true,
            ..Default::default()
        };
        let boot = ZoneConsensus::new(config, log, app, None);
        if prepared && !cfg!(all(feature = "grpc", has_protos)) {
            assert!(
                matches!(&boot, Err(nexus_raft::raft::RaftError::Config(reason))
                if reason.contains("file metadata codec")),
                "prepared storage opened without its file codec"
            );
        } else {
            assert!(boot.is_ok(), "{:?}", boot.as_ref().err());
        }
        drop(boot);
        let reopened = RaftStorage::open(directory.path()).unwrap();
        assert_eq!(reopened.file_reader_required().unwrap(), prepared);
        let after = reopened.initial_state_impl().unwrap();
        assert_eq!(after.conf_state, before.conf_state);
        assert_eq!(after.hard_state, before.hard_state);
    }
}
