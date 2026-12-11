//! A witness never founds a zone and joins each of its boot zones on its own
//! (`WitnessZoneRegistry`): real witnesses and founders over gRPC.

#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "common/zone_cluster.rs"]
mod zone_cluster;

use std::time::Duration;

use raft::eraftpb::ConfChangeType;
use zone_cluster::*;

/// A zone no founder serves: its JoinZone never succeeds.
const UNSERVED: &str = "unserved";

fn sorted(mut ids: Vec<u64>) -> Vec<u64> {
    ids.sort_unstable();
    ids
}

/// A witness that opens a zone it does not hold — its seeds known, the case
/// that once bootstrapped a 1-voter ConfState of the witness alone — forms
/// no cluster of its own: no bootstrap entry, no ConfState, no leader. Once a
/// founder admits it, it holds the founder's ConfState (a self-bootstrapped
/// log would have kept its own index-1 entry and never named the founder)
/// and the two-voter zone commits with its ack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_never_founds_a_zone_and_joins_once_admitted() {
    let founder = Node::new();
    let witness = Witness::new();
    let running = witness.boot(&[&founder], &[]).await;
    let replica = running
        .registry
        .auto_join_zone(ZONE, &tokio::runtime::Handle::current())
        .expect("the witness opens a replica of a zone it does not hold");
    // Ten election timeouts: a witness that formed its own cluster would show it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(replica.voters().is_empty(), "no ConfState of its own");
    assert_eq!(replica.last_index(), 0, "no bootstrap entry");
    assert_eq!(replica.leader_id(), None, "no leader");

    let founder_zm = found(&founder, Vec::new()).await;
    // The witness auto-invite: AddNode carrying the witness's address.
    consensus(&founder_zm)
        .propose_conf_change(
            ConfChangeType::AddNode,
            witness.id,
            witness.bind.clone().into_bytes(),
        )
        .await
        .expect("AddNode(witness) commits");
    eventually("the witness to hold the founder's ConfState", || async {
        sorted(replica.voters()) == sorted(vec![founder.id, witness.id])
            && replica.leader_id() == Some(founder.id)
    })
    .await;
    write(&founder_zm, "/after-admission").await;

    running.stop().await;
    stop(founder_zm).await;
}

/// Boot zones join independently: a witness holding `ZONE` on disk boots
/// with a zone no leader serves listed first, and still resumes `ZONE` at
/// once — voting and acking in its founder's two-voter zone — while the
/// unserved zone's join keeps retrying on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_boot_zone_without_a_leader_does_not_delay_another() {
    let founder = Node::new();
    let witness = Witness::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let first = witness.boot(&[&founder], &[ZONE]).await;
    eventually("the witness to join as a voter", || async {
        sorted(consensus(&founder_zm).voters()) == sorted(vec![founder.id, witness.id])
            && first.follows(founder.id)
    })
    .await;
    first.stop().await;

    let booted = witness.boot(&[&founder], &[UNSERVED, ZONE]).await;
    eventually("the held zone to resume", || async {
        booted.follows(founder.id)
    })
    .await;
    write(&founder_zm, "/after-resume").await;
    assert!(
        booted.zone(UNSERVED).is_none(),
        "no leader admitted the unserved zone"
    );
    assert!(
        !booted.boot[0].is_finished(),
        "the unserved zone's join is still retrying"
    );

    booted.stop().await;
    stop(founder_zm).await;
}

/// Upgrade the existing single voter and learner, then exercise each of the
/// three two-member quorums with real writes. Finally restore the original
/// membership through the same JoinZone and RemoveVoter endpoints.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_data_nodes_and_a_witness_survive_each_single_loss_and_roll_back() {
    use nexus_raft::transport::{call_join_zone_rpc, call_remove_voter_rpc};

    let founder = Node::new();
    let peer = Node::new();
    let witness = Witness::new();
    let founder_manager = found(&founder, Vec::new()).await;
    let peer_manager = peer.start(vec![founder.endpoint()]).await;
    join_as_learner(&peer_manager, &peer, &founder, &peer.bind).await;
    write(&founder_manager, "/before-promotion").await;
    eventually("the learner to apply the first write", || {
        has_key(&peer_manager, "/before-promotion")
    })
    .await;

    let running_witness = witness.boot(&[&founder, &peer], &[ZONE]).await;
    eventually("the witness to join the original voter", || async {
        sorted(consensus(&founder_manager).voters()) == sorted(vec![founder.id, witness.id])
            && running_witness.follows(founder.id)
    })
    .await;
    eventually("the caught-up learner to promote via JoinZone", || async {
        let join = call_join_zone_rpc(
            &founder.endpoint(),
            ZONE,
            peer.id,
            &peer.bind,
            false,
            None,
            5,
        )
        .await
        .expect("call JoinZone");
        assert!(
            join.success || join.catching_up,
            "JoinZone: {:?}",
            join.error
        );
        join.success
    })
    .await;
    let voters = sorted(vec![founder.id, peer.id, witness.id]);
    eventually("all three to agree on the voting membership", || async {
        sorted(consensus(&founder_manager).voters()) == voters
            && sorted(consensus(&peer_manager).voters()) == voters
            && running_witness
                .zone(ZONE)
                .is_some_and(|z| sorted(z.voters()) == voters)
    })
    .await;

    running_witness.stop().await;
    write(&founder_manager, "/without-witness").await;
    eventually("both data nodes to apply without the witness", || {
        has_key(&peer_manager, "/without-witness")
    })
    .await;
    let running_witness = witness.boot(&[&founder, &peer], &[ZONE]).await;
    eventually(
        "all three to agree on a live leader after witness restart",
        || async {
            consensus(&founder_manager)
                .leader_id()
                .is_some_and(|leader| {
                    (leader == founder.id || leader == peer.id)
                        && consensus(&peer_manager).leader_id() == Some(leader)
                        && running_witness.follows(leader)
                })
        },
    )
    .await;

    stop(founder_manager).await;
    await_leader(&peer_manager, peer.id).await;
    write(&peer_manager, "/without-founder").await;
    let founder_manager = restart_member(&founder, vec![peer.endpoint()]).await;
    eventually("the founder to recover the peer's write", || {
        has_key(&founder_manager, "/without-founder")
    })
    .await;

    stop(peer_manager).await;
    await_leader(&founder_manager, founder.id).await;
    write(&founder_manager, "/without-peer").await;
    let peer_manager = restart_member(&peer, vec![founder.endpoint()]).await;
    eventually("the peer to recover the founder's write", || {
        has_key(&peer_manager, "/without-peer")
    })
    .await;

    // Roll back one member at a time while both data nodes can acknowledge.
    running_witness.stop().await;
    for id in [witness.id, peer.id] {
        let removed = call_remove_voter_rpc(&founder.endpoint(), ZONE, id, None, 5)
            .await
            .expect("call RemoveVoter");
        assert!(removed.success, "RemoveVoter({id}): {:?}", removed.error);
    }
    let joined = call_join_zone_rpc(
        &founder.endpoint(),
        ZONE,
        peer.id,
        &peer.bind,
        true,
        None,
        5,
    )
    .await
    .expect("restore learner");
    assert!(joined.success, "JoinZone(learner): {:?}", joined.error);
    write(&founder_manager, "/after-rollback").await;
    eventually("the original learner to apply after rollback", || {
        has_key(&peer_manager, "/after-rollback")
    })
    .await;
    let config = cluster_info(&founder.endpoint())
        .await
        .config
        .expect("founder membership");
    assert_eq!(
        config.voters.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![founder.id]
    );
    assert_eq!(
        config.learners.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![peer.id]
    );
    stop(peer_manager).await;
    stop(founder_manager).await;
}

/// A named-zone witness can restart an existing root store, but does not
/// request a vote in any seed's node-local root, even if listed at boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_only_resumes_root_from_its_own_disk() {
    let root = contracts::ROOT_ZONE_ID;
    let founder = Node::new();
    let witness = Witness::new();
    let manager = found(&founder, Vec::new()).await;
    let private_root = manager
        .create_zone(root)
        .expect("create private root")
        .consensus_node();

    let fresh = witness.boot(&[&founder], &[root, ZONE]).await;
    assert_eq!(fresh.boot.len(), 1);
    eventually("the named zone to have both voters", || async {
        sorted(consensus(&manager).voters()) == sorted(vec![founder.id, witness.id])
            && fresh.follows(founder.id)
    })
    .await;
    assert!(fresh.zone(root).is_none());
    assert_eq!(private_root.voters(), vec![founder.id]);

    // Represent an installation with root storage already on disk. Opening
    // that store on restart must not request membership from a seed.
    fresh
        .registry
        .auto_join_zone(root, &tokio::runtime::Handle::current())
        .expect("initialize the local legacy store");
    fresh.stop().await;
    let resumed = witness.boot(&[&founder], &[ZONE]).await;
    assert_eq!(resumed.boot.len(), 1);
    assert!(resumed.zone(root).is_some());
    eventually("named zone to resume after restart", || async {
        resumed.follows(founder.id)
    })
    .await;
    assert_eq!(private_root.voters(), vec![founder.id]);

    resumed.stop().await;
    stop(manager).await;
}

/// A raw log row can precede commitment. Only a committed snapshot or suffix
/// advances the index seen by a caller waiting on a witness, including at boot.
#[tokio::test]
async fn witness_publishes_the_installed_snapshot_cut_before_any_suffix() {
    use nexus_raft::raft::{
        Command, FullStateMachine, RaftConfig, RaftStorage, StateMachine, WitnessStateMachine,
        ZoneConsensus,
    };
    use nexus_raft::storage::RedbStore;
    use raft::eraftpb::{ConfState, Message, MessageType, Snapshot};

    for include_body in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("sm");
        let raft_path = directory.path().join("raft");
        let cut = 8;
        {
            let store = RedbStore::open(&state_path).unwrap();
            let mut state = WitnessStateMachine::new(&store).unwrap();
            state.store_log_entry(99, b"raw entry").unwrap();
            assert_eq!(state.last_applied_index(), 0);
            let disk = RaftStorage::open(&raft_path).unwrap();
            let (handle, mut driver) =
                ZoneConsensus::new(RaftConfig::witness(2), disk, state, None).unwrap();
            let mut snap = Snapshot::default();
            if include_body {
                let donor = RedbStore::open_temporary().unwrap();
                let mut data = FullStateMachine::new(&donor).unwrap();
                data.apply(cut, &Command::Noop).unwrap();
                snap.data = data.snapshot().unwrap().into();
            }
            let meta = snap.mut_metadata();
            meta.index = cut;
            meta.term = 3;
            meta.set_conf_state(ConfState {
                voters: vec![1, 2],
                ..Default::default()
            });
            let mut message = Message {
                from: 1,
                to: 2,
                term: 3,
                ..Default::default()
            };
            message.set_msg_type(MessageType::MsgSnapshot);
            message.set_snapshot(snap);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let (wait, ()) = tokio::join!(biased; handle.await_applied(cut, deadline), async {
                handle.step(message).await.unwrap();
                driver.process_messages();
                assert_eq!(handle.applied_index(), 0);
                driver.advance().await.unwrap();
            });
            assert_eq!(wait, Ok(()));
            assert_eq!(handle.applied_index(), cut);
            assert_eq!(handle.commit_index(), cut);
        }
        let store = RedbStore::open(&state_path).unwrap();
        let state = WitnessStateMachine::new(&store).unwrap();
        assert_eq!(
            state.get_log_entry(99).as_deref(),
            Some(b"raw entry".as_slice())
        );
        assert_eq!(state.last_applied_index(), 0);
        let disk = RaftStorage::open(&raft_path).unwrap();
        let (handle, mut driver) =
            ZoneConsensus::new(RaftConfig::witness(2), disk, state, None).unwrap();
        assert_eq!(handle.commit_index(), cut);
        assert_eq!(handle.applied_index(), cut);
        assert_eq!(
            handle
                .with_state_machine(|state| state.last_applied_index())
                .await,
            cut
        );
        let next = cut + 1;
        let mut append = Message {
            from: 1,
            to: 2,
            term: 3,
            index: cut,
            log_term: 3,
            commit: cut,
            ..Default::default()
        };
        append.set_msg_type(MessageType::MsgAppend);
        append.mut_entries().push(raft::eraftpb::Entry {
            index: next,
            term: 3,
            ..Default::default()
        });
        handle.step(append).await.unwrap();
        driver.process_messages();
        driver.advance().await.unwrap();
        assert_eq!(handle.applied_index(), cut);
        drop((driver, handle, store));

        let disk = RaftStorage::open(&raft_path).unwrap();
        assert_eq!(disk.last_index_impl().unwrap(), next);
        let store = RedbStore::open(&state_path).unwrap();
        let (handle, mut driver) = ZoneConsensus::new(
            RaftConfig::witness(2),
            disk,
            WitnessStateMachine::new(&store).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(handle.applied_index(), cut);
        let mut commit = Message {
            from: 1,
            to: 2,
            term: 3,
            commit: next,
            ..Default::default()
        };
        commit.set_msg_type(MessageType::MsgHeartbeat);
        handle.step(commit).await.unwrap();
        driver.process_messages();
        assert_eq!(handle.applied_index(), cut);
        driver.advance().await.unwrap();
        assert_eq!(handle.applied_index(), next);
    }
}

#[tokio::test]
async fn witness_checks_snapshot_index_and_file_eligibility_before_live_step_and_recovery() {
    use nexus_raft::raft::{
        Command, FullStateMachine, RaftConfig, RaftError, RaftStorage, StateMachine,
        WitnessStateMachine, WitnessStateMachineInMemory, ZoneConsensus,
    };
    use nexus_raft::storage::RedbStore;
    use raft::eraftpb::{ConfState, Message, MessageType, Snapshot};

    async fn check<S: StateMachine + 'static>(
        state: impl Fn() -> S,
        image: &Snapshot,
        expected: fn(&RaftError) -> bool,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let disk = RaftStorage::open(dir.path().join("live")).unwrap();
        let (node, _driver) =
            ZoneConsensus::new(RaftConfig::witness(2), disk, state(), None).unwrap();
        let mut message = Message {
            from: 1,
            to: 2,
            term: 3,
            ..Default::default()
        };
        message.set_msg_type(MessageType::MsgSnapshot);
        message.set_snapshot(image.clone());
        let live = node.step(message).await.err();

        let disk = RaftStorage::open(dir.path().join("cold")).unwrap();
        disk.apply_snapshot(image).unwrap();
        let cold = ZoneConsensus::new(RaftConfig::witness(2), disk, state(), None).err();
        assert!(
            [&live, &cold]
                .into_iter()
                .all(|err| err.as_ref().is_some_and(expected)),
            "unexpected snapshot admission: live={live:?}, cold={cold:?}"
        );
        assert_eq!(node.applied_index(), 0);
    }

    fn index_mismatch(error: &RaftError) -> bool {
        matches!(error, RaftError::InvalidState(reason) if reason.contains("differs from Raft index"))
    }

    fn unprepared_file_storage(error: &RaftError) -> bool {
        matches!(error, RaftError::Config(reason) if reason.contains("requires prepared managed storage"))
    }

    for (command, raft_index, expected) in [
        (Command::Noop, 9, index_mismatch as fn(&RaftError) -> bool),
        (Command::EnableFileFormat, 8, unprepared_file_storage),
        (Command::EnableFileFormat, 9, unprepared_file_storage),
    ] {
        let store = RedbStore::open_temporary().unwrap();
        let mut source = FullStateMachine::new(&store).unwrap();
        source.apply(8, &command).unwrap();
        let mut image = Snapshot {
            data: source.snapshot().unwrap().into(),
            ..Default::default()
        };
        image.mut_metadata().index = raft_index;
        image.mut_metadata().term = 3;
        image.mut_metadata().set_conf_state(ConfState {
            voters: vec![1, 2],
            ..Default::default()
        });
        check(WitnessStateMachineInMemory::new, &image, expected).await;
        check(
            || WitnessStateMachine::new(&RedbStore::open_temporary().unwrap()).unwrap(),
            &image,
            expected,
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_preserves_its_state_if_its_voting_history_is_missing() {
    let founder = Node::new();
    let witness = Witness::new();
    let leader = found(&founder, vec![]).await;
    let online = witness.boot(&[&founder], &[ZONE]).await;
    eventually("witness admitted", || async {
        consensus(&leader).voters().contains(&witness.id)
    })
    .await;
    write(&leader, "/committed-with-witness").await;
    online.stop().await;
    stop(leader).await;

    let path = witness.dir.path().join(ZONE);
    let database = path.join("raft").join("raft.redb");
    let saved = witness.dir.path().join("saved-history");
    std::fs::rename(&database, &saved).unwrap();
    let before = std::fs::read(path.join("sm")).unwrap();
    let offline = witness.start_unregistered().await;
    assert!(offline
        .registry
        .auto_join_zone(ZONE, &tokio::runtime::Handle::current())
        .is_err());
    offline.stop().await;
    assert!(!database.exists());
    assert!(std::fs::read(path.join("sm")).unwrap() == before);

    let machine = path.join("sm");
    let saved_machine = witness.dir.path().join("saved-machine");
    std::fs::rename(&machine, &saved_machine).unwrap();
    let offline = witness.start_unregistered().await;
    assert!(offline
        .registry
        .auto_join_zone(ZONE, &tokio::runtime::Handle::current())
        .is_err());
    offline.stop().await;
    assert!(!database.exists());
    assert!(!machine.exists());

    std::fs::rename(saved_machine, machine).unwrap();
    std::fs::rename(saved, database).unwrap();
    let restored = witness.boot(&[&founder], &[ZONE]).await;
    let leader = restart_member(&founder, vec![]).await;
    await_leader(&leader, founder.id).await;
    write(&leader, "/after-original-witness-returned").await;
    assert!(consensus(&leader).voters().contains(&witness.id));
    restored.stop().await;
    stop(leader).await;
}
