//! Member preparation remains bound to the original driver observation.

use super::*;

pub(super) async fn drive<F: Future>(
    driver: &mut ZoneConsensusDriver<FullStateMachine>,
    future: F,
) -> F::Output {
    let mut future = Box::pin(future);
    for _ in 0..16 {
        match poll(&mut future) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                driver.process_messages();
                // ReadIndex admission runs in advance even before raw Raft has
                // a Ready. This is the same ordering as the transport driver.
                let _ = driver.advance().await.unwrap();
                while driver.has_ready() {
                    let _ = driver.advance().await.unwrap();
                }
            }
        }
    }
    panic!("local preparation did not finish through its original actor");
}

#[tokio::test]
async fn lone_member_prepares_original_store_without_creating_activation() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    settle(&mut driver).await;
    let before = handle.state_machine.read().await.snapshot().unwrap();
    let last = driver.raw_node.raft.raft_log.last_index();
    let prepared = drive(&mut driver, handle.prepare_replica_control_members())
        .await
        .unwrap();
    assert_eq!(prepared.member_ids(), vec![1]);
    assert!(driver
        .raw_node
        .store()
        .replica_control_reader_required()
        .unwrap());
    assert_eq!(driver.raw_node.raft.raft_log.last_index(), last);
    assert_eq!(
        handle.state_machine.read().await.snapshot().unwrap(),
        before
    );
    assert!(handle
        .state_machine
        .read()
        .await
        .replica_control_activation()
        .unwrap()
        .is_none());
    assert!(matches!(
        handle.commit_replica_control(replica()).await,
        Err(RaftError::UnsupportedOperation(_))
    ));
}

#[tokio::test]
async fn missing_member_transport_refuses_before_any_local_preparation() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    drive(
        &mut driver,
        handle.propose_conf_change(ConfChangeType::AddLearnerNode, 2, vec![]),
    )
    .await
    .unwrap();
    let error = drive(&mut driver, handle.prepare_replica_control_members())
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("requires the owning zone transport"));
    assert!(!driver
        .raw_node
        .store()
        .replica_control_reader_required()
        .unwrap());
    assert!(handle
        .state_machine
        .read()
        .await
        .replica_control_activation()
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn preparation_deadline_includes_waiting_for_the_driver() {
    let (handle, _driver, _directory) = node(MembershipPolicy::Managed);
    let result = tokio::time::timeout(
        super::super::REPLICA_READ_BUDGET + std::time::Duration::from_secs(2),
        handle.confirmed_preparation_view(),
    )
    .await;
    assert!(matches!(result, Ok(Err(RaftError::ReadBarrierTimeout))));
}

/// A caller that waits for a leader recognises the read no leader confirmed.
/// Every other failure of a preparation is a refusal before submission.
#[tokio::test]
async fn a_preparation_no_leader_confirms_is_reported_as_its_read_timeout() {
    let (handle, _driver, _directory) = node(MembershipPolicy::Managed);
    let result = tokio::time::timeout(
        super::super::REPLICA_READ_BUDGET + std::time::Duration::from_secs(2),
        handle.prepare_full_member_readers(crate::raft::MemberReader::MountReferences),
    )
    .await;
    assert!(matches!(result, Ok(Err(RaftError::ReadBarrierTimeout))));
    let unanswered = super::super::ReplicaPreparationError::from(RaftError::Timeout(10));
    assert!(matches!(
        unanswered.before_storage_submission(),
        RaftError::ProposalRejected(_)
    ));
}

#[tokio::test]
async fn preparation_barrier_rejects_a_membership_change_even_if_the_roster_returns() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let mut observation = Box::pin(handle.confirmed_preparation_view());
    assert!(poll(&mut observation).is_pending());
    driver.process_messages();
    for change in [ConfChangeType::AddLearnerNode, ConfChangeType::RemoveNode] {
        drive(&mut driver, handle.propose_conf_change(change, 2, vec![]))
            .await
            .unwrap();
    }
    let error = drive(&mut driver, observation).await.unwrap_err();
    assert!(matches!(error, RaftError::Config(reason) if reason.contains("configuration changed")));
}

/// A caller that reads the membership and then proposes from what it read is
/// admitted only while that membership is still the one in effect, also when
/// the changes in between left the same members.
#[tokio::test]
async fn a_change_decided_from_an_overtaken_membership_is_refused() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let read = drive(&mut driver, handle.membership()).await.unwrap();
    for change in [ConfChangeType::AddLearnerNode, ConfChangeType::RemoveNode] {
        drive(&mut driver, handle.propose_conf_change(change, 3, vec![]))
            .await
            .unwrap();
    }
    let current = drive(&mut driver, handle.membership()).await.unwrap();
    assert_eq!(
        (&current.voters, &current.learners),
        (&read.voters, &read.learners)
    );
    let overtaken = drive(
        &mut driver,
        handle.propose_conf_change_from(&read, ConfChangeType::AddLearnerNode, 2, vec![]),
    )
    .await;
    assert!(
        matches!(&overtaken, Err(RaftError::ProposalRejected(reason)) if reason.contains("decide it again")),
        "{overtaken:?}"
    );
    assert!(driver.read_membership().learners.is_empty());
    let admitted = drive(
        &mut driver,
        handle.propose_conf_change_from(&current, ConfChangeType::AddLearnerNode, 2, vec![]),
    )
    .await
    .unwrap();
    assert_eq!(admitted.learners, [2]);
}

#[tokio::test]
async fn completion_rechecks_epoch_and_original_incarnation_after_remote_awaits() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let observed = drive(&mut driver, handle.storage_activation_view())
        .await
        .unwrap();
    assert!(driver
        .complete_replica_control_preparation(observed.clone())
        .unwrap_err()
        .to_string()
        .contains("has not prepared"));
    drive(&mut driver, handle.prepare_replica_control_reader())
        .await
        .unwrap();
    driver
        .complete_replica_control_preparation(observed.clone())
        .unwrap();
    drive(
        &mut driver,
        handle.propose_conf_change(ConfChangeType::AddLearnerNode, 2, vec![]),
    )
    .await
    .unwrap();
    drive(
        &mut driver,
        handle.propose_conf_change(ConfChangeType::RemoveNode, 2, vec![]),
    )
    .await
    .unwrap();
    assert!(driver
        .complete_replica_control_preparation(observed.clone())
        .unwrap_err()
        .to_string()
        .contains("configuration changed"));
    let (other, mut other_driver, _other_directory) = node(MembershipPolicy::Managed);
    drive(&mut other_driver, other.prepare_replica_control_reader())
        .await
        .unwrap();
    assert!(other_driver
        .complete_replica_control_preparation(observed)
        .unwrap_err()
        .to_string()
        .contains("different driver incarnation"));
    let fresh = drive(&mut driver, handle.prepare_replica_control_members())
        .await
        .unwrap();
    assert_eq!(fresh.member_ids(), vec![1]);
}

#[tokio::test]
async fn file_format_on_a_follower_reports_leadership_before_admission() {
    let (handle, mut driver, _directory) = stepped_down(MembershipPolicy::Managed).await;
    let last = driver.raw_node.raft.raft_log.last_index();
    assert!(matches!(
        drive(&mut driver, handle.enable_file_format()).await,
        Err(RaftError::NotLeader { .. })
    ));
    assert_eq!(driver.raw_node.raft.raft_log.last_index(), last);
    assert!(!handle
        .state_machine
        .read()
        .await
        .file_format_enabled()
        .unwrap());

    drive(&mut driver, handle.campaign()).await.unwrap();
    let prepared = drive(&mut driver, handle.storage_activation_view())
        .await
        .unwrap();
    drive(&mut driver, handle.prepare_file_reader())
        .await
        .unwrap();
    let next_term = driver.raw_node.raft.term + 1;
    driver.raw_node.raft.become_follower(next_term, 0);
    let last = driver.raw_node.raft.raft_log.last_index();
    let (tx, rx) = oneshot::channel();
    handle
        .msg_tx
        .try_send(RaftMsg::ProposeStorage {
            submission: StorageSubmission {
                command: Command::EnableFileFormat,
                protocol: StorageProtocol::Files,
                configuration: Some(prepared),
            },
            tx,
        })
        .unwrap();
    assert!(matches!(
        drive(&mut driver, rx).await.unwrap(),
        Err(RaftError::NotLeader { .. })
    ));
    assert_eq!(driver.raw_node.raft.raft_log.last_index(), last);
    assert!(!handle
        .state_machine
        .read()
        .await
        .file_format_enabled()
        .unwrap());
}

#[tokio::test]
async fn file_format_qualification_precedes_the_first_file_entry() {
    use crate::raft::file_versions::{ImportManifest, Operation};
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    drive(&mut driver, handle.prepare_file_reader())
        .await
        .unwrap();
    let first = handle.last_index();
    let publish = Command::FileVersion(Operation::activate_publication(
        ImportManifest::default().digest(),
    ));
    assert!(handle
        .submit_to_channel(&Command::EnableFileFormat)
        .is_err());
    assert!(drive(&mut driver, handle.propose(publish.clone()))
        .await
        .unwrap_err()
        .to_string()
        .contains("file format is not enabled"));
    assert_eq!(handle.last_index(), first);
    drive(&mut driver, handle.enable_file_format())
        .await
        .unwrap();
    assert!(handle
        .state_machine
        .read()
        .await
        .file_format_enabled()
        .unwrap());
    assert_eq!(handle.last_index(), first + 1);
    assert!(matches!(
        drive(&mut driver, handle.propose(publish)).await.unwrap(),
        CommandResult::Success
    ));
    let op = Command::FileVersion(Operation::Start(b"durable page".to_vec()));
    assert!(matches!(
        drive(&mut driver, handle.propose(op)).await.unwrap(),
        CommandResult::Value(_)
    ));
    let last = handle.last_index();
    drive(&mut driver, handle.enable_file_format())
        .await
        .unwrap();
    assert_eq!(handle.last_index(), last);
}

#[tokio::test]
async fn file_format_rechecks_original_membership_after_reader_preparation() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let original = drive(&mut driver, handle.storage_activation_view())
        .await
        .unwrap();
    for change in [ConfChangeType::AddLearnerNode, ConfChangeType::RemoveNode] {
        drive(&mut driver, handle.propose_conf_change(change, 2, vec![]))
            .await
            .unwrap();
    }
    drive(&mut driver, handle.prepare_file_reader())
        .await
        .unwrap();
    let last = handle.last_index();
    let (tx, rx) = oneshot::channel();
    handle
        .msg_tx
        .try_send(RaftMsg::ProposeStorage {
            submission: StorageSubmission {
                command: Command::EnableFileFormat,
                protocol: StorageProtocol::Files,
                configuration: Some(original),
            },
            tx,
        })
        .unwrap();
    assert!(drive(&mut driver, rx)
        .await
        .unwrap()
        .unwrap_err()
        .to_string()
        .contains("configuration changed"));
    assert_eq!(handle.last_index(), last);
    assert!(!handle
        .state_machine
        .read()
        .await
        .file_format_enabled()
        .unwrap());
}

#[tokio::test]
async fn prepared_file_disk_rejects_reopening_as_a_witness() {
    let (handle, mut driver, directory) = node(MembershipPolicy::Managed);
    drive(&mut driver, handle.prepare_file_reader())
        .await
        .unwrap();
    let mut config = handle.config().clone();
    config.is_witness = true;
    drop(driver);
    drop(handle);
    let storage = RaftStorage::open(directory.path()).unwrap();
    let store = RedbStore::open(directory.path().join("state")).unwrap();
    let state = FullStateMachine::new(&store).unwrap();
    let Err(error) = ZoneConsensus::new(config, storage, state, None) else {
        panic!("prepared full storage should refuse witness boot");
    };
    assert!(error.to_string().contains("full managed member"));
}

#[tokio::test]
async fn mount_reader_admission_rechecks_the_floor_before_adding_a_learner() {
    let (handle, mut driver, directory) = node(MembershipPolicy::Managed);
    let change = ConfChange {
        node_id: 2,
        change_type: ConfChangeType::AddLearnerNode,
        ..Default::default()
    };
    let pending = handle.prepare_member(change).await.unwrap();
    let original = handle.last_index();
    let ids = drive(&mut driver, handle.prepare_mount_reference_members())
        .await
        .unwrap();
    assert_eq!(ids, [1]);
    assert!(driver
        .admit_member(pending)
        .unwrap_err()
        .to_string()
        .contains("readers changed"));
    assert_eq!(handle.last_index(), original + 1);
    assert!(!handle.file_reader_prepared());
    let mut config = handle.config().clone();
    config.is_witness = true;
    drop(driver);
    drop(handle);
    let open = |config| {
        let storage = RaftStorage::open(directory.path()).unwrap();
        let store = RedbStore::open(directory.path().join("state")).unwrap();
        ZoneConsensus::new(
            config,
            storage,
            FullStateMachine::new(&store).unwrap(),
            None,
        )
    };
    assert!(open(config.clone())
        .err()
        .unwrap()
        .to_string()
        .contains("full managed member"));
    config.is_witness = false;
    config.membership_policy = MembershipPolicy::FixedLocal;
    assert!(open(config)
        .err()
        .unwrap()
        .to_string()
        .contains("full managed member"));
}

#[tokio::test]
async fn learner_reader_evidence_expires_when_the_transport_changes() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let reader = MemberReader::MountReferences;
    drive(&mut driver, handle.prepare_mount_reference_members())
        .await
        .unwrap();
    let original = driver.storage_activation_view().unwrap();
    assert!(original.data_learner("team", 2, Some(true)));
    assert!(!original.data_learner("team", 2, None));
    assert!(!original.data_learner("team", 2, Some(false)));
    assert!(!original.data_learner("team", 1, Some(true)));
    for reserved in contracts::RESERVED_ZONE_IDS {
        assert!(!original.data_learner(reserved, 2, Some(true)));
    }
    let selection = StorageSubmission {
        command: Command::RequireMemberReader(reader),
        protocol: StorageProtocol::MemberReaders,
        configuration: Some(original.clone()),
    };
    driver.validate_storage_submission(&selection).unwrap();
    let last = driver.raw_node.raft.raft_log.last_index();
    driver.prepare_replica_control_reader().unwrap();
    let current = driver.storage_activation_view().unwrap();
    assert!(!current.data_learner("team", 2, Some(true)));
    assert!(current.confirm_rejoin(&original, 1, false).is_err());
    assert!(driver.validate_storage_submission(&selection).is_err());
    assert_eq!(driver.raw_node.raft.raft_log.last_index(), last);
}

#[tokio::test]
async fn pending_reader_selection_blocks_membership_until_the_decision_is_applied() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let reader = MemberReader::MountReferences;
    drive(&mut driver, handle.prepare_reader_store(reader, true))
        .await
        .unwrap();
    let observed = drive(&mut driver, handle.storage_activation_view())
        .await
        .unwrap();
    let change = ConfChange {
        node_id: 2,
        change_type: ConfChangeType::AddLearnerNode,
        ..Default::default()
    };
    let unqualified = handle.prepare_member(change).await.unwrap();
    let (tx, rx) = oneshot::channel();
    handle
        .msg_tx
        .try_send(RaftMsg::ProposeStorage {
            submission: StorageSubmission {
                command: Command::RequireMemberReader(reader),
                protocol: StorageProtocol::MemberReaders,
                configuration: Some(observed),
            },
            tx,
        })
        .unwrap();
    driver.process_messages();
    assert!(driver.reader_selection_pending());
    assert_eq!(
        handle
            .state_machine
            .read()
            .await
            .required_member_readers()
            .unwrap(),
        0
    );
    assert!(driver
        .admit_member(unqualified)
        .unwrap_err()
        .to_string()
        .contains("pending"));
    let mut forwarded = Message::default();
    forwarded.set_msg_type(raft::eraftpb::MessageType::MsgPropose);
    let mut entry = raft::eraftpb::Entry::default();
    entry.set_entry_type(EntryType::EntryConfChange);
    forwarded.mut_entries().push(entry);
    assert!(driver.check_forwarded_membership(&forwarded).is_err());
    assert!(driver.storage_activation_view().is_err());
    assert!(matches!(
        drive(&mut driver, rx).await.unwrap().unwrap(),
        CommandResult::Success
    ));
    assert!(!driver.reader_selection_pending());
    assert_eq!(driver.storage_activation_view().unwrap().member_ids(), [1]);
    assert!(reader.included(
        handle
            .state_machine
            .read()
            .await
            .required_member_readers()
            .unwrap()
    ));
}

#[tokio::test]
async fn managed_follower_installs_selected_readers_and_keeps_them_after_restart() {
    use raft::Storage as _;
    let (source, mut leader, _origin) = node(MembershipPolicy::Managed);
    leader.set_snapshot_threshold(1);
    drive(&mut leader, source.prepare_mount_reference_members())
        .await
        .unwrap();
    let index = source.applied_index();
    let image = leader.raw_node.store().snapshot(index, 0).unwrap();
    assert_eq!(image.get_metadata().index, index);

    let (local, mut follower, directory) = node(MembershipPolicy::Managed);
    let reader = MemberReader::MountReferences;
    drive(&mut follower, local.prepare_reader_store(reader, true))
        .await
        .unwrap();
    let msg = Message {
        msg_type: raft::eraftpb::MessageType::MsgSnapshot,
        from: 2,
        to: local.id(),
        term: leader.raw_node.raft.term + 1,
        snapshot: protobuf::SingularPtrField::some(image),
        ..Default::default()
    };
    local.step(msg).await.unwrap();
    follower.process_messages();
    follower.advance().await.unwrap();
    assert_eq!(local.applied_index(), index);
    assert_eq!(
        local.required_member_readers.load(Ordering::Acquire),
        reader as u16
    );
    let config = local.config().clone();
    drop((local, follower));
    let disk = RaftStorage::open(directory.path()).unwrap();
    let store = RedbStore::open(directory.path().join("state")).unwrap();
    let (cold, _driver) =
        ZoneConsensus::new(config, disk, FullStateMachine::new(&store).unwrap(), None).unwrap();
    assert_eq!(cold.applied_index(), index);
    assert_eq!(
        cold.required_member_readers.load(Ordering::Acquire),
        reader as u16
    );
    assert!(!cold
        .state_machine
        .read()
        .await
        .mount_target_initialized()
        .unwrap());
}

#[tokio::test]
async fn newly_elected_leader_fences_membership_across_an_inherited_reader_proposal() {
    let (source, mut previous, directory) = node(MembershipPolicy::Managed);
    drive(
        &mut previous,
        source.propose_conf_change(ConfChangeType::AddNode, 2, vec![]),
    )
    .await
    .unwrap();
    let reader = MemberReader::MountReferences;
    drive(&mut previous, source.prepare_reader_store(reader, true))
        .await
        .unwrap();
    let observed = previous.storage_activation_view().unwrap();
    let (tx, _unconfirmed) = oneshot::channel();
    source
        .msg_tx
        .try_send(RaftMsg::ProposeStorage {
            submission: StorageSubmission {
                command: Command::RequireMemberReader(reader),
                protocol: StorageProtocol::MemberReaders,
                configuration: Some(observed),
            },
            tx,
        })
        .unwrap();
    previous.process_messages();
    previous.advance().await.unwrap();
    let suffix = previous.raw_node.store().last_index_impl().unwrap();
    assert!(
        suffix
            > previous
                .raw_node
                .store()
                .initial_state_impl()
                .unwrap()
                .hard_state
                .commit
    );
    let config = source.config().clone();
    drop((source, previous));

    let disk = RaftStorage::open(directory.path()).unwrap();
    let store = RedbStore::open(directory.path().join("state")).unwrap();
    let (reopened, mut leader) =
        ZoneConsensus::new(config, disk, FullStateMachine::new(&store).unwrap(), None).unwrap();
    let addition = ConfChange {
        node_id: 3,
        change_type: ConfChangeType::AddLearnerNode,
        ..Default::default()
    };
    let stale = reopened.prepare_member(addition.clone()).await.unwrap();
    let submission = reopened.prepare_member(addition).await.unwrap();
    // Drive raft-rs through election, stopping before a majority can acknowledge
    // the first entry of the new term.
    leader.raw_node.raft.become_candidate();
    leader.raw_node.raft.become_leader();
    assert!(!leader.reader_selection_pending());
    assert_eq!(leader.raw_node.raft.pending_conf_index, suffix);
    assert!(leader.storage_activation_view().is_err());
    assert!(leader
        .admit_member(stale)
        .unwrap_err()
        .to_string()
        .contains("pending"));
    // The driver holds the same addition while it applies the inherited selection.
    let (tx, mut held) = oneshot::channel();
    reopened
        .msg_tx
        .try_send(RaftMsg::ProposeConfChange { submission, tx })
        .unwrap();
    leader.process_messages();
    assert!(matches!(
        held.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    leader.advance().await.unwrap();
    let ack = Message {
        msg_type: raft::eraftpb::MessageType::MsgAppendResponse,
        from: 2,
        to: 1,
        term: leader.raw_node.raft.term,
        index: leader.raw_node.store().last_index_impl().unwrap(),
        ..Default::default()
    };
    leader.raw_node.step(ack).unwrap();
    while leader.has_ready() {
        leader.advance().await.unwrap();
    }
    assert!(reader.included(
        reopened
            .state_machine
            .read()
            .await
            .required_member_readers()
            .unwrap()
    ));
    // The held addition meets the applied selection at its admission.
    leader.advance().await.unwrap();
    let refusal = held.try_recv().unwrap().unwrap_err();
    assert!(
        refusal.to_string().contains("required member readers"),
        "{refusal}"
    );
    assert_eq!(
        leader.storage_activation_view().unwrap().member_ids(),
        [1, 2]
    );
}
