use super::*;
use crate::raft::state_machine::mount_references::{Change, Decision, Effect, Operation, Receipt};

#[tokio::test]
async fn committed_order_decides_competing_grant_and_retirement() {
    let target = [1; 16];
    let found = Command::MountReference(Operation::Found { target });
    let grant = Command::MountReference(Operation::Transfer {
        target,
        change: Change {
            parent: [2; 16],
            sequence: 1,
            generation: 11,
            effect: Effect::Grant { publication: None },
        },
    });
    let retire = Command::MountReference(Operation::Retire {
        target,
        operation: [3; 16],
    });
    let domain = StorageProtocol::MountReferences;
    let decision = |r: Result<CommandResult>| match r.unwrap() {
        CommandResult::Value(bytes) => bincode::deserialize::<Receipt>(&bytes).unwrap().decision,
        other => panic!("unexpected commit: {other:?}"),
    };
    let (managed, mut driver, _dir) = node(MembershipPolicy::Managed);
    finish(&mut driver, managed.campaign()).await.unwrap();
    assert!(managed
        .submit_storage_command(found.clone(), domain)
        .await
        .is_err());
    for retire_first in [false, true] {
        let (handle, mut driver, _dir) = node(MembershipPolicy::FixedLocal);
        finish(&mut driver, handle.campaign()).await.unwrap();
        assert!(handle.propose(found.clone()).await.is_err());
        let receipt = finish(
            &mut driver,
            handle.submit_storage_command(found.clone(), domain),
        )
        .await;
        assert_eq!(decision(receipt), Decision::Accepted);
        let mut grant = Box::pin(handle.submit_storage_command(grant.clone(), domain));
        let mut retire = Box::pin(handle.submit_storage_command(retire.clone(), domain));
        if retire_first {
            assert!(poll(&mut retire).is_pending());
            assert!(poll(&mut grant).is_pending());
        } else {
            assert!(poll(&mut grant).is_pending());
            assert!(poll(&mut retire).is_pending());
        }
        driver.process_messages();
        while driver.has_ready() {
            assert!(driver.advance().await.unwrap().is_empty());
        }
        let outcomes = (decision(grant.await), decision(retire.await));
        assert_eq!(
            outcomes,
            if retire_first {
                (Decision::Closed, Decision::Accepted)
            } else {
                (Decision::Accepted, Decision::InUse)
            }
        );
    }
}

#[test]
fn mount_reference_fixtures_for_previous_reader() {
    use super::durable_storage_fixtures::{install_snapshot, saved_image};
    use crate::ZoneManager;
    use protobuf::Message as _;
    use std::time::Duration;

    let temporary = tempfile::tempdir().unwrap();
    let destination = std::env::var_os("NEXUS_REPLICA_FORMAT_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_owned());
    for (name, compact) in [("mount-applied", false), ("mount-compacted", true)] {
        let path = destination.join(name);
        std::fs::create_dir_all(&path).unwrap();
        {
            let manager = ZoneManager::isolated(path.to_str().unwrap()).unwrap();
            manager.allow_storage_upgrade();
            let root = manager.create_zone("root").unwrap();
            assert!(root.wait_for_leader(Duration::from_secs(5)));
            // The snapshot must advance a released learner beyond its enrollment prefix.
            let target = [1; 16];
            let mut history = vec![Operation::Found { target }];
            for parent in 1..=8 {
                let mut change = Change {
                    parent: [parent; 16],
                    sequence: 1,
                    generation: 1,
                    effect: Effect::Grant { publication: None },
                };
                history.push(Operation::Transfer { target, change });
                change.sequence = 2;
                change.effect = Effect::Release;
                history.push(Operation::Transfer { target, change });
            }
            history.push(Operation::Retire {
                target,
                operation: [3; 16],
            });
            for operation in history {
                let result = manager
                    .runtime_handle()
                    .block_on(root.consensus_node().submit_storage_command(
                        Command::MountReference(operation),
                        StorageProtocol::MountReferences,
                    ))
                    .unwrap();
                let CommandResult::Value(bytes) = result else {
                    panic!("missing target receipt");
                };
                assert_eq!(
                    bincode::deserialize::<Receipt>(&bytes).unwrap(),
                    Receipt {
                        operation,
                        decision: Decision::Accepted
                    }
                );
            }
            manager.shutdown();
        }
        let image = saved_image(&path, compact);
        if compact {
            install_snapshot(&path, &destination.join("mount-snapshot"), &image);
        } else {
            let zone = ZonePersistence::open(&path, "root").unwrap();
            let storage = RaftStorage::open(zone.raft_path()).unwrap();
            let index = image.get_metadata().index;
            let entry = storage.get_entry(index).unwrap().unwrap();
            assert!(matches!(
                Command::from_log_data(&entry.data).unwrap().1,
                Command::MountReference(Operation::Retire { .. })
            ));
            std::fs::write(
                destination.join("mount-entry.pb"),
                entry.write_to_bytes().unwrap(),
            )
            .unwrap();
            std::fs::write(
                destination.join("mount-image.pb"),
                image.write_to_bytes().unwrap(),
            )
            .unwrap();
        }
    }
}

#[tokio::test]
async fn managed_mount_target_founding_rechecks_the_original_configuration() {
    use super::member_preparation::drive;
    let (handle, mut driver, _dir) = node(MembershipPolicy::Managed);
    drive(&mut driver, handle.campaign()).await.unwrap();
    let observed = drive(&mut driver, handle.storage_activation_view())
        .await
        .unwrap();
    for change in [ConfChangeType::AddLearnerNode, ConfChangeType::RemoveNode] {
        drive(&mut driver, handle.propose_conf_change(change, 2, vec![]))
            .await
            .unwrap();
    }
    drive(
        &mut driver,
        handle.prepare_member_reader(MemberReader::MountReferences),
    )
    .await
    .unwrap();
    let original = handle.last_index();
    let (tx, rx) = oneshot::channel();
    let op = Operation::Found { target: [1; 16] };
    handle
        .msg_tx
        .try_send(RaftMsg::ProposeStorage {
            submission: StorageSubmission {
                command: Command::MountReference(op),
                protocol: StorageProtocol::MountReferences,
                configuration: Some(observed),
            },
            tx,
        })
        .unwrap();
    let error = drive(&mut driver, rx).await.unwrap().unwrap_err();
    assert!(
        error.to_string().contains("configuration changed"),
        "{error}"
    );
    assert_eq!(handle.last_index(), original);
    assert!(!driver.mount_target_active);
    assert_eq!(
        drive(&mut driver, handle.commit_mount_reference(op))
            .await
            .unwrap()
            .decision,
        Decision::Accepted
    );
}

#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test]
async fn mount_genesis_append_requires_the_receiving_disk_to_be_prepared() {
    use super::member_preparation::drive;
    let target = [4; 16];
    let open = |directory: &TempDir, config| {
        let store = RedbStore::open(directory.path().join("state")).unwrap();
        ZoneConsensus::new(
            config,
            RaftStorage::open(directory.path()).unwrap(),
            FullStateMachine::new(&store).unwrap(),
            None,
        )
        .unwrap()
    };
    let founder = TempDir::new().unwrap();
    RaftStorage::open(founder.path())
        .unwrap()
        .bootstrap_empty_store(
            1,
            Some(crate::raft::VolumeIdentity::MountTarget(target)),
            None,
        )
        .unwrap();
    let (leader, mut source) = open(
        &founder,
        RaftConfig {
            id: 1,
            ..Default::default()
        },
    );
    drive(&mut source, leader.campaign()).await.unwrap();
    let commit = leader.commit_index();
    assert!(commit >= 2);
    let mut append = Message {
        msg_type: raft::eraftpb::MessageType::MsgAppend,
        from: leader.id(),
        to: 2,
        term: leader.term(),
        commit,
        ..Default::default()
    };
    for index in 1..=commit {
        append
            .entries
            .push(source.raw_node.store().get_entry(index).unwrap().unwrap());
    }

    let joining = RaftConfig {
        id: 2,
        skip_bootstrap: true,
        ..Default::default()
    };
    let original = TempDir::new().unwrap();
    let replacement = TempDir::new().unwrap();
    let reject_unprepared = async |disk: &TempDir| {
        let (member, mut receiver) = open(disk, joining.clone());
        let error = drive(
            &mut receiver,
            member.step_transport(append.clone(), RaftMessageProtocol::Legacy),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, RaftError::Config(ref reason) if reason.contains("mount-reference log")),
            "{error}"
        );
        assert_eq!(receiver.raw_node.store().last_index_impl().unwrap(), 0);
        assert_eq!(receiver.raw_node.store().member_reader_mask().unwrap(), 0);
        assert_eq!(member.applied_index(), 0);
    };
    reject_unprepared(&original).await;
    let (member, mut receiver) = open(&original, joining.clone());
    drive(
        &mut receiver,
        member.prepare_reader_store(MemberReader::MountReferences, true),
    )
    .await
    .unwrap();
    assert_eq!(member.required_member_readers.load(Ordering::Acquire), 0);
    drop((member, receiver));

    let (member, mut receiver) = open(&original, joining.clone());
    assert_eq!(member.required_member_readers.load(Ordering::Acquire), 0);
    drive(
        &mut receiver,
        member.step_transport(append.clone(), RaftMessageProtocol::Legacy),
    )
    .await
    .unwrap();
    assert_eq!(receiver.raw_node.store().last_index_impl().unwrap(), commit);
    assert_eq!(member.applied_index(), commit);
    assert_eq!(
        member
            .state_machine
            .read()
            .await
            .mount_reference_target()
            .unwrap(),
        Some(target)
    );
    assert!(MemberReader::MountReferences
        .included(member.required_member_readers.load(Ordering::Acquire)));

    // Reusing the replica ID does not transfer the prepared reader to a fresh disk.
    reject_unprepared(&replacement).await;
}

#[tokio::test]
async fn managed_mount_target_snapshot_needs_its_own_reader_and_restores_its_grant() {
    use super::member_preparation::drive;
    use raft::Storage as _;
    let target = [4; 16];
    let (handle, mut source, _source_dir) = node(MembershipPolicy::Managed);
    source.set_snapshot_threshold(1);
    drive(&mut source, handle.campaign()).await.unwrap();
    for op in [
        Operation::Found { target },
        Operation::Transfer {
            target,
            change: Change {
                parent: [2; 16],
                sequence: 1,
                generation: 1,
                effect: Effect::Grant { publication: None },
            },
        },
    ] {
        assert_eq!(
            drive(&mut source, handle.commit_mount_reference(op))
                .await
                .unwrap()
                .decision,
            Decision::Accepted
        );
    }
    let image = source
        .raw_node
        .store()
        .snapshot(handle.last_index(), 0)
        .unwrap();
    assert_eq!(image.get_metadata().index, handle.last_index());
    let message = Message {
        msg_type: raft::eraftpb::MessageType::MsgSnapshot,
        snapshot: protobuf::SingularPtrField::some(image.clone()),
        ..Default::default()
    };
    let (receiver, mut driver, _receiver_dir) = node(MembershipPolicy::Managed);
    assert!(receiver
        .validate_step_message(&message, RaftMessageProtocol::ReplicaControlV1)
        .await
        .is_err());
    drive(
        &mut driver,
        receiver.prepare_member_reader(MemberReader::Files),
    )
    .await
    .unwrap();
    assert!(receiver
        .validate_step_message(&message, RaftMessageProtocol::Legacy)
        .await
        .is_err());
    drive(
        &mut driver,
        receiver.prepare_member_reader(MemberReader::MountReferences),
    )
    .await
    .unwrap();
    receiver
        .validate_step_message(&message, RaftMessageProtocol::Legacy)
        .await
        .unwrap();

    // Simulate the crash cut after Raft persisted the image and before application restore.
    for prepared in [false, true] {
        let directory = TempDir::new().unwrap();
        let disk = RaftStorage::open(directory.path()).unwrap();
        if prepared {
            disk.prepare_mount_reference_reader().unwrap();
        }
        disk.apply_snapshot(&image).unwrap();
        let store = RedbStore::open(directory.path().join("state")).unwrap();
        let opened = ZoneConsensus::new(
            handle.config().clone(),
            disk,
            FullStateMachine::new(&store).unwrap(),
            None,
        );
        if !prepared {
            assert!(
                matches!(opened, Err(ref e) if e.to_string().contains("mount-reference storage"))
            );
            assert_eq!(
                FullStateMachine::new(&store).unwrap().last_applied_index(),
                0
            );
            continue;
        }
        let (cold, mut driver) = opened.unwrap();
        drive(&mut driver, cold.campaign()).await.unwrap();
        let receipt = drive(
            &mut driver,
            cold.commit_mount_reference(Operation::Retire {
                target,
                operation: [5; 16],
            }),
        )
        .await
        .unwrap();
        assert_eq!(receipt.decision, Decision::InUse);
    }
}

#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test]
async fn preparing_one_parent_reader_cannot_append_a_declaration_before_activation() {
    use super::member_preparation::drive;
    use crate::raft::mount_parent::{Operation as ParentOp, Parent, Selection, Status};
    let (handle, mut driver, _dir) = node(MembershipPolicy::Managed);
    drive(&mut driver, handle.campaign()).await.unwrap();
    let parent = [1; 16];
    drive(
        &mut driver,
        handle.commit_parent_mount(ParentOp::Found(Parent {
            id: parent,
            zone: "root".into(),
        })),
    )
    .await
    .unwrap();
    drive(
        &mut driver,
        handle.prepare_member_reader(MemberReader::MountDeclarations),
    )
    .await
    .unwrap();
    let operation = ParentOp::Declare {
        parent,
        path: "/team".into(),
        selection: Selection {
            target: [2; 16],
            zone: "team".into(),
            subtree: "/".into(),
            publication: None,
        },
    };
    let last = handle.last_index();
    let error = drive(&mut driver, handle.commit_parent_mount(operation.clone()))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RaftError::ProposalRejected(ref message) if message.contains("has not been activated")),
        "{error}"
    );
    assert_eq!(handle.last_index(), last);
    drive(
        &mut driver,
        handle.commit_parent_mount(ParentOp::EnableDeclarations { parent }),
    )
    .await
    .unwrap();
    assert_eq!(
        drive(&mut driver, handle.commit_parent_mount(operation))
            .await
            .unwrap()
            .status,
        Status::Pending
    );
}

#[cfg(all(feature = "grpc", has_protos))]
#[tokio::test]
async fn prepared_withdrawal_reader_requires_committed_activation_before_append() {
    use super::member_preparation::drive;
    use crate::raft::mount_parent::{Operation as ParentOp, Parent, Status};
    let (node, mut driver, _dir) = node(MembershipPolicy::Managed);
    drive(&mut driver, node.campaign()).await.unwrap();
    let parent = [1; 16];
    drive(
        &mut driver,
        node.commit_parent_mount(ParentOp::Found(Parent {
            id: parent,
            zone: "root".into(),
        })),
    )
    .await
    .unwrap();
    drive(
        &mut driver,
        node.prepare_member_reader(MemberReader::MountWithdrawals),
    )
    .await
    .unwrap();
    let op = ParentOp::Withdraw {
        parent,
        path: "/absent".into(),
        generation: 1,
    };
    let index = node.last_index();
    let error = drive(&mut driver, node.commit_parent_mount(op.clone()))
        .await
        .unwrap_err();
    assert!(
        matches!(error, RaftError::ProposalRejected(ref message) if message.contains("has not been activated")),
        "{error}"
    );
    assert_eq!(node.last_index(), index);
    drive(
        &mut driver,
        node.commit_parent_mount(ParentOp::EnableWithdrawals { parent }),
    )
    .await
    .unwrap();
    assert_eq!(
        drive(&mut driver, node.commit_parent_mount(op))
            .await
            .unwrap()
            .status,
        Status::Occupied
    );
}
