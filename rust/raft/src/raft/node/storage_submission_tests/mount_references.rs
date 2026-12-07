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
