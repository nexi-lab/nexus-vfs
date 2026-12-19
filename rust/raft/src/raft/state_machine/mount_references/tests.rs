use super::*;
use crate::raft::state_machine::Snapshot;
use crate::raft::{Command, MembershipPolicy};
use crate::storage::RedbStore;

const TARGET: Id = [1; 16];
const PARENT: Id = [2; 16];
const OTHER: Id = [3; 16];
const CLOSE: Id = [4; 16];
const GRANT: Effect = Effect::Grant { publication: None };

#[cfg(all(feature = "grpc", has_protos))]
#[test]
#[ignore = "measures local receipt lookup with increasing active mount grants"]
fn measure_receipt_and_link_count() {
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let store = RedbStore::open(dir.path().join("state")).unwrap();
    let mut state = FullStateMachine::new(&store).unwrap();
    assert_eq!(
        apply(&mut state, Operation::Found { target: TARGET }),
        Decision::Accepted
    );
    let grant = |sequence| Operation::Transfer {
        target: TARGET,
        change: Change {
            parent: PARENT,
            sequence,
            generation: sequence,
            effect: GRANT,
        },
    };
    let mut previous = 0;
    for grants in [1, 128, 1024, 8192, 32768] {
        let txn = store.raw().begin_write().unwrap();
        for seq in previous + 1..=grants {
            state.apply_mount_reference(&txn, &grant(seq)).unwrap();
        }
        txn.commit().unwrap();
        previous = grants;

        let operation = grant(grants);
        let expected = Receipt {
            operation,
            decision: Decision::Accepted,
        };
        let mut samples = [Vec::new(), Vec::new()];
        let mut open_times = Vec::new();
        for i in 0..110 {
            for method in [i % 2, 1 - i % 2] {
                let start = Instant::now();
                let (receipt, count) = if method == 0 {
                    (
                        state.retained_mount_receipt(operation).unwrap().unwrap(),
                        None,
                    )
                } else {
                    let view = state.mount_reference_view().unwrap();
                    let open_nanos = start.elapsed().as_nanos();
                    let (receipt, count) = view.receipt_with_links(operation).unwrap().unwrap();
                    if i >= 10 {
                        open_times.push(open_nanos);
                    }
                    (receipt, Some(count))
                };
                let nanos = start.elapsed().as_nanos();
                assert_eq!(receipt, expected);
                if let Some(count) = count {
                    assert_eq!(count, grants as i64);
                }
                if i >= 10 {
                    samples[method].push(nanos);
                }
            }
        }
        for (lookup, mut times) in ["receipt", "receipt_and_count"].into_iter().zip(samples) {
            times.sort_unstable();
            println!(
                "grants={grants} lookup={lookup} n=100 p50_ns={} p95_ns={}",
                times[49], times[94]
            );
        }
        open_times.sort_unstable();
        println!(
            "grants={grants} lookup=open_view n=100 p50_ns={} p95_ns={}",
            open_times[49], open_times[94]
        );
    }
}

#[cfg(all(feature = "grpc", has_protos))]
#[test]
fn an_open_mount_view_keeps_its_receipt_and_count_across_a_committed_release() {
    let dir = tempfile::tempdir().unwrap();
    let store = RedbStore::open(dir.path().join("state")).unwrap();
    let mut state = FullStateMachine::new(&store).unwrap();
    let granted = transfer(PARENT, 1, GRANT);
    let released = transfer(PARENT, 2, Effect::Release);
    assert_eq!(
        apply(&mut state, Operation::Found { target: TARGET }),
        Decision::Accepted
    );
    assert_eq!(apply(&mut state, granted), Decision::Accepted);
    let before = state.mount_reference_view().unwrap();
    assert_eq!(apply(&mut state, released), Decision::Accepted);
    let after = state.mount_reference_view().unwrap();
    for (view, present, absent, count) in [
        (before, granted, released, 1),
        (after, released, granted, 0),
    ] {
        assert!(view.receipt_with_links(absent).unwrap().is_none());
        assert_eq!(
            view.receipt_with_links(present).unwrap(),
            Some((
                Receipt {
                    operation: present,
                    decision: Decision::Accepted,
                },
                count
            ))
        );
        assert_eq!(view.link_count().unwrap(), count);
    }
}

fn apply(state: &mut FullStateMachine, operation: Operation) -> Decision {
    let idx = state.last_applied_index() + 1;
    match state
        .apply(idx, &Command::MountReference(operation))
        .unwrap()
    {
        CommandResult::Value(bytes) => {
            let receipt: Receipt = bincode::deserialize(&bytes).unwrap();
            assert_eq!(receipt.operation, operation);
            receipt.decision
        }
        other => panic!("unexpected committed result: {other:?}"),
    }
}

fn transfer(parent: Id, sequence: u64, effect: Effect) -> Operation {
    Operation::Transfer {
        target: TARGET,
        change: Change {
            parent,
            sequence,
            generation: 7,
            effect,
        },
    }
}

fn close() -> Operation {
    Operation::Retire {
        target: TARGET,
        operation: CLOSE,
    }
}

#[cfg(all(feature = "grpc", has_protos))]
#[test]
fn private_grants_and_receipts_follow_the_allocation_across_target_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("target");
    let store = RedbStore::open(&path).unwrap();
    let mut state = FullStateMachine::new(&store).unwrap();
    assert_eq!(
        apply(&mut state, Operation::Found { target: TARGET }),
        Decision::Accepted
    );
    let private = |id, sequence, effect| {
        let Operation::Transfer { target, change } = transfer(PARENT, sequence, effect) else {
            unreachable!()
        };
        Operation::PrivateTransfer {
            target,
            change,
            replica: std::num::NonZeroU64::new(id).unwrap(),
        }
    };
    let alice = private(32, 1, GRANT);
    let bob = private(33, 1, GRANT);
    let cluster = transfer(PARENT, 1, GRANT);
    let before = state.last_applied_index();
    let txn = store.raw().begin_write().unwrap();
    assert!(state.apply_mount_reference(&txn, &alice).is_err());
    txn.abort().unwrap();
    assert_eq!(state.last_applied_index(), before);
    state
        .apply(
            before + 1,
            &Command::RequireMemberReader(crate::raft::MemberReader::PrivateMounts),
        )
        .unwrap();
    for operation in [alice, bob, cluster] {
        assert!(state.retained_mount_receipt(operation).unwrap().is_none());
        assert_eq!(apply(&mut state, operation), Decision::Accepted);
    }
    let released = private(32, 2, Effect::Release);
    assert_eq!(apply(&mut state, released), Decision::Accepted);
    let original = state.snapshot().unwrap();
    drop(state);
    drop(store);
    let reopened = RedbStore::open(path).unwrap();
    let mut live = FullStateMachine::new(&reopened).unwrap();
    let clean = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&clean).unwrap();
    let mut readers = crate::raft::StorageReaders {
        mount_references: true,
        ..Default::default()
    };
    assert!(restored
        .restore_snapshot_for_reader(&original, MembershipPolicy::Managed, readers)
        .is_err());
    readers.private_mounts = true;
    restored
        .restore_snapshot_for_reader(&original, MembershipPolicy::Managed, readers)
        .unwrap();
    for target in [&mut live, &mut restored] {
        assert_eq!(
            target.mount_reference_view().unwrap().link_count().unwrap(),
            2
        );
        for (replica, active) in [(Some(32), false), (Some(33), true), (None, true)] {
            assert_eq!(
                target
                    .has_mount_grant(PARENT, 7, replica.and_then(std::num::NonZeroU64::new))
                    .unwrap(),
                active
            );
        }
        assert!(target.retained_mount_receipt(alice).unwrap().is_none());
        for operation in [bob, cluster, released] {
            assert_eq!(
                target.retained_mount_receipt(operation).unwrap(),
                Some(Receipt {
                    operation,
                    decision: Decision::Accepted
                })
            );
        }
        // Replaying the original release after its reply was lost leaves the other grants live.
        assert_eq!(apply(target, released), Decision::Accepted);
        assert_eq!(apply(target, close()), Decision::InUse);
        assert_eq!(
            apply(target, transfer(PARENT, 2, Effect::Release)),
            Decision::Accepted
        );
        assert_eq!(apply(target, close()), Decision::InUse);
        assert_eq!(
            apply(target, private(33, 2, Effect::Release)),
            Decision::Accepted
        );
        assert_eq!(apply(target, close()), Decision::Accepted);
    }
}

#[test]
fn indexed_grants_survive_reopen_and_snapshot_transfer() {
    use Decision::*;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("state");
    let image = {
        let store = RedbStore::open(&path).unwrap();
        let mut state = FullStateMachine::new(&store).unwrap();
        assert_eq!(apply(&mut state, close()), Uninitialized);
        assert_eq!(
            apply(&mut state, Operation::Found { target: TARGET }),
            Accepted
        );
        assert_eq!(apply(&mut state, transfer(PARENT, 1, GRANT)), Accepted);
        assert_eq!(apply(&mut state, transfer(OTHER, 1, GRANT)), Accepted);
        assert_eq!(
            apply(&mut state, transfer(PARENT, 2, Effect::Release)),
            Accepted
        );
        assert_eq!(apply(&mut state, transfer(PARENT, 1, GRANT)), Superseded);
        assert_eq!(apply(&mut state, close()), InUse);
        assert!(state
            .validate_membership_policy(MembershipPolicy::Managed)
            .is_err());
        state.snapshot().unwrap()
    };
    let reopened = RedbStore::open(&path).unwrap();
    let mut original = FullStateMachine::new(&reopened).unwrap();
    let other = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&other).unwrap();
    restored.restore_snapshot(&image).unwrap();
    for state in [&mut restored, &mut original] {
        assert_eq!(state.last_applied_index(), 7);
        assert_eq!(apply(state, close()), InUse);
        assert_eq!(
            apply(state, transfer(OTHER, 3, Effect::Release)),
            SequenceGap
        );
        assert_eq!(
            apply(state, transfer(OTHER, 1, Effect::Release)),
            SequenceConflict
        );
        assert_eq!(apply(state, transfer(OTHER, 2, Effect::Release)), Accepted);
        assert_eq!(apply(state, close()), Accepted);
        assert_eq!(
            apply(
                state,
                Operation::Retire {
                    target: TARGET,
                    operation: PARENT
                }
            ),
            Closed
        );
        assert_eq!(apply(state, transfer(OTHER, 3, GRANT)), Closed);
        assert_eq!(apply(state, transfer(OTHER, 3, GRANT)), Closed);
        assert_eq!(apply(state, transfer(OTHER, 4, Effect::Release)), Accepted);
        assert_eq!(apply(state, close()), Accepted);
        assert_eq!(
            apply(state, Operation::Found { target: OTHER }),
            WrongTarget
        );
        assert_eq!(apply(state, Operation::Found { target: TARGET }), Accepted);
        assert_eq!(apply(state, transfer(PARENT, 3, GRANT)), Closed);
    }
    drop(original);
    drop(reopened);
    let reopened = RedbStore::open(path).unwrap();
    let mut final_state = FullStateMachine::new(&reopened).unwrap();
    assert_eq!(apply(&mut final_state, close()), Accepted);
    assert_eq!(apply(&mut final_state, transfer(PARENT, 3, GRANT)), Closed);
}

#[test]
fn publication_refusal_is_consumed_and_replayed_even_if_selection_changes() {
    use Decision::*;
    let store = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&store).unwrap();
    assert_eq!(
        apply(&mut state, Operation::Found { target: TARGET }),
        Accepted
    );
    let selection = Effect::Grant {
        publication: Some(OTHER),
    };
    let change = Change {
        parent: PARENT,
        sequence: 1,
        generation: 7,
        effect: selection,
    };
    assert_eq!(
        apply(
            &mut state,
            Operation::Transfer {
                target: OTHER,
                change
            }
        ),
        WrongTarget
    );
    assert_eq!(
        apply(&mut state, transfer(PARENT, 1, selection)),
        PublicationMismatch
    );
    // Install the real publication fact in its owning table between retries.
    state
        .file_versions
        .set(
            file_format::ZONE_PUBLICATION,
            &bincode::serialize(&file_format::FileActivation {
                manifest: [0; 32],
                lineage: OTHER,
            })
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut state, transfer(PARENT, 1, selection)),
        PublicationMismatch
    );
    assert_eq!(apply(&mut state, transfer(PARENT, 2, selection)), Accepted);
    assert_eq!(apply(&mut state, close()), InUse);
}

#[test]
fn rollback_cannot_reopen_a_retired_target_or_edit_it_through_metadata() {
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    let legacy = state.snapshot().unwrap();
    assert_eq!(
        apply(&mut state, Operation::Found { target: TARGET }),
        Decision::Accepted
    );
    let open = state.snapshot().unwrap();
    assert_eq!(apply(&mut state, close()), Decision::Accepted);
    assert!(state.restore_snapshot(&legacy).is_err());
    assert!(state.restore_snapshot(&open).is_err());
    let mut future = Snapshot::<Vec<u8>>::decode(&open).unwrap();
    future.last_applied = 10;
    assert!(state.restore_snapshot(&future.encode().unwrap()).is_err());
    let mut no_floor = Snapshot::<Vec<u8>>::decode(&state.snapshot().unwrap()).unwrap();
    no_floor
        .control_state
        .remove(&String::from_utf8(super::super::storage_admission::requirement_key()).unwrap());
    assert!(state.restore_snapshot(&no_floor.encode().unwrap()).is_err());
    let delete = Command::DeleteControlState {
        namespace: NAMESPACE.to_owned(),
        key: "lifecycle".into(),
    };
    assert!(state.apply_local(&delete).is_err());
    assert!(matches!(
        state.apply(3, &delete).unwrap(),
        CommandResult::Error(_)
    ));
    assert_eq!(
        apply(&mut state, transfer(PARENT, 1, GRANT)),
        Decision::Closed
    );
}

#[test]
fn target_reader_floor_composes_with_other_storage_in_either_order() {
    use super::super::storage_admission::{requirement_key, StorageFormat};
    for mount_first in [true, false] {
        let db = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        let found = Operation::Found { target: TARGET };
        if mount_first {
            assert_eq!(apply(&mut state, found), Decision::Accepted);
        }
        let txn = state.control_state.raw_db().begin_write().unwrap();
        state
            .require_storage_format_in_txn(&txn, StorageFormat::SignedCrl)
            .unwrap();
        txn.commit().unwrap();
        if !mount_first {
            assert_eq!(apply(&mut state, found), Decision::Accepted);
        }
        let floor = state
            .control_state
            .get(&requirement_key())
            .unwrap()
            .unwrap();
        assert_eq!(floor, b"mount-references-v1\0signed-crl-control-v1");
        assert_eq!(
            StorageFormat::decode(Some(&floor)).unwrap(),
            Some(StorageFormat::SignedCrl)
        );
        assert_eq!(
            state
                .validate_membership_policy(MembershipPolicy::FixedLocal)
                .is_ok(),
            cfg!(all(feature = "grpc", has_protos))
        );
        assert!(state
            .validate_membership_policy(MembershipPolicy::Managed)
            .is_err());
    }
}

#[test]
fn retained_decisions_match_target_sequence_generation_effect_and_retirement_id() {
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    let found = Operation::Found { target: TARGET };
    let grant = transfer(PARENT, 1, GRANT);
    let release = transfer(PARENT, 2, Effect::Release);
    let lookup = |sm: &FullStateMachine, op| {
        sm.retained_mount_receipt(op).unwrap().map(|r| {
            assert_eq!(r.operation, op);
            r.decision
        })
    };
    assert_eq!(lookup(&sm, found), None);
    assert_eq!(apply(&mut sm, found), Decision::Accepted);
    assert_eq!(apply(&mut sm, grant), Decision::Accepted);
    assert_eq!(lookup(&sm, grant), Some(Decision::Accepted));
    let Operation::Transfer { change, .. } = grant else {
        unreachable!()
    };
    for mismatch in [
        Operation::Transfer {
            target: OTHER,
            change,
        },
        Operation::Transfer {
            target: TARGET,
            change: Change {
                generation: 15,
                ..change
            },
        },
        transfer(OTHER, 1, GRANT),
        transfer(PARENT, 1, Effect::Release),
        release,
    ] {
        assert_eq!(lookup(&sm, mismatch), None);
    }
    assert_eq!(apply(&mut sm, close()), Decision::InUse);
    assert_eq!(lookup(&sm, close()), None);
    assert_eq!(apply(&mut sm, release), Decision::Accepted);
    assert_eq!(lookup(&sm, grant), None);
    assert_eq!(apply(&mut sm, close()), Decision::Accepted);
    assert_eq!(lookup(&sm, close()), Some(Decision::Accepted));
    assert_eq!(
        lookup(
            &sm,
            Operation::Retire {
                target: TARGET,
                operation: OTHER
            }
        ),
        None
    );
    let refused = transfer(OTHER, 1, GRANT);
    assert_eq!(apply(&mut sm, refused), Decision::Closed);
    assert_eq!(lookup(&sm, refused), Some(Decision::Closed));
}

#[cfg(all(feature = "grpc", has_protos))]
#[test]
fn original_target_snapshot_preserves_custody_and_unresolved_mounts() {
    let owned = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&owned).unwrap();
    let enroll = Operation::EnrollOriginal {
        target: TARGET,
        backup: [11; 32],
    };
    let found = Operation::Found { target: TARGET };
    let readers = crate::raft::StorageReaders {
        mount_references: true,
        original_mount_target: true,
        ..Default::default()
    };
    assert_eq!(apply(&mut sm, enroll), Decision::Accepted);
    assert_eq!(apply(&mut sm, found), Decision::OriginMismatch);
    assert_eq!(sm.retained_mount_receipt(found).unwrap(), None);
    for op in [
        transfer(PARENT, 1, GRANT),
        transfer(PARENT, 2, Effect::Release),
    ] {
        assert_eq!(apply(&mut sm, op), Decision::Accepted);
    }
    assert_eq!(sm.mount_reference_view().unwrap().link_count().unwrap(), 0);
    let snapshot = sm.snapshot().unwrap();
    let restored_db = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&restored_db).unwrap();
    assert!(restored
        .restore_snapshot_for_reader(
            &snapshot,
            MembershipPolicy::Managed,
            crate::raft::StorageReaders {
                original_mount_target: false,
                ..readers
            }
        )
        .is_err());
    restored
        .restore_snapshot_for_reader(&snapshot, MembershipPolicy::Managed, readers)
        .unwrap();
    for live in [&mut sm, &mut restored] {
        assert_eq!(apply(live, enroll), Decision::Accepted);
        assert_eq!(
            apply(
                live,
                Operation::EnrollOriginal {
                    target: TARGET,
                    backup: [12; 32]
                }
            ),
            Decision::OriginMismatch
        );
        assert_eq!(apply(live, close()), Decision::OriginalReferencesUnresolved);
    }
    let provenance = String::from_utf8(key(ORIGINAL_BACKUP)).unwrap();
    for corruption in [None, Some(vec![0; 31]), Some(vec![0; 32])] {
        let mut altered = Snapshot::<Vec<u8>>::decode(&snapshot).unwrap();
        altered.last_applied = restored.last_applied_index() + 1;
        if let Some(value) = corruption {
            altered.control_state.insert(provenance.clone(), value);
        } else {
            altered.control_state.remove(&provenance);
        }
        assert!(restored
            .restore_snapshot_for_reader(
                &altered.encode().unwrap(),
                MembershipPolicy::Managed,
                readers
            )
            .is_err());
    }
    let fresh = RedbStore::open_temporary().unwrap();
    let mut ordinary = FullStateMachine::new(&fresh).unwrap();
    assert_eq!(apply(&mut ordinary, found), Decision::Accepted);
    assert!(ordinary
        .restore_snapshot_for_reader(&snapshot, MembershipPolicy::Managed, readers)
        .is_err());
    assert_eq!(apply(&mut ordinary, enroll), Decision::OriginMismatch);
    assert_eq!(apply(&mut ordinary, close()), Decision::Accepted);
}

#[cfg(all(feature = "grpc", has_protos))]
#[test]
fn original_parent_adoption_moves_one_count_per_committed_reference() {
    use crate::raft::{MemberReader, StorageReaders};
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    sm.metadata
        .set(I_LINKS_COUNT_KEY.as_bytes(), &2i64.to_be_bytes())
        .unwrap();
    let enroll = Operation::EnrollOriginal {
        target: TARGET,
        backup: [11; 32],
    };
    assert_eq!(apply(&mut sm, enroll), Decision::Accepted);
    sm.apply(
        sm.last_applied_index() + 1,
        &Command::RequireMemberReader(MemberReader::OriginalMountAdoption),
    )
    .unwrap();
    let first = transfer(PARENT, 1, Effect::Adopt);
    assert_eq!(apply(&mut sm, first), Decision::Accepted);
    assert_eq!(apply(&mut sm, first), Decision::Accepted);
    let readers = StorageReaders {
        mount_references: true,
        original_mount_target: true,
        original_mount_adoption: true,
        ..Default::default()
    };
    let snapshot = sm.snapshot().unwrap();
    let restored_db = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&restored_db).unwrap();
    assert!(restored
        .restore_snapshot_for_reader(
            &snapshot,
            MembershipPolicy::Managed,
            StorageReaders {
                original_mount_adoption: false,
                ..readers
            }
        )
        .is_err());
    restored
        .restore_snapshot_for_reader(&snapshot, MembershipPolicy::Managed, readers)
        .unwrap();
    for state in [&mut sm, &mut restored] {
        let count = |s: &FullStateMachine| s.mount_reference_view().unwrap().link_count().unwrap();
        assert_eq!(apply(state, first), Decision::Accepted);
        assert_eq!(count(state), 2);
        assert_eq!(apply(state, transfer(OTHER, 1, GRANT)), Decision::Accepted);
        assert_eq!(count(state), 3);
        assert_eq!(
            apply(state, transfer(PARENT, 2, Effect::Release)),
            Decision::Accepted
        );
        assert_eq!(count(state), 2);
        assert_eq!(
            apply(state, transfer(CLOSE, 1, Effect::Adopt)),
            Decision::Accepted
        );
        assert_eq!(count(state), 2);
        assert_eq!(
            apply(state, transfer([77; 16], 1, Effect::Adopt)),
            Decision::OriginMismatch
        );
        assert_eq!(count(state), 2);
        assert_eq!(
            apply(state, close()),
            Decision::OriginalReferencesUnresolved
        );
    }
}

#[cfg(all(feature = "grpc", has_protos))]
#[test]
fn original_mount_reconciliation_recovers_a_missing_count_without_rewriting_receipts() {
    use crate::raft::{MemberReader, StorageReaders};
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    assert_eq!(
        apply(
            &mut state,
            Operation::EnrollOriginal {
                target: TARGET,
                backup: [11; 32]
            }
        ),
        Decision::Accepted
    );
    let select = |s: &mut FullStateMachine, reader| {
        assert!(matches!(
            s.apply(
                s.last_applied_index() + 1,
                &Command::RequireMemberReader(reader)
            )
            .unwrap(),
            CommandResult::Success
        ));
    };
    select(&mut state, MemberReader::OriginalMountAdoption);
    let declined = transfer(PARENT, 1, Effect::Adopt);
    assert_eq!(apply(&mut state, declined), Decision::OriginMismatch);
    select(&mut state, MemberReader::OriginalMountReconciliation);
    // Selecting a new reader leaves a committed refusal intact.
    assert_eq!(apply(&mut state, declined), Decision::OriginMismatch);
    let confirmed = transfer(PARENT, 2, Effect::Adopt);
    assert_eq!(apply(&mut state, confirmed), Decision::Accepted);
    assert_eq!(
        state.mount_reference_view().unwrap().link_count().unwrap(),
        1
    );

    let saved = state.snapshot().unwrap();
    let destination = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&destination).unwrap();
    let readers = StorageReaders {
        mount_references: true,
        original_mount_target: true,
        original_mount_adoption: true,
        ..Default::default()
    };
    assert!(restored
        .restore_snapshot_for_reader(&saved, MembershipPolicy::Managed, readers)
        .is_err());
    restored
        .restore_snapshot_for_reader(
            &saved,
            MembershipPolicy::Managed,
            StorageReaders {
                original_mount_reconciliation: true,
                ..readers
            },
        )
        .unwrap();
    assert_eq!(apply(&mut restored, confirmed), Decision::Accepted);
    assert_eq!(
        restored
            .mount_reference_view()
            .unwrap()
            .link_count()
            .unwrap(),
        1
    );
    assert_eq!(
        apply(&mut restored, close()),
        Decision::OriginalReferencesUnresolved
    );
    // A new request for a generation that already owns a grant cannot mint another.
    assert_eq!(
        apply(&mut restored, transfer(PARENT, 3, Effect::Adopt)),
        Decision::OriginMismatch
    );

    for (sequence, raw) in [(1, vec![0xff]), (2, (-1i64).to_be_bytes().to_vec())] {
        restored
            .metadata
            .set(I_LINKS_COUNT_KEY.as_bytes(), &raw)
            .unwrap();
        assert_eq!(
            apply(&mut restored, transfer(OTHER, sequence, Effect::Adopt)),
            Decision::OriginMismatch
        );
        assert_eq!(
            restored.metadata.get(I_LINKS_COUNT_KEY.as_bytes()).unwrap(),
            Some(raw)
        );
    }
}

#[test]
fn a_compatible_volume_cannot_acquire_a_clean_ledger_via_apply_or_snapshot() {
    use crate::raft::state_machine::volume_identity;
    let db = RedbStore::open_temporary().unwrap();
    let mut original = FullStateMachine::new(&db).unwrap();
    original.apply(2, &volume_identity::found(TARGET)).unwrap();
    let retained = original.snapshot().unwrap();
    let bare = Operation::Found { target: TARGET };
    assert_eq!(apply(&mut original, bare), Decision::OriginMismatch);
    assert_eq!(original.founding_volume().unwrap(), Some(TARGET));
    assert_eq!(original.mount_reference_target().unwrap(), None);

    let other = RedbStore::open_temporary().unwrap();
    let mut native = FullStateMachine::new(&other).unwrap();
    // A valid native snapshot with the same UUID and a newer applied index.
    assert_eq!(apply(&mut native, bare), Decision::Accepted);
    assert_eq!(
        apply(&mut native, transfer(PARENT, 1, GRANT)),
        Decision::Accepted
    );
    assert_eq!(
        apply(&mut native, transfer(PARENT, 2, Effect::Release)),
        Decision::Accepted
    );
    assert_eq!(apply(&mut native, close()), Decision::Accepted);
    let image = native.snapshot().unwrap();
    let readers = crate::raft::StorageReaders {
        mount_references: true,
        original_mount_target: true,
        ..Default::default()
    };
    let fresh = RedbStore::open_temporary().unwrap();
    FullStateMachine::new(&fresh)
        .unwrap()
        .restore_snapshot_for_reader(&image, MembershipPolicy::Managed, readers)
        .unwrap();
    let refused = original
        .restore_snapshot_for_reader(&image, MembershipPolicy::Managed, readers)
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("snapshot lacks original mount enrollment"),
        "{refused}"
    );
    assert_eq!(original.founding_volume().unwrap(), Some(TARGET));
    assert!(original.retained_mount_receipt(close()).unwrap().is_none());

    let db = RedbStore::open_temporary().unwrap();
    let mut replica = FullStateMachine::new(&db).unwrap();
    replica.restore_snapshot(&retained).unwrap();
    let enroll = Operation::EnrollOriginal {
        target: TARGET,
        backup: [8; 32],
    };
    assert_eq!(apply(&mut original, enroll), Decision::Accepted);
    replica
        .restore_snapshot_for_reader(
            &original.snapshot().unwrap(),
            MembershipPolicy::Managed,
            readers,
        )
        .unwrap();
    assert_eq!(
        replica
            .retained_mount_receipt(enroll)
            .unwrap()
            .unwrap()
            .decision,
        Decision::Accepted
    );
    assert_eq!(
        apply(&mut replica, close()),
        Decision::OriginalReferencesUnresolved
    );
}

#[test]
fn founding_grants_survive_a_snapshot_and_original_enrollment_without_authorizing_retirement() {
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    let enable = Operation::EnableFoundingGrants { target: TARGET };
    let grant = transfer(PARENT, 1, GRANT);
    assert_eq!(apply(&mut state, enable), Decision::Uninitialized);
    state
        .apply(2, &super::super::volume_identity::found(TARGET))
        .unwrap();
    assert_eq!(
        apply(
            &mut state,
            Operation::EnableFoundingGrants { target: OTHER }
        ),
        Decision::WrongTarget
    );
    assert_eq!(apply(&mut state, grant), Decision::Uninitialized);
    assert_eq!(apply(&mut state, enable), Decision::Accepted);
    assert_eq!(apply(&mut state, grant), Decision::Accepted);
    assert_eq!(state.founding_volume().unwrap(), Some(TARGET));
    assert!(state.mount_reference_target().unwrap().is_none());
    let cut = state.snapshot().unwrap();
    let db = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&db).unwrap();
    let readers = crate::raft::StorageReaders {
        mount_references: true,
        ..Default::default()
    };
    assert!(restored
        .restore_snapshot_for_reader(&cut, MembershipPolicy::Managed, readers)
        .is_err());
    restored
        .restore_snapshot_for_reader(
            &cut,
            MembershipPolicy::Managed,
            crate::raft::StorageReaders {
                founding_mount_grants: true,
                ..readers
            },
        )
        .unwrap();
    for live in [&mut state, &mut restored] {
        assert_eq!(live.grant_target().unwrap(), Some(TARGET));
        assert_eq!(
            live.retained_mount_receipt(grant)
                .unwrap()
                .unwrap()
                .decision,
            Decision::Accepted
        );
        assert_eq!(
            apply(live, transfer(PARENT, 2, Effect::Release)),
            Decision::Accepted
        );
        assert_eq!(apply(live, close()), Decision::OriginalReferencesUnresolved);
        let grant = transfer(OTHER, 1, GRANT);
        assert_eq!(apply(live, grant), Decision::Accepted);
        assert_eq!(
            apply(
                live,
                Operation::EnrollOriginal {
                    target: TARGET,
                    backup: [6; 32]
                }
            ),
            Decision::Accepted
        );
        assert_eq!(live.mount_reference_target().unwrap(), Some(TARGET));
        assert_eq!(live.founding_volume().unwrap(), None);
        for op in [enable, grant] {
            assert_eq!(
                live.retained_mount_receipt(op).unwrap().unwrap().decision,
                Decision::Accepted
            );
        }
        assert_eq!(apply(live, close()), Decision::OriginalReferencesUnresolved);
    }
}
