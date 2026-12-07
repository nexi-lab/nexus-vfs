use super::*;
use crate::raft::{Command, MembershipPolicy};
use crate::storage::RedbStore;

const TARGET: Id = [1; 16];
const PARENT: Id = [2; 16];
const OTHER: Id = [3; 16];
const CLOSE: Id = [4; 16];
const GRANT: Effect = Effect::Grant { publication: None };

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
    let mut future = Snapshot::decode(&open).unwrap();
    future.last_applied = 10;
    assert!(state.restore_snapshot(&future.encode().unwrap()).is_err());
    let mut no_floor = Snapshot::decode(&state.snapshot().unwrap()).unwrap();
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
