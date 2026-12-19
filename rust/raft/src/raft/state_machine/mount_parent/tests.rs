mod cost;
mod replacement;

use super::*;
use crate::{
    raft::{
        mount_references::{Change, Effect, Operation as Target},
        Command, CommandResult, FullStateMachine, StateMachine,
    },
    storage::RedbStore,
};
const P: Id = [1; 16];
const T: Id = [2; 16];

fn owner() -> Parent {
    Parent {
        id: P,
        zone: "root".into(),
    }
}
fn mount(path: &str) -> Intent {
    Intent::Mount {
        path: path.into(),
        selection: Selection {
            target: T,
            zone: "library".into(),
            subtree: "/docs".into(),
            publication: Some([9; 16]),
        },
    }
}
fn accept(id: &str, intent: Intent) -> Operation {
    Operation::Accept {
        parent: P,
        operation_id: id.into(),
        intent,
    }
}
fn apply(sm: &mut FullStateMachine, op: Operation) -> Outcome {
    match sm
        .apply(
            sm.last_applied_index() + 1,
            &Command::ParentMount(Box::new(op)),
        )
        .unwrap()
    {
        CommandResult::ParentMount(outcome) => outcome,
        other => panic!("unexpected committed result {other:?}"),
    }
}
fn settle(sm: &mut FullStateMachine, operation: Target, decision: Decision) -> Outcome {
    apply(
        sm,
        Operation::Settle(Receipt {
            operation,
            decision,
        }),
    )
}

#[test]
fn subtree_scan_rejects_an_invalid_key_only_under_the_requested_directory() {
    let store = RedbStore::open_temporary().unwrap();
    let sm = FullStateMachine::new(&store).unwrap();
    sm.metadata.set(b"/docs", b"dir").unwrap();
    sm.metadata.set(b"/docs/a", b"file").unwrap();
    sm.metadata.set(b"/docs-archive/\xff", b"bad").unwrap();
    let mut paths = Vec::new();
    sm.namespace_view()
        .unwrap()
        .visit_subtree("/docs", |path, _| {
            paths.push(path.to_owned());
            Ok(())
        })
        .unwrap();
    assert_eq!(paths, ["/docs", "/docs/a"]);
    sm.metadata.set(b"/docs/\xff", b"bad").unwrap();
    let error = sm
        .namespace_view()
        .unwrap()
        .visit_subtree("/docs", |_, _| Ok(()))
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("invalid metadata path under '/docs/'"));
}

#[test]
fn reservations_recover_in_order_and_show_only_settled_grants() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("parent");
    let (original, first_gen, second) = {
        let store = RedbStore::open(&db).unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        assert_eq!(
            apply(&mut sm, Operation::Found(owner())).status,
            Status::Founded
        );
        let first = apply(&mut sm, accept("first", mount("/shelf")));
        assert_eq!(first.status, Status::Pending);
        let again = apply(&mut sm, accept("same-choice", mount("/shelf")));
        assert_eq!(again.generation, first.generation);
        let next = apply(&mut sm, accept("next", mount("/index")));
        assert_ne!(next.generation, first.generation);
        assert_eq!(
            apply(&mut sm, accept("first", mount("/changed"))).status,
            Status::RequestConflict
        );
        assert!(sm.get_metadata("/shelf").unwrap().is_none());
        (
            sm.pending_mount_transfer(T, "library").unwrap().unwrap(),
            first.generation.unwrap(),
            next.generation.unwrap(),
        )
    };
    let store = RedbStore::open(&db).unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    let early = Target::Transfer {
        target: T,
        change: Change {
            parent: P,
            generation: second,
            sequence: 2,
            effect: Effect::Grant {
                publication: Some([9; 16]),
            },
        },
    };
    assert_eq!(
        settle(&mut sm, early, Decision::Accepted).status,
        Status::UnmatchedReceipt
    );
    assert_eq!(
        sm.pending_mount_transfer(T, "library").unwrap(),
        Some(original)
    );
    let Target::Transfer { change, .. } = original else {
        unreachable!()
    };
    for wrong in [
        Target::Transfer {
            target: [8; 16],
            change,
        },
        Target::Transfer {
            target: T,
            change: Change {
                parent: [8; 16],
                ..change
            },
        },
        Target::Transfer {
            target: T,
            change: Change {
                effect: Effect::Release,
                ..change
            },
        },
        Target::Transfer {
            target: T,
            change: Change {
                generation: first_gen + 1,
                ..change
            },
        },
    ] {
        assert_eq!(
            settle(&mut sm, wrong, Decision::Accepted).status,
            Status::UnmatchedReceipt
        );
    }
    assert_eq!(
        settle(&mut sm, original, Decision::SequenceGap).status,
        Status::UnmatchedReceipt
    );
    assert!(sm.get_metadata("/shelf").unwrap().is_none());
    let snapshot = sm.snapshot().unwrap();
    let other = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&other).unwrap();
    restored.restore_snapshot(&snapshot).unwrap();
    for source in [&mut sm, &mut restored] {
        assert_eq!(
            source.pending_mount_transfer(T, "library").unwrap(),
            Some(original)
        );
        assert_eq!(
            settle(source, original, Decision::Accepted).status,
            Status::Mounted
        );
        assert_eq!(
            apply(source, accept("same-choice", mount("/shelf"))).status,
            Status::Mounted
        );
        let bytes = source.get_metadata("/shelf").unwrap().unwrap();
        let row = crate::zone_manager::decode_file_metadata(&bytes).unwrap();
        assert_eq!(
            (row.target_zone_id.as_str(), row.target_subtree.as_str()),
            ("library", "/docs")
        );
        assert_eq!(
            source.pending_mount_transfer(T, "library").unwrap(),
            Some(early)
        );
        assert_eq!(
            settle(source, early, Decision::PublicationMismatch).status,
            Status::TargetRefused(Decision::PublicationMismatch)
        );
        assert!(source.get_metadata("/index").unwrap().is_none());
        let before_withdrawal = source.namespace_view().unwrap();
        let exported = before_withdrawal
            .routed_slot("root", "/shelf", None)
            .unwrap()
            .unwrap();
        assert_eq!(exported.target.subtree, "/docs");
        assert_eq!(exported.target.publication, Some([9; 16]));
        let unlink = Intent::Unmount {
            path: "/shelf".into(),
        };
        assert_eq!(
            apply(source, accept("unlink", unlink.clone())).status,
            Status::Pending
        );
        let after = crate::zone_manager::decode_file_metadata(
            &source.get_metadata("/shelf").unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(after.entry_type, crate::zone_manager::DT_DIR);
        assert!(!source
            .ec_state_snapshot()
            .unwrap()
            .iter()
            .any(|cmd| { matches!(cmd, Command::SetMetadata { key, .. } if key == "/shelf") }));
        let release = source
            .pending_mount_transfer(T, "library")
            .unwrap()
            .unwrap();
        assert_eq!(
            apply(source, accept("too-soon", mount("/shelf"))).status,
            Status::Occupied
        );
        assert_eq!(
            settle(source, release, Decision::Accepted).status,
            Status::Unmounted
        );
        // Selecting the next hop uses the same applied view as the incoming grant.
        let read_shelf = |view: &crate::raft::NamespaceView| {
            view.routed_slot("root", "/shelf", Some(("library", "/docs")))
        };
        assert_eq!(
            read_shelf(&before_withdrawal).unwrap().unwrap().generation,
            first_gen
        );
        assert!(matches!(
            read_shelf(&source.namespace_view().unwrap()),
            Err(crate::raft::RaftError::InvalidState(_))
        ));
        drop(before_withdrawal);
        assert_eq!(
            apply(source, accept("new", mount("/shelf"))).status,
            Status::Pending
        );
        assert_eq!(
            apply(source, accept("too-soon", mount("/shelf"))).status,
            Status::Occupied
        );
        assert_eq!(
            apply(source, accept("unlink", unlink)).status,
            Status::Unmounted
        );
        assert_eq!(
            apply(source, accept("first", mount("/shelf"))).generation,
            Some(first_gen)
        );
        assert_ne!(
            source.pending_mount_transfer(T, "library").unwrap(),
            Some(original)
        );
        assert_eq!(
            settle(source, original, Decision::Accepted).status,
            Status::UnmatchedReceipt
        );
    }
}

#[test]
fn parent_authority_rejects_legacy_mount_writers_and_keeps_unrelated_writes_available() {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    let forged = Command::SetMetadata {
        key: "/outside".into(),
        value: crate::zone_manager::encode_mount_metadata("/outside", "root", "library", "/"),
    };
    assert!(matches!(
        sm.apply(1, &forged).unwrap(),
        CommandResult::Success
    ));
    assert_eq!(
        apply(&mut sm, Operation::Found(owner())).status,
        Status::Occupied
    );
    sm.apply(
        3,
        &Command::DeleteMetadata {
            key: "/outside".into(),
        },
    )
    .unwrap();
    assert_eq!(
        apply(&mut sm, Operation::Found(owner())).status,
        Status::Founded
    );
    assert!(matches!(
        sm.apply(5, &forged).unwrap(),
        CommandResult::Error(_)
    ));
    let reserved = apply(&mut sm, accept("reserve", mount("/docs/one")));
    assert_eq!(reserved.status, Status::Pending);
    for path in ["/docs/one", "/docs", "/docs/one/hidden"] {
        let overwrite = Command::SetMetadata {
            key: path.into(),
            value: b"ordinary".to_vec(),
        };
        assert!(sm.apply_local(&overwrite).is_err());
        assert!(matches!(
            sm.apply(sm.last_applied_index() + 1, &overwrite).unwrap(),
            CommandResult::Error(_)
        ));
    }
    assert_eq!(
        apply(&mut sm, accept("ancestor", mount("/docs"))).status,
        Status::Occupied
    );
    assert_eq!(
        apply(&mut sm, accept("descendant", mount("/docs/one/nested"))).status,
        Status::Occupied
    );
    let adjacent = Command::SetMetadata {
        key: "/docs/onetwo".into(),
        value: b"ordinary".to_vec(),
    };
    assert!(matches!(
        sm.apply(sm.last_applied_index() + 1, &adjacent).unwrap(),
        CommandResult::Success
    ));
}

#[test]
fn snapshot_and_reader_admission_preserve_the_original_parent_and_independent_targets() {
    use crate::raft::{MembershipPolicy, StorageReaders};
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    let empty = sm.snapshot().unwrap();
    assert_eq!(
        apply(&mut sm, Operation::Found(owner())).status,
        Status::Founded
    );
    let snapshot = sm.snapshot().unwrap();
    assert!(sm.restore_snapshot(&empty).is_err());
    assert_eq!(sm.mount_parent_identity().unwrap(), Some(owner()));
    let unqualified = StorageReaders {
        mount_references: true,
        ..Default::default()
    };
    assert!(sm
        .validate_storage_reader(MembershipPolicy::Managed, unqualified)
        .is_err());
    assert!(sm
        .validate_snapshot_reader(&snapshot, MembershipPolicy::Managed, unqualified)
        .is_err());
    let prepared = StorageReaders {
        parent_mounts: true,
        ..Default::default()
    };
    sm.validate_storage_reader(MembershipPolicy::Managed, prepared)
        .unwrap();
    sm.validate_snapshot_reader(&snapshot, MembershipPolicy::Managed, prepared)
        .unwrap();
    let other_db = RedbStore::open_temporary().unwrap();
    let mut other = FullStateMachine::new(&other_db).unwrap();
    let replacement = Parent {
        id: [8; 16],
        ..owner()
    };
    apply(&mut other, Operation::Found(replacement.clone()));
    assert!(sm.restore_snapshot(&other.snapshot().unwrap()).is_err());
    assert_eq!(sm.mount_parent_identity().unwrap(), Some(owner()));
    let first = apply(&mut sm, accept("first", mount("/first")));
    let mut different = mount("/second");
    let Intent::Mount { selection, .. } = &mut different else {
        unreachable!()
    };
    selection.target = [7; 16];
    apply(&mut sm, accept("second", different));
    let second = sm
        .pending_mount_transfer([7; 16], "library")
        .unwrap()
        .unwrap();
    assert_eq!(
        settle(&mut sm, second, Decision::Accepted).status,
        Status::Mounted
    );
    assert_eq!(
        apply(&mut sm, accept("first", mount("/first"))).generation,
        first.generation
    );
    assert!(sm.get_metadata("/first").unwrap().is_none());
    assert!(sm.get_metadata("/second").unwrap().is_some());
    let adjacent = Command::SetMetadata {
        key: "/second-user".into(),
        value: b"ordinary".to_vec(),
    };
    sm.apply(sm.last_applied_index() + 1, &adjacent).unwrap();
    let snapshot = sm.ec_state_snapshot().unwrap();
    assert!(snapshot
        .iter()
        .any(|cmd| matches!(cmd, Command::SetMetadata {key, ..} if key == "/second-user")));
    assert!(!snapshot
        .iter()
        .any(|cmd| matches!(cmd, Command::SetMetadata {key, ..} if key == "/second")));
}

#[test]
fn public_receipts_follow_the_original_generation_across_release_and_snapshot() {
    use crate::raft::state_machine::Snapshot;
    use crate::raft::{MembershipPolicy, StorageReaders};

    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    apply(&mut sm, Operation::Found(owner()));
    let mut earlier = Snapshot::<Vec<u8>>::decode(&sm.snapshot().unwrap()).unwrap();
    let first = mount("/books");
    let id = apply(&mut sm, accept("publish", first.clone()))
        .generation
        .unwrap();
    let release = Intent::UnmountAt {
        path: "/books".into(),
        generation: Some(id),
    };
    assert_eq!(
        apply(&mut sm, accept("release", release.clone())).status,
        Status::Invalid
    );
    apply(&mut sm, Operation::EnableReceipts { parent: P });
    let operation = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    let receipt = Receipt {
        operation,
        decision: Decision::Accepted,
    };
    assert_eq!(
        apply(&mut sm, Operation::Settle(receipt.clone())).status,
        Status::Invalid
    );
    assert_eq!(
        apply(
            &mut sm,
            Operation::SettleObserved {
                receipt: receipt.clone(),
                links: 0
            }
        )
        .status,
        Status::Invalid
    );
    assert!(sm.get_metadata("/books").unwrap().is_none());
    assert_eq!(
        apply(&mut sm, Operation::SettleObserved { receipt, links: 7 }).status,
        Status::Mounted
    );
    assert_eq!(
        apply(&mut sm, accept("release", release.clone())).status,
        Status::Pending
    );
    let operation = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    let receipt = Receipt {
        operation,
        decision: Decision::Accepted,
    };
    assert_eq!(
        apply(&mut sm, Operation::SettleObserved { receipt, links: 6 }).status,
        Status::Unmounted
    );
    let next = apply(&mut sm, accept("next", first.clone()))
        .generation
        .unwrap();
    assert_ne!(id, next);
    let supported = StorageReaders {
        parent_mounts: true,
        mount_receipts: true,
        ..Default::default()
    };
    earlier.last_applied = sm.last_applied_index() + 1;
    assert!(sm
        .validate_snapshot_reader(
            &earlier.encode().unwrap(),
            MembershipPolicy::Managed,
            supported
        )
        .is_err());
    let snapshot = sm.snapshot().unwrap();
    let old = StorageReaders {
        parent_mounts: true,
        ..Default::default()
    };
    assert!(sm
        .validate_snapshot_reader(&snapshot, MembershipPolicy::Managed, old)
        .is_err());
    let restored_store = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&restored_store).unwrap();
    restored.restore_snapshot(&snapshot).unwrap();
    let granted = restored
        .recorded_mount(P, "publish", &first)
        .unwrap()
        .unwrap();
    assert_eq!((granted.status, granted.links), (Status::Mounted, Some(7)));
    let removed = restored
        .recorded_mount(P, "release", &release)
        .unwrap()
        .unwrap();
    assert_eq!(
        (removed.status, removed.links),
        (Status::Unmounted, Some(6))
    );
    assert_eq!(
        restored
            .recorded_mount(P, "release", &first)
            .unwrap()
            .unwrap()
            .status,
        Status::RequestConflict
    );
    assert!(restored.recorded_mount(T, "publish", &first).is_err());
    assert_eq!(
        restored.mount_generation_at(P, "/books").unwrap(),
        Some(next)
    );
}

#[test]
fn declarations_require_a_reader_floor_and_reuse_the_reserved_generation() {
    use crate::raft::{MembershipPolicy, StorageReaders};
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    apply(&mut sm, Operation::Found(owner()));
    let before = sm.snapshot().unwrap();
    let Intent::Mount { path, selection } = mount("/team") else {
        unreachable!()
    };
    let op = Operation::Declare {
        parent: P,
        path: path.clone(),
        selection: selection.clone(),
    };
    assert_eq!(apply(&mut sm, op.clone()).status, Status::Invalid);
    assert_eq!(
        apply(&mut sm, Operation::EnableDeclarations { parent: P }).status,
        Status::Founded
    );
    let first = apply(&mut sm, op.clone());
    assert_eq!(first.status, Status::Pending);
    let pending = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    assert_eq!(apply(&mut sm, op.clone()).generation, first.generation);
    assert!(matches!(
        sm.declared_slot("root", &path, &selection).unwrap(),
        DeclaredSlot::Owned(P, Some(Status::Pending))
    ));
    assert_eq!(sm.get_metadata(&path).unwrap(), None);
    let image = sm.snapshot().unwrap();
    let old = StorageReaders {
        parent_mounts: true,
        mount_receipts: true,
        ..Default::default()
    };
    let new = StorageReaders {
        mount_declarations: true,
        ..old
    };
    assert!(sm
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, old)
        .is_err());
    sm.validate_snapshot_reader(&image, MembershipPolicy::Managed, new)
        .unwrap();
    let mut missing = crate::raft::state_machine::Snapshot::<Vec<u8>>::decode(&before).unwrap();
    missing.last_applied = sm.last_applied_index() + 1;
    assert!(sm
        .validate_snapshot_reader(&missing.encode().unwrap(), MembershipPolicy::Managed, new)
        .is_err());
    let disk = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&disk).unwrap();
    sm.restore_snapshot(&image).unwrap();
    assert_eq!(
        sm.pending_mount_transfer(T, "library").unwrap(),
        Some(pending)
    );
    assert_eq!(
        settle(&mut sm, pending, Decision::Accepted).status,
        Status::Mounted
    );
    assert_eq!(apply(&mut sm, op).generation, first.generation);
    assert!(matches!(
        sm.declared_slot("root", &path, &selection).unwrap(),
        DeclaredSlot::Published(slot) if slot.parent == P && slot.generation == first.generation.unwrap() && slot.target == selection
    ));
    assert_eq!(sm.pending_mount_transfer(T, "library").unwrap(), None);
}

#[test]
fn a_reopened_parent_requires_the_selected_row_before_reporting_a_mount_ready() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("parent");
    let Intent::Mount { path, selection } = mount("/shelf") else {
        unreachable!()
    };
    let attributed = {
        let store = RedbStore::open(&db).unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        apply(&mut sm, Operation::Found(owner()));
        apply(&mut sm, accept("original", mount(&path)));
        let grant = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
        assert_eq!(
            settle(&mut sm, grant, Decision::Accepted).status,
            Status::Mounted
        );
        let mut row = sm.get_metadata(&path).unwrap().unwrap();
        // A backup contains the same route with an additional protobuf field.
        row.extend_from_slice(&[0x98, 0x06, 0x01]);
        sm.metadata.set(path.as_bytes(), &row).unwrap();
        row
    };
    let store = RedbStore::open(&db).unwrap();
    let sm = FullStateMachine::new(&store).unwrap();
    assert!(sm
        .namespace_view()
        .unwrap()
        .routed_slot("root", &path, Some(("library", "/docs")))
        .is_err());
    assert!(sm.declared_slot("root", &path, &selection).is_err());
    assert_eq!(sm.get_metadata(&path).unwrap().unwrap(), attributed);
    assert!(sm.pending_mount_transfer(T, "library").unwrap().is_none());
    let receipt = sm
        .recorded_mount(P, "original", &mount(&path))
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, Status::Mounted);
}

#[test]
fn unenrolled_inventory_keeps_its_read_point_across_namespace_apply() {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    let select = || match mount("/team") {
        Intent::Mount { selection, .. } => selection,
        _ => unreachable!(),
    };
    let observe =
        |sm: &FullStateMachine| match sm.declared_slot("root", "/alias", &select()).unwrap() {
            DeclaredSlot::Unenrolled(inventory) => inventory,
            _ => panic!("unexpected parent owner"),
        };
    let empty = observe(&sm);
    let result = sm
        .apply(
            1,
            &Command::SetMetadata {
                key: "/team".into(),
                value: crate::zone_manager::encode_mount_metadata("/team", "root", "team", "/"),
            },
        )
        .unwrap();
    assert!(matches!(result, CommandResult::Success));
    assert_eq!(empty.first_mount_path().unwrap(), None);
    assert_eq!(
        observe(&sm).first_mount_path().unwrap().as_deref(),
        Some("/team")
    );
}

#[tokio::test]
async fn unlink_owns_the_removed_generation_across_snapshot_and_reuse() {
    use crate::raft::{MembershipPolicy, StorageReaders};
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    apply(&mut sm, Operation::Found(owner()));
    apply(&mut sm, Operation::EnableWithdrawals { parent: P });
    let path = "/shelf";
    let id = apply(&mut sm, accept("install", mount(path)))
        .generation
        .unwrap();
    let grant = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    settle(&mut sm, grant, Decision::Accepted);
    let unlink = Operation::Unlink {
        parent: P,
        path: path.into(),
        generation: id,
    };
    let unmount = Operation::Withdraw {
        parent: P,
        path: path.into(),
        generation: id,
    };
    let before = sm.snapshot().unwrap();
    let result = apply(&mut sm, unlink.clone());
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        sm.mount_withdrawal_wakeup.notified(),
    )
    .await
    .expect("a committed unlink wakes the release worker even if the caller exits");
    assert_eq!(result.applied_row(), Some((path, None)));
    assert_eq!(apply(&mut sm, unmount.clone()).status, Status::Occupied);
    assert!(sm.get_metadata(path).unwrap().is_none());
    let pending = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    let image = sm.snapshot().unwrap();
    let previous = StorageReaders {
        parent_mounts: true,
        mount_withdrawals: true,
        ..Default::default()
    };
    assert!(sm
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, previous)
        .is_err());
    sm.validate_snapshot_reader(
        &image,
        MembershipPolicy::Managed,
        StorageReaders {
            mount_unlink: true,
            ..previous
        },
    )
    .unwrap();
    let mut downgraded = super::super::Snapshot::<Vec<u8>>::decode(&before).unwrap();
    downgraded.last_applied = sm.last_applied_index() + 1;
    assert!(sm.restore_snapshot(&downgraded.encode().unwrap()).is_err());
    assert!(sm.get_metadata(path).unwrap().is_none());
    let restored = RedbStore::open_temporary().unwrap();
    let mut cold = FullStateMachine::new(&restored).unwrap();
    cold.restore_snapshot(&image).unwrap();
    assert_eq!(apply(&mut cold, unlink.clone()).status, Status::Pending);
    assert_eq!(
        cold.pending_mount_transfer(T, "library").unwrap(),
        Some(pending)
    );
    assert_eq!(
        settle(&mut cold, pending, Decision::Accepted).status,
        Status::Unmounted
    );
    let replacement = apply(&mut cold, accept("replacement", mount(path)))
        .generation
        .unwrap();
    let grant = cold.pending_mount_transfer(T, "library").unwrap().unwrap();
    settle(&mut cold, grant, Decision::Accepted);
    assert_eq!(apply(&mut cold, unlink).status, Status::Occupied);
    assert_eq!(apply(&mut cold, unmount).status, Status::Occupied);
    assert!(cold
        .mount_release_settled(P, id, Disposition::Unlink)
        .unwrap());
    assert!(!cold
        .mount_release_settled(P, id, Disposition::RestoreDirectory)
        .unwrap());
    assert_eq!(
        cold.select_withdrawal("root", path, None)
            .unwrap()
            .unwrap()
            .generation,
        replacement
    );
}

#[test]
fn withdrawal_survives_snapshot_and_cannot_release_a_replacement() {
    use crate::raft::{MembershipPolicy, StorageReaders};
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    apply(&mut sm, Operation::Found(owner()));
    let path = "/shelf";
    let id = apply(&mut sm, accept("install", mount(path)))
        .generation
        .unwrap();
    let grant = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    settle(&mut sm, grant, Decision::Accepted);
    assert!(sm.select_withdrawal("root", path, Some("other")).is_err());
    let selected = sm
        .select_withdrawal("root", path, Some("library"))
        .unwrap()
        .unwrap();
    assert_eq!(selected.generation, id);
    assert!(!selected.enabled);
    let withdraw = Operation::Withdraw {
        parent: P,
        path: path.into(),
        generation: id,
    };
    assert_eq!(apply(&mut sm, withdraw.clone()).status, Status::Invalid);
    apply(&mut sm, Operation::EnableWithdrawals { parent: P });
    assert_eq!(apply(&mut sm, withdraw.clone()).status, Status::Pending);
    let release = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    let image = sm.snapshot().unwrap();
    let readers = StorageReaders {
        parent_mounts: true,
        ..Default::default()
    };
    assert!(sm
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, readers)
        .is_err());
    sm.validate_snapshot_reader(
        &image,
        MembershipPolicy::Managed,
        StorageReaders {
            mount_withdrawals: true,
            ..readers
        },
    )
    .unwrap();

    let cold = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&cold).unwrap();
    sm.restore_snapshot(&image).unwrap();
    assert!(sm
        .select_withdrawal("root", path, None)
        .unwrap()
        .unwrap()
        .pending
        .is_some());
    assert_eq!(apply(&mut sm, withdraw.clone()).generation, Some(id));
    assert_eq!(
        sm.pending_mount_transfer(T, "library").unwrap(),
        Some(release)
    );
    assert_eq!(
        settle(&mut sm, release, Decision::Accepted).status,
        Status::Unmounted
    );
    let replacement = apply(&mut sm, accept("replacement", mount(path)))
        .generation
        .unwrap();
    assert_ne!(id, replacement);
    let grant = sm.pending_mount_transfer(T, "library").unwrap().unwrap();
    settle(&mut sm, grant, Decision::Accepted);
    assert_eq!(apply(&mut sm, withdraw).status, Status::Occupied);
    assert!(sm
        .mount_release_settled(P, id, Disposition::RestoreDirectory)
        .unwrap());
    assert!(!sm
        .mount_release_settled(P, replacement, Disposition::RestoreDirectory)
        .unwrap());
    assert_eq!(
        sm.select_withdrawal("root", path, None)
            .unwrap()
            .unwrap()
            .generation,
        replacement
    );
    assert!(sm.pending_mount_transfer(T, "library").unwrap().is_none());
}

#[test]
fn original_parent_pending_and_settled_snapshots_preserve_the_exact_route() {
    use crate::raft::state_machine::Snapshot;
    use crate::raft::{MembershipPolicy, StorageReaders};
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    let path = "/books";
    let mut row = crate::zone_manager::encode_mount_metadata(path, "root", "library", "");
    row.extend_from_slice(&[0x9a, 0x06, 0x01, b'x']);
    let source = OriginalMount {
        parent: owner(),
        backup: [8; 32],
        path: path.into(),
        selection: Selection {
            target: T,
            zone: "library".into(),
            subtree: "/".into(),
            publication: None,
        },
        image: *blake3::hash(&row).as_bytes(),
    };
    let adopt = Operation::AdoptOriginal(source.clone());
    sm.metadata.set(path.as_bytes(), b"changed").unwrap();
    assert_eq!(apply(&mut sm, adopt.clone()).status, Status::Occupied);
    assert!(sm.mount_parent_identity().unwrap().is_none());
    sm.metadata.set(path.as_bytes(), &row).unwrap();
    let pending = apply(&mut sm, adopt.clone());
    assert_eq!(pending.status, Status::Pending);
    let readers = StorageReaders {
        parent_mounts: true,
        mount_receipts: true,
        original_mount_adoption: true,
        ..Default::default()
    };
    let policy = MembershipPolicy::Managed;
    let snapshot = sm.snapshot().unwrap();
    let restored_db = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&restored_db).unwrap();
    assert!(restored
        .restore_snapshot_for_reader(
            &snapshot,
            policy,
            StorageReaders {
                original_mount_adoption: false,
                ..readers
            }
        )
        .is_err());
    restored
        .restore_snapshot_for_reader(&snapshot, policy, readers)
        .unwrap();
    for live in [&mut sm, &mut restored] {
        assert_eq!(apply(live, adopt.clone()).generation, pending.generation);
        let head = live.pending_mount_transfer(T, "library").unwrap().unwrap();
        assert!(matches!(
            head,
            Target::Transfer {
                change: Change {
                    effect: Effect::Adopt,
                    ..
                },
                ..
            }
        ));
        let settled = apply(
            live,
            Operation::SettleObserved {
                receipt: Receipt {
                    operation: head,
                    decision: Decision::Accepted,
                },
                links: 1,
            },
        );
        assert_eq!(settled.status, Status::Mounted);
        assert_eq!(live.get_metadata(path).unwrap().as_ref(), Some(&row));
        assert_eq!(
            live.original_mount_outcome(&source)
                .unwrap()
                .unwrap()
                .generation,
            pending.generation
        );
        let original = live.snapshot().unwrap();
        for key in [
            None,
            Some(String::from_utf8(original_backup_key()).unwrap()),
            Some(String::from_utf8(slot_key(path)).unwrap()),
        ] {
            let mut changed = Snapshot::<Vec<u8>>::decode(&original).unwrap();
            if let Some(key) = key {
                changed.control_state.remove(&key);
            } else {
                changed.metadata.get_mut(path).unwrap().pop();
            }
            assert!(live
                .restore_snapshot_for_reader(&changed.encode().unwrap(), policy, readers)
                .is_err());
        }
        assert_eq!(live.get_metadata(path).unwrap().as_ref(), Some(&row));
    }
}
