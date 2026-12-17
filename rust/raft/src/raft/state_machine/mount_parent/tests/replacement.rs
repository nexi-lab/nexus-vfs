use super::*;
use crate::raft::state_machine::Snapshot;
use crate::raft::{MembershipPolicy, StorageReaders};

const PATH: &str = "/shelf";

fn declaration() -> (Operation, Selection) {
    let Intent::Mount { path, selection } = mount(PATH) else {
        unreachable!()
    };
    (
        Operation::ReconcileDeclaration(FounderDeclaration {
            parent: P,
            path,
            previous: None,
            selection: selection.clone(),
        }),
        selection,
    )
}

fn switch(previous: u64, next: &Selection) -> Operation {
    Operation::ReconcileDeclaration(FounderDeclaration {
        parent: P,
        path: PATH.into(),
        previous: Some(previous),
        selection: next.clone(),
    })
}

fn head(sm: &FullStateMachine) -> Target {
    sm.pending_mount_transfer(T, "library").unwrap().unwrap()
}

fn published(sm: &FullStateMachine) -> SelectedMount {
    sm.namespace_view()
        .unwrap()
        .routed_slot("root", PATH, None)
        .unwrap()
        .unwrap()
}

fn restored(bytes: &[u8]) -> FullStateMachine {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    sm.restore_snapshot(bytes).unwrap();
    sm
}

#[test]
fn replacement_recovers_each_cut_and_keeps_the_predecessor_until_granted() {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    apply(&mut sm, Operation::Found(owner()));
    apply(&mut sm, Operation::EnableDeclarations { parent: P });
    let (install, original) = declaration();
    let old = apply(&mut sm, install).generation.unwrap();
    let grant = head(&sm);
    assert_eq!(
        settle(&mut sm, grant, Decision::Accepted).status,
        Status::Mounted
    );
    let next = Selection {
        subtree: "/articles".into(),
        ..original.clone()
    };
    for other in [
        Selection {
            target: [88; 16],
            ..next.clone()
        },
        Selection {
            publication: None,
            ..next.clone()
        },
    ] {
        assert_eq!(apply(&mut sm, switch(old, &other)).status, Status::Occupied);
    }

    let successor = apply(&mut sm, switch(old, &next)).generation.unwrap();
    assert_ne!(old, successor);
    let queued = head(&sm);
    assert_eq!(apply(&mut sm, switch(old, &next)).status, Status::Pending);
    assert_eq!(head(&sm), queued);
    assert_eq!(published(&sm).generation, old);
    let pre_switch = sm.snapshot().unwrap();
    let mut refused = restored(&pre_switch);
    assert_eq!(
        settle(&mut refused, queued, Decision::Closed).status,
        Status::TargetRefused(Decision::Closed)
    );
    assert_eq!(published(&refused).generation, old);
    assert!(refused
        .pending_mount_transfer(T, "library")
        .unwrap()
        .is_none());
    assert!(refused
        .release_queue()
        .unwrap()
        .unwrap()
        .targets()
        .unwrap()
        .is_empty());

    let mut resumed = restored(&pre_switch);
    assert_eq!(
        resumed
            .release_queue()
            .unwrap()
            .unwrap()
            .targets()
            .unwrap()
            .get(&T)
            .unwrap(),
        "library"
    );
    assert_eq!(head(&resumed), queued);
    assert_eq!(
        settle(&mut resumed, grant, Decision::Accepted).status,
        Status::UnmatchedReceipt
    );
    assert_eq!(
        settle(&mut resumed, queued, Decision::Accepted).status,
        Status::Mounted
    );
    assert_eq!(published(&resumed).generation, successor);
    assert_eq!(published(&resumed).target, next);
    let post_switch = resumed.snapshot().unwrap();
    let mut released = restored(&post_switch);
    assert_eq!(
        apply(&mut released, switch(old, &next)).status,
        Status::Pending
    );
    let release = head(&released);
    assert!(
        matches!(release, Target::Transfer {change: Change {generation, effect: Effect::Release, ..}, ..} if generation == old)
    );
    assert_eq!(
        settle(&mut released, release, Decision::Accepted).status,
        Status::Unmounted
    );
    assert_eq!(
        settle(&mut released, release, Decision::Accepted).status,
        Status::UnmatchedReceipt
    );
    assert!(released
        .pending_mount_transfer(T, "library")
        .unwrap()
        .is_none());
    assert!(released
        .release_queue()
        .unwrap()
        .unwrap()
        .targets()
        .unwrap()
        .is_empty());
    assert_eq!(
        apply(&mut released, switch(old, &next)).status,
        Status::Occupied
    );
    assert_eq!(published(&released).generation, successor);

    let previous = StorageReaders {
        parent_mounts: true,
        mount_declarations: true,
        ..Default::default()
    };
    for cut in [&pre_switch, &post_switch] {
        assert!(sm
            .validate_snapshot_reader(cut, MembershipPolicy::Managed, previous)
            .is_err());
        sm.validate_snapshot_reader(
            cut,
            MembershipPolicy::Managed,
            StorageReaders {
                mount_replacement: true,
                ..previous
            },
        )
        .unwrap();
        for omit in ["replacement/", "queue/", "slot/"] {
            let mut broken = Snapshot::<Vec<u8>>::decode(cut).unwrap();
            let key = String::from_utf8(crate::raft::state_machine::control_key(NAMESPACE, omit))
                .unwrap();
            broken.control_state.retain(|k, _| !k.starts_with(&key));
            let fresh = RedbStore::open_temporary().unwrap();
            let mut empty = FullStateMachine::new(&fresh).unwrap();
            assert!(
                empty.restore_snapshot(&broken.encode().unwrap()).is_err(),
                "missing {omit} admitted"
            );
            assert!(empty.get_metadata(PATH).unwrap().is_none());
        }
    }
}

#[test]
fn a_declaration_cannot_discard_fields_of_an_adopted_mount() {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    let mut image = crate::zone_manager::encode_mount_metadata(PATH, "root", "library", "");
    image.extend_from_slice(&[0x9a, 0x06, 0x01, b'x']);
    sm.metadata.set(PATH.as_bytes(), &image).unwrap();
    let selection = Selection {
        target: T,
        zone: "library".into(),
        subtree: "/".into(),
        publication: None,
    };
    let old = apply(
        &mut sm,
        Operation::AdoptOriginal(OriginalMount {
            parent: owner(),
            backup: [7; 32],
            path: PATH.into(),
            selection: selection.clone(),
            image: *blake3::hash(&image).as_bytes(),
        }),
    )
    .generation
    .unwrap();
    let operation = head(&sm);
    assert_eq!(
        apply(
            &mut sm,
            Operation::SettleObserved {
                receipt: Receipt {
                    operation,
                    decision: Decision::Accepted
                },
                links: 1,
            }
        )
        .status,
        Status::Mounted
    );
    assert_eq!(
        apply(&mut sm, Operation::EnableDeclarations { parent: P }).status,
        Status::Founded
    );
    assert_eq!(
        apply(
            &mut sm,
            switch(
                old,
                &Selection {
                    subtree: "/next".into(),
                    ..selection
                }
            )
        )
        .status,
        Status::Occupied
    );
    assert_eq!(sm.get_metadata(PATH).unwrap(), Some(image));
    assert_eq!(published(&sm).generation, old);
    assert!(sm.pending_mount_transfer(T, "library").unwrap().is_none());
}
