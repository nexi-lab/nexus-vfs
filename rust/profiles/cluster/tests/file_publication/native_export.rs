use super::*;
use nexus_raft::prelude::{FullStateMachine, RedbStore, StateMachine};
use nexus_raft::raft::file_publication_trials::{
    NativeEntry, NativeExport, NativeExportState, NativeSelection,
};
use nexus_raft::transport::proto::nexus::core::FileMetadata;
use prost::Message;

fn select(export: &NativeExport, expected_revision: u64, nonce: u8, attached: bool) -> Operation {
    Operation::SelectNativeExport {
        export: export.clone(),
        expected_revision,
        request: [nonce; 16],
        attached,
    }
}

fn file(path: &str, size: u64) -> NativeEntry {
    NativeEntry::File {
        backend_path: path.trim_start_matches('/').into(),
        size,
    }
}

fn observe(export: &NativeExport, selected: &NativeSelection, path: &str, size: u64) -> Operation {
    Operation::ObserveNative {
        export: export.clone(),
        selected: selected.clone(),
        path: path.into(),
        entry: file(path, size),
    }
}

fn created(result: CommandResult) {
    assert!(matches!(result, CommandResult::Success), "{result:?}");
}

fn value(result: CommandResult) -> Vec<u8> {
    match result {
        CommandResult::Value(v) => v,
        other => panic!("expected a value, got {other:?}"),
    }
}

#[test]
fn native_export_reselection_fences_forwarded_discovery_and_survives_snapshot() {
    let zone = "native-catalog";
    let disks: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (members, _, _) = start_voting_zone(zone, &disks);
    let leader = enable_voting_file_format(&members, zone);
    let origin = (leader + 1) % members.len();
    let survivor = (origin + 1) % members.len();
    let handles: Vec<_> = members
        .iter()
        .map(|m| m.get_zone(zone).unwrap().consensus_node())
        .collect();
    let export = NativeExport {
        member: handles[origin].id(),
        root: "/shelf".into(),
    };
    let submit = |i: usize, op| {
        members[i]
            .runtime_handle()
            .block_on(handles[i].propose(Command::FileVersion(op)))
    };
    assert!(submit(leader, select(&export, 0, 1, true))
        .unwrap_err()
        .to_string()
        .contains("another member"));
    let install = |previous: u64, nonce| -> NativeSelection {
        bincode::deserialize(&value(
            submit(origin, select(&export, previous, nonce, true)).unwrap(),
        ))
        .unwrap()
    };
    let path = "/shelf/日记 1";
    let a = install(0, 1);
    assert_eq!(install(0, 1), a);
    created(submit(origin, observe(&export, &a, path, 8)).unwrap());
    for index in 0..65 {
        let child = format!("/shelf/old-{index}");
        created(submit(origin, observe(&export, &a, &child, index)).unwrap());
    }
    let b = install(a.revision, 2);
    let a2 = install(b.revision, 3);
    assert!(a.revision < b.revision && b.revision < a2.revision);

    let inspect = |i: usize, src: &NativeExport| {
        let src = src.clone();
        members[i]
            .runtime_handle()
            .block_on(handles[i].read_linearizable(move |sm| sm.native_observation(&src, path)))
            .unwrap()
            .unwrap()
    };
    assert_eq!(inspect(leader, &export), None);
    let rejected = |op| match submit(origin, op) {
        Ok(CommandResult::Error(text)) => text,
        Err(error) => error.to_string(),
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert!(rejected(observe(&export, &a, path, 8)).contains("selection changed"));
    assert!(rejected(select(&export, a.revision, 2, true)).contains("selection changed"));
    assert!(rejected(observe(&export, &a2, "/shelf-neighbor/escape", 1))
        .contains("outside native export"));
    created(submit(origin, observe(&export, &a2, path, 22)).unwrap());
    assert_eq!(
        bincode::deserialize::<NativeEntry>(&value(
            submit(origin, observe(&export, &a2, path, 4)).unwrap()
        ))
        .unwrap(),
        file(path, 22)
    );
    assert!(
        rejected(observe(&export, &a2, &format!("{path}/child"), 1)).contains("parent is a file")
    );
    let nested = "/shelf/implicit/child";
    created(submit(origin, observe(&export, &a2, nested, 1)).unwrap());
    assert!(
        rejected(observe(&export, &a2, "/shelf/implicit", 2)).contains("directory has children")
    );

    let other = NativeExport {
        member: handles[leader].id(),
        root: export.root.clone(),
    };
    let second: NativeSelection =
        bincode::deserialize(&value(submit(leader, select(&other, 0, 1, true)).unwrap())).unwrap();
    created(submit(leader, observe(&other, &second, path, 77)).unwrap());
    assert_eq!(inspect(leader, &export), Some(file(path, 22)));
    assert_eq!(inspect(leader, &other), Some(file(path, 77)));

    let control = "/shelf/authored";
    created(submit(origin, observe(&export, &a2, control, 7)).unwrap());
    let authored = FileMetadata {
        path: control.into(),
        size: 99,
        entry_type: i32::from(kernel::meta_store::DT_REG),
        ..Default::default()
    }
    .encode_to_vec();
    members[leader]
        .runtime_handle()
        .block_on(handles[leader].propose(Command::SetMetadata {
            key: control.into(),
            value: authored.clone(),
        }))
        .unwrap();
    assert!(rejected(observe(&export, &a2, control, 3)).contains("occupied or reserved"));
    assert!(rejected(Operation::activate_publication(
        ImportManifest::default().digest()
    ))
    .contains("still attached"));
    let gc = || {
        u64::from_be_bytes(
            value(submit(survivor, Operation::ReclaimNative(export.clone())).unwrap())
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!((gc(), gc(), gc()), (64, 2, 0));
    let snapshot = members[leader]
        .runtime_handle()
        .block_on(handles[leader].read_linearizable(StateMachine::snapshot))
        .unwrap()
        .unwrap();
    let restored = tempfile::tempdir().unwrap();
    let database = restored.path().join("state.redb");
    {
        let db = RedbStore::open(&database).unwrap();
        FullStateMachine::new(&db)
            .unwrap()
            .restore_snapshot(&snapshot)
            .unwrap();
    }
    let db = RedbStore::open(&database).unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    assert_eq!(
        state.native_selection(&export).unwrap(),
        NativeExportState::Selected(a2.clone())
    );
    assert_eq!(
        state.native_observation(&export, path).unwrap(),
        Some(file(path, 22))
    );
    assert_eq!(
        state.native_observation(&other, path).unwrap(),
        Some(file(path, 77))
    );
    assert_eq!(state.native_observation(&export, control).unwrap(), None);
    assert_eq!(state.get_metadata(control).unwrap(), Some(authored));

    let next = state.last_applied_index() + 1;
    assert!(
        matches!(state.apply(next, &Command::FileVersion(observe(&export, &a, path, 8))).unwrap(),
        CommandResult::Error(reason) if reason.contains("selection changed"))
    );
    assert_eq!(state.last_applied_index(), next);
    assert_eq!(
        state.native_observation(&export, path).unwrap(),
        Some(file(path, 22))
    );

    let detached: NativeSelection = bincode::deserialize(&value(
        submit(origin, select(&export, a2.revision, 4, false)).unwrap(),
    ))
    .unwrap();
    assert!(!detached.attached);
    assert!(rejected(observe(&export, &a2, path, 100)).contains("selection changed"));
    assert_eq!(inspect(leader, &export), None);
    assert_eq!((gc(), gc()), (3, 0));
    let current_selection = || {
        members[leader]
            .runtime_handle()
            .block_on(handles[leader].read_linearizable(|sm| sm.native_selection(&export)))
            .unwrap()
            .unwrap()
    };
    let vacant = current_selection();
    assert!(matches!(vacant, NativeExportState::Vacant(index) if index > detached.revision));
    assert!(rejected(select(&export, 0, 1, true)).contains("selection changed"));
    assert!(rejected(select(&export, detached.revision, 5, true)).contains("selection changed"));
    let fresh = install(vacant.revision(), 5);
    assert!(fresh.revision > vacant.revision());
    assert_eq!(inspect(leader, &export), None);
    assert_eq!(inspect(leader, &other), Some(file(path, 77)));
    created(submit(origin, observe(&export, &fresh, path, 35)).unwrap());
    assert_eq!(gc(), 0);
    assert_eq!(inspect(leader, &export), Some(file(path, 35)));
    assert!(submit(survivor, select(&export, fresh.revision, 6, false))
        .unwrap_err()
        .to_string()
        .contains("another member"));
    let retired: NativeSelection = bincode::deserialize(&value(
        submit(origin, select(&export, fresh.revision, 6, false)).unwrap(),
    ))
    .unwrap();
    members[origin].shutdown();
    assert_eq!((gc(), gc()), (1, 0));
    assert!(
        matches!(current_selection(), NativeExportState::Vacant(index) if index > retired.revision)
    );
    assert_eq!(inspect(leader, &other), Some(file(path, 77)));
    members[survivor].shutdown();
    members[leader].shutdown();
}
