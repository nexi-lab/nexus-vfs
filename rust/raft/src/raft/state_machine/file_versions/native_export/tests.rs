use super::super::Operation;
use super::*;
use crate::raft::{Command, StateMachine};
use crate::storage::RedbStore;
use kernel::abc::meta_store::NativeLookup;

#[test]
fn source_lookup_is_scoped_to_one_exact_root_and_restores_with_the_zone() {
    use std::collections::BTreeMap;
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    assert!(matches!(
        sm.applied_native_sources("/books"),
        Err(crate::raft::RaftError::UnsupportedOperation(_))
    ));
    sm.prepare_format_fixture();
    let mut index = 0;
    let mut select =
        |sm: &mut FullStateMachine, member, root: &str, expected_revision, attached| {
            index += 1;
            let cmd = Command::FileVersion(Operation::SelectNativeExport {
                export: NativeExport {
                    member,
                    root: root.into(),
                },
                expected_revision,
                attached,
                request: [index as u8; 16],
            });
            assert!(matches!(
                sm.apply(index, &cmd).unwrap(),
                CommandResult::Value(_)
            ));
        };
    for (member, name) in [
        (1, "/"),
        (2, "/books"),
        (3, "/bookshelf"),
        (4, "/books/日本語"),
        (5, "/books"),
    ] {
        select(&mut sm, member, name, 0, true);
    }
    let before = sm.snapshot().unwrap();
    let installed = |revision| kernel::abc::meta_store::NativeMountReceipt {
        revision: std::num::NonZeroU64::new(revision).unwrap(),
        installation: [revision as u8; 16],
    };
    let book_sources = BTreeMap::from([(2, installed(2)), (5, installed(5))]);
    assert_eq!(sm.applied_native_sources("/books").unwrap(), book_sources);
    assert_eq!(
        sm.applied_native_sources("/").unwrap(),
        BTreeMap::from([(1, installed(1))])
    );
    assert_eq!(
        sm.applied_native_sources("/books/日本語").unwrap(),
        BTreeMap::from([(4, installed(4))])
    );
    assert!(sm.applied_native_sources("/book").unwrap().is_empty());
    assert!(sm.applied_native_sources("/books/../shelf").is_err());
    let covering = |sm: &FullStateMachine, path: &str| {
        sm.native_sources_covering(Some("library"), path, NativeLookup::Directory)
            .unwrap()
            .unwrap()
    };
    assert_eq!(covering(&sm, "/books/title").members, book_sources);
    assert_eq!(covering(&sm, "/book").root, "/");
    assert_eq!(covering(&sm, "/bookshelf/title").root, "/bookshelf");
    assert_eq!(
        covering(&sm, "/books/日本語/title").members,
        BTreeMap::from([(4, installed(4))])
    );
    assert!(sm
        .native_sources_covering(Some("library"), "/books/../shelf", NativeLookup::Directory)
        .is_err());
    select(&mut sm, 2, "/books", 2, false);
    assert_eq!(
        sm.applied_native_sources("/books").unwrap(),
        BTreeMap::from([(5, installed(5))])
    );
    assert_eq!(
        covering(&sm, "/books/title").members,
        BTreeMap::from([(5, installed(5))])
    );
    use crate::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    let mounted = FileMetadata {
        entry_type: i32::from(kernel::meta_store::DT_MOUNT),
        target_zone_id: "other".into(),
        ..Default::default()
    };
    let command = Command::SetMetadata {
        key: "/books".into(),
        value: mounted.encode_to_vec(),
    };
    assert!(matches!(
        sm.apply(7, &command).unwrap(),
        CommandResult::Success
    ));
    for covered in ["/books", "/books/title", "/books/日本語/title"] {
        assert!(
            sm.native_sources_covering(Some("library"), covered, NativeLookup::Directory)
                .unwrap()
                .is_none(),
            "{covered}"
        );
    }
    let driver = FileMetadata {
        target_zone_id: "library".into(),
        ..mounted
    };
    for (index, site) in [(8, "/books"), (9, "/books/offline")] {
        assert!(matches!(
            sm.apply(
                index,
                &Command::SetMetadata {
                    key: site.into(),
                    value: driver.encode_to_vec(),
                }
            )
            .unwrap(),
            CommandResult::Success
        ));
    }
    assert_eq!(
        covering(&sm, "/books/title").members,
        BTreeMap::from([(5, installed(5))])
    );
    assert!(sm
        .native_sources_covering(Some("library"), "/books/offline/a", NativeLookup::Directory)
        .unwrap()
        .is_none());
    assert!(sm
        .native_sources_covering(None, "/books/title", NativeLookup::Directory)
        .unwrap()
        .is_none());
    sm.restore_snapshot(&before).unwrap();
    assert_eq!(covering(&sm, "/books/title").members, book_sources);
    assert_eq!(sm.applied_native_sources("/books").unwrap(), book_sources);
}

#[test]
fn a_native_file_source_requires_an_unowned_leaf_in_the_same_image() {
    use crate::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    sm.prepare_format_fixture();
    let install = Command::FileVersion(Operation::SelectNativeExport {
        export: NativeExport {
            member: 1,
            root: "/shelf".into(),
        },
        expected_revision: 0,
        attached: true,
        request: [7; 16],
    });
    assert!(matches!(
        sm.apply(1, &install).unwrap(),
        CommandResult::Value(_)
    ));
    for (i, (path, kind)) in [
        ("/shelf/report", kernel::meta_store::DT_REG),
        ("/shelf/channel", kernel::meta_store::DT_STREAM),
        ("/shelf/link", kernel::meta_store::DT_LINK),
        ("/shelf/folder/inside", kernel::meta_store::DT_REG),
    ]
    .into_iter()
    .enumerate()
    {
        let row = FileMetadata {
            path: path.into(),
            entry_type: i32::from(kind),
            ..Default::default()
        };
        let cmd = Command::SetMetadata {
            key: path.into(),
            value: row.encode_to_vec(),
        };
        assert!(matches!(
            sm.apply(2 + i as u64, &cmd).unwrap(),
            CommandResult::Success
        ));
    }
    let verify = |sm: &FullStateMachine| {
        for path in [
            "/shelf",
            "/shelf/report",
            "/shelf/channel",
            "/shelf/link",
            "/shelf/report/note",
            "/shelf/folder",
        ] {
            assert!(
                sm.native_sources_covering(Some("library"), path, NativeLookup::File)
                    .unwrap()
                    .is_none(),
                "{path}"
            );
        }
        for path in ["/shelf/unowned", "/shelf/folder/note", "/shelf/folderish"] {
            assert!(
                sm.native_sources_covering(Some("library"), path, NativeLookup::File)
                    .unwrap()
                    .is_some(),
                "{path}"
            );
        }
        assert!(sm
            .native_sources_covering(Some("library"), "/shelf/folder", NativeLookup::Directory)
            .unwrap()
            .is_some());
    };
    verify(&sm);
    let restored_db = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&restored_db).unwrap();
    restored.restore_snapshot(&sm.snapshot().unwrap()).unwrap();
    verify(&restored);
}

#[test]
fn observed_and_absent_reserved_names_share_the_namespace_policy() {
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    sm.prepare_format_fixture();
    let export = NativeExport {
        member: 1,
        root: "/".into(),
    };
    let op = |op| Command::FileVersion(op);
    let selected = op(Operation::SelectNativeExport {
        export: export.clone(),
        expected_revision: 0,
        request: [1; 16],
        attached: true,
    });
    let CommandResult::Value(raw) = sm.apply(1, &selected).unwrap() else {
        panic!("selection refused")
    };
    let selected: NativeSelection = bincode::deserialize(&raw).unwrap();
    let observe = |name: &str| {
        op(Operation::ObserveNative {
            export: export.clone(),
            selected: selected.clone(),
            path: name.into(),
            entry: NativeEntry::Directory,
        })
    };
    assert!(matches!(
        sm.apply(2, &observe("/already")).unwrap(),
        CommandResult::Success
    ));
    for (index, name) in [(3, "/already"), (4, "/empty")] {
        let guard = Command::AdoptProtectedMetadata {
            key: name.into(),
            expected_image: None,
            incarnation: [2; 16],
        };
        assert!(matches!(
            sm.apply(index, &guard).unwrap(),
            CommandResult::ProtectedMetadata { protected: true }
        ));
    }
    for (index, name) in [
        (5, "/empty"),
        (6, "/already"),
        (7, contracts::MANAGED_CONTENT_ROOT),
        (8, "/__sys__/locks"),
    ] {
        assert!(
            matches!(
                sm.apply(index, &observe(name)).unwrap(),
                CommandResult::Error(_)
            ),
            "{name}"
        );
        assert_eq!(sm.get_metadata(name).unwrap(), None);
    }
    assert_eq!(sm.native_observation(&export, "/already").unwrap(), None);
    assert_eq!(sm.native_observation(&export, "/empty").unwrap(), None);
    assert_eq!(
        sm.native_selection(&export).unwrap(),
        NativeExportState::Selected(selected)
    );
}
#[test]
fn reclaiming_the_last_export_row_fences_first_installations_after_snapshot() {
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    sm.prepare_format_fixture();
    let mut index = 0;
    let transition = |export: &NativeExport, expected_revision, request, attached| {
        Command::FileVersion(Operation::SelectNativeExport {
            export: export.clone(),
            expected_revision,
            request: [request; 16],
            attached,
        })
    };
    for n in 0..32 {
        let export = NativeExport {
            member: 1,
            root: format!("/retired-{n}"),
        };
        let vacant = sm.native_selection(&export).unwrap();
        assert_eq!(vacant, NativeExportState::Vacant(index));
        index += 1;
        assert!(matches!(
            sm.apply(index, &transition(&export, vacant.revision(), 1, true))
                .unwrap(),
            CommandResult::Value(_)
        ));
        assert!(matches!(
            sm.apply(index + 1, &transition(&export, index, 2, false))
                .unwrap(),
            CommandResult::Value(_)
        ));
        index += 2;
        let reclaim = Command::FileVersion(Operation::ReclaimNative(export.clone()));
        assert!(
            matches!(sm.apply(index,&reclaim).unwrap(), CommandResult::Value(count) if count == 0u64.to_be_bytes())
        );
    }
    let restored = RedbStore::open_temporary().unwrap();
    let mut recovered = FullStateMachine::new(&restored).unwrap();
    recovered.restore_snapshot(&sm.snapshot().unwrap()).unwrap();
    {
        let txn = restored.raw().begin_read().unwrap();
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                recovered.file_versions.name(),
            ))
            .unwrap();
        assert!(!table_has_prefix(&rows, SELECTED).unwrap());
        assert!(!table_has_prefix(&rows, ENTRIES).unwrap());
        assert_eq!(
            rows.get(VACANCY_REVISION).unwrap().unwrap().value(),
            index.to_be_bytes()
        );
    }
    for name in ["/retired-0", "/new-root"] {
        let export = NativeExport {
            member: 1,
            root: name.into(),
        };
        assert!(matches!(
            recovered
                .apply(index + 1, &transition(&export, 0, 1, true))
                .unwrap(),
            CommandResult::Error(_)
        ));
        index += 1;
    }
    let fresh = NativeExport {
        member: 2,
        root: "/new-root".into(),
    };
    let vacant = recovered.native_selection(&fresh).unwrap();
    assert!(matches!(
        recovered
            .apply(index + 1, &transition(&fresh, vacant.revision(), 3, true))
            .unwrap(),
        CommandResult::Value(_)
    ));
}

fn reclaimed(result: CommandResult) -> u64 {
    let CommandResult::Value(raw) = result else {
        panic!("reclaim returned {result:?}")
    };
    u64::from_be_bytes(raw.try_into().unwrap())
}

fn measure_restored_export(
    state: &FullStateMachine,
    export: &NativeExport,
    observed: usize,
) -> (usize, usize) {
    let snapshot = state.snapshot().unwrap();
    let fresh = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&fresh).unwrap();
    restored.restore_snapshot(&snapshot).unwrap();
    let visible = (1..=observed)
        .filter(|n| {
            restored
                .native_observation(export, &format!("/shelf/entry-{n:04}"))
                .unwrap()
                .is_some()
        })
        .count();
    (visible, snapshot.len())
}

#[test]
#[ignore = "measures the native catalog under file turnover"]
fn measure_native_catalog_with_a_continuously_attached_disk() {
    let disk = tempfile::tempdir().unwrap();
    let export = NativeExport {
        member: 1,
        root: "/shelf".into(),
    };
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    state.prepare_format_fixture();
    let mut index = 0;
    let mut submit = |state: &mut FullStateMachine, operation| {
        index += 1;
        state
            .apply(index, &Command::FileVersion(operation))
            .unwrap()
    };
    let selected: NativeSelection = match submit(
        &mut state,
        Operation::SelectNativeExport {
            export: export.clone(),
            expected_revision: 0,
            request: [1; 16],
            attached: true,
        },
    ) {
        CommandResult::Value(raw) => bincode::deserialize(&raw).unwrap(),
        other => panic!("select: {other:?}"),
    };
    let checkpoints = [0, 32, 128, 512];
    for count in 0..=512 {
        if count > 0 {
            let name = format!("entry-{count:04}");
            let file = disk.path().join(&name);
            std::fs::write(&file, b"x").unwrap();
            let size = std::fs::metadata(&file).unwrap().len();
            let result = submit(
                &mut state,
                Operation::ObserveNative {
                    export: export.clone(),
                    selected: selected.clone(),
                    path: format!("/shelf/{name}"),
                    entry: NativeEntry::File {
                        backend_path: name,
                        size,
                    },
                },
            );
            assert!(matches!(result, CommandResult::Success));
            std::fs::remove_file(file).unwrap();
        }
        if checkpoints.contains(&count) {
            let reclaimed = reclaimed(submit(&mut state, Operation::ReclaimNative(export.clone())));
            let (stored, bytes) = measure_restored_export(&state, &export, count);
            let live = std::fs::read_dir(disk.path()).unwrap().count();
            assert_eq!(live, 0);
            println!("NATIVE_FILE_TURNOVER observed={count} disk_entries={live} restored_catalog_entries={stored} reclaimed={reclaimed} snapshot_bytes={bytes}");
        }
    }
    assert!(matches!(
        submit(
            &mut state,
            Operation::SelectNativeExport {
                export: export.clone(),
                expected_revision: selected.revision,
                request: [2; 16],
                attached: false
            }
        ),
        CommandResult::Value(_)
    ));
    let mut total_reclaimed = 0;
    for _ in 0..=512 {
        let count = reclaimed(submit(&mut state, Operation::ReclaimNative(export.clone())));
        if count == 0 {
            break;
        }
        total_reclaimed += count;
        assert!(total_reclaimed <= 512);
    }
    let (remaining, bytes) = measure_restored_export(&state, &export, 512);
    assert_eq!(remaining, 0);
    println!("NATIVE_FILE_TURNOVER retired_reclaimed={total_reclaimed} snapshot_bytes={bytes}");
}
