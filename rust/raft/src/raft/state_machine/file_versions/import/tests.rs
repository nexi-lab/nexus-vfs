use super::*;
use crate::raft::file_versions::Operation;
use crate::raft::state_machine::{Command, StateMachine};
use crate::storage::RedbStore;

#[test]
fn existing_namespace_must_admit_its_children_before_file_activation() {
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    state.prepare_format_fixture();
    for (index, path, kind) in [
        (1, "/prefix", 6),
        (2, "/prefix/child", 1),
        (3, "/prefix-other/child", 1),
    ] {
        let image = FileMetadata {
            path: path.into(),
            entry_type: kind,
            ..Default::default()
        }
        .encode_to_vec();
        assert!(matches!(
            state
                .apply(
                    index,
                    &Command::SetMetadata {
                        key: path.into(),
                        value: image
                    }
                )
                .unwrap(),
            CommandResult::Success
        ));
    }
    let activate = Command::FileVersion(Operation::activate_publication(
        super::super::ImportManifest::default().digest(),
    ));
    assert!(matches!(
        state.apply(4, &activate).unwrap(),
        CommandResult::Error(_)
    ));
    assert!(!state.raft_publication_active().unwrap());
    assert!(state.get_metadata("/prefix/child").unwrap().is_some());
    assert!(matches!(
        state
            .apply(
                5,
                &Command::DeleteMetadata {
                    key: "/prefix/child".into()
                }
            )
            .unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        state.apply(6, &activate).unwrap(),
        CommandResult::Success
    ));
    assert!(state.get_metadata("/prefix-other/child").unwrap().is_some());
}

#[test]
fn original_attribute_command_bytes_keep_their_fields_and_discriminant() {
    let key = "/entry".to_owned();
    let defaults = vec![4u8, 5, 6];
    let update = kernel::abc::meta_store::FileAttributeUpdate {
        mime_type: Some("text/plain".into()),
        ..Default::default()
    };
    let mut original = 5_u32.to_le_bytes().to_vec();
    original.extend(bincode::serialize(&(&key, &defaults, &update)).unwrap());
    let op: Operation = bincode::deserialize(&original).unwrap();
    assert_eq!(bincode::serialize(&op).unwrap(), original);
    let Operation::SetAttributes(patch) = op else {
        panic!("attribute command decoded as a different operation")
    };
    assert_eq!(
        (patch.key, patch.defaults, patch.update),
        (key, defaults, update)
    );
}

#[test]
fn restore_an_incomplete_import_and_attach_two_source_names_to_one_body() {
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    state.prepare_format_fixture();
    let id = "pas-or-cas/opaque~id";
    let first = vec![3; PAGE];
    let last = b"tail".to_vec();
    let size = (first.len() + last.len()) as i64;
    let hash = |offset: u64, suffix: [u8; 32], data: &[u8]| -> [u8; 32] {
        Sha256::new()
            .chain_update(b"nexus.file-import.page.v1")
            .chain_update(offset.to_be_bytes())
            .chain_update(suffix)
            .chain_update(data)
            .finalize()
            .into()
    };
    let tail = hash(PAGE as u64, [0; 32], &last);
    let root = hash(0, tail, &first);
    let source = |key: &str, gen: u64| {
        let mut bytes = FileMetadata {
            path: key.into(),
            size,
            content_id: id.into(),
            gen,
            ..Default::default()
        }
        .encode_to_vec();
        bytes.extend_from_slice(&[0xf8, 0x07, 0x01]);
        bytes
    };
    let a = source("/first", 3);
    let b = source("/second", 11);
    for (i, (key, raw)) in [("/first", &a), ("/second", &b)].into_iter().enumerate() {
        assert!(matches!(
            state
                .apply(
                    i as u64 + 1,
                    &Command::SetMetadata {
                        key: key.into(),
                        value: raw.clone()
                    }
                )
                .unwrap(),
            CommandResult::Success
        ));
    }
    let input = |key: &str, raw: &[u8], mtime: i64, offset: u64, bytes: &[u8], suffix: [u8; 32]| {
        Command::FileVersion(Operation::ImportPage(ImportPage {
            key: key.into(),
            attributes: raw.to_vec(),
            created_at_ms: None,
            modified_at_ms: Some(mtime),
            source_root: root,
            next_page_hash: suffix,
            offset,
            bytes: bytes.to_vec(),
        }))
    };
    let start = input("/first", &a, 73, 0, &first, tail);
    let finish = input("/first", &a, 73, PAGE as u64, &last, [0; 32]);
    assert!(matches!(
        state.apply(3, &start).unwrap(),
        CommandResult::Success
    ));
    let image = state.snapshot().unwrap();
    let destination = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&destination).unwrap();
    restored.restore_snapshot(&image).unwrap();
    let view = restored.file_view().unwrap();
    assert_eq!(view.objects_and_stages().unwrap(), (0, 1, 1));
    assert!(view.file_body(id, 0, None).is_err());
    assert_eq!(view.metadata("/first").unwrap().unwrap(), a);
    assert!(matches!(
        restored.apply(4, &start).unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        restored.apply(5, &finish).unwrap(),
        CommandResult::Success
    ));
    let attach = input("/second", &b, -1, PAGE as u64, &last, [0; 32]);
    for index in [6, 7] {
        assert!(matches!(
            restored.apply(index, &attach).unwrap(),
            CommandResult::Success
        ));
    }
    let complete = restored.file_view().unwrap();
    assert_eq!(complete.objects_and_stages().unwrap(), (1, 0, 2));
    assert_eq!(
        complete.file_body(id, 0, None).unwrap(),
        [first, last].concat()
    );
    for (key, old, gen, expected_ms) in [("/first", a, 3, 73), ("/second", b, 11, -1)] {
        let row = complete.metadata(key).unwrap().unwrap();
        assert!(row.starts_with(&old));
        let meta = FileMetadata::decode(row.as_slice()).unwrap();
        assert_eq!(
            (
                meta.content_id.as_str(),
                meta.gen,
                parse_timestamp_ms(&meta.modified_at)
            ),
            (id, gen, Some(expected_ms))
        );
    }
}

#[test]
fn publication_authority_survives_snapshot_and_covers_ec_transfer() {
    let data = RedbStore::open_temporary().unwrap();
    let mut source = FullStateMachine::new(&data).unwrap();
    source.prepare_format_fixture();
    let metadata = FileMetadata {
        path: "/kept".into(),
        content_id: "opaque".into(),
        gen: 3,
        ..Default::default()
    };
    let original = metadata.encode_to_vec();
    let legacy = |key: &str, value: &[u8]| Command::SetMetadata {
        key: key.into(),
        value: value.to_vec(),
    };
    source.apply(1, &legacy("/kept", &original)).unwrap();
    let root: [u8; 32] = Sha256::new()
        .chain_update(b"nexus.file-import.page.v1")
        .chain_update(0u64.to_be_bytes())
        .chain_update([0u8; 32])
        .finalize()
        .into();
    let mut manifest = super::super::ImportManifest::default();
    manifest.add(b"/kept", &original, &root);
    let digest = manifest.digest();
    let activate = Command::FileVersion(Operation::activate_publication(digest));
    let import = Command::FileVersion(Operation::ImportPage(ImportPage {
        key: "/kept".into(),
        attributes: original.clone(),
        created_at_ms: None,
        modified_at_ms: None,
        source_root: root,
        next_page_hash: [0; 32],
        offset: 0,
        bytes: vec![],
    }));
    assert!(matches!(
        source.apply(2, &activate).unwrap(),
        CommandResult::Error(_)
    ));
    assert!(matches!(
        source.apply(3, &import).unwrap(),
        CommandResult::Success
    ));
    let stale = FileMetadata {
        gen: 4,
        ..metadata.clone()
    }
    .encode_to_vec();
    source.apply(4, &legacy("/kept", &stale)).unwrap();
    assert!(matches!(
        source.apply(5, &activate).unwrap(),
        CommandResult::Error(_)
    ));
    assert!(!source.raft_publication_active().unwrap());
    source.apply(6, &legacy("/kept", &original)).unwrap();
    assert!(source.ec_state_snapshot().unwrap().is_empty());
    assert!(matches!(
        source.apply(7, &activate).unwrap(),
        CommandResult::Success
    ));
    assert!(source.ec_state_snapshot().unwrap().is_empty());
    let snapshot = source.snapshot().unwrap();
    let fresh_db = RedbStore::open_temporary().unwrap();
    let mut fresh = FullStateMachine::new(&fresh_db).unwrap();
    fresh.restore_snapshot(&snapshot).unwrap();
    assert!(matches!(
        fresh.apply(8, &activate).unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        fresh
            .apply(
                9,
                &Command::FileVersion(Operation::activate_publication([0; 32]))
            )
            .unwrap(),
        CommandResult::Error(_)
    ));
    assert!(matches!(
        fresh.apply(10, &import).unwrap(),
        CommandResult::Error(_)
    ));
    let changed = stale;
    let late = legacy("/kept", &changed);
    assert!(fresh.apply_local(&late).is_err());
    fresh.apply_ec_with_lww(&late, 40).unwrap();
    assert_eq!(fresh.get_metadata("/kept").unwrap(), Some(original.clone()));
    let commands = [
        late,
        Command::DeleteMetadata {
            key: "/kept".into(),
        },
        legacy("/fresh", &changed),
        Command::CasSetMetadata {
            key: "/fresh".into(),
            expected_version: 0,
            value: changed.clone(),
        },
        Command::WriteVersionedMetadata {
            key: "/kept".into(),
            expected: None,
            value: changed.clone(),
            incarnation: [1; 16],
        },
        Command::RenameMetadata {
            old_key: "/kept".into(),
            new_key: "/renamed".into(),
            is_pas: true,
        },
        Command::AdjustCounter {
            key: "/kept".into(),
            delta: 1,
        },
    ];
    for (i, command) in commands.iter().enumerate() {
        let result = fresh.apply(i as u64 + 11, command).unwrap();
        assert!(
            matches!(result, CommandResult::Error(reason) if reason.contains("replicated file publication"))
        );
    }
    assert_eq!(fresh.get_metadata("/kept").unwrap(), Some(original));
    assert!(fresh.get_metadata("/fresh").unwrap().is_none());
    let dir = FileMetadata {
        path: "/dir".into(),
        entry_type: 1,
        ..Default::default()
    }
    .encode_to_vec();
    assert!(matches!(
        fresh.apply(20, &legacy("/dir", &dir)).unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        fresh
            .apply(21, &Command::DeleteMetadata { key: "/dir".into() })
            .unwrap(),
        CommandResult::Success
    ));
    assert!(fresh.get_metadata("/dir").unwrap().is_none());
}

#[test]
fn attributes_follow_committed_content_and_preserve_unknown_source_fields() {
    use kernel::abc::meta_store::FileAttributeUpdate;
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    sm.prepare_format_fixture();
    let key = "/entry";
    let body = b"old version".to_vec();
    let mut source = FileMetadata {
        path: key.into(),
        content_id: "old".into(),
        size: body.len() as i64,
        gen: 3,
        version: 4,
        owner_id: "original-owner".into(),
        ttl_seconds: 20.0,
        ..Default::default()
    }
    .encode_to_vec();
    let unknown = [0xf8, 0x07, 0x01];
    source.extend_from_slice(&unknown);
    let mut index = 0u64;
    let mut apply = |s: &mut FullStateMachine, c: Command| {
        index += 1;
        s.apply(index, &c).unwrap()
    };
    assert!(matches!(
        apply(
            &mut sm,
            Command::SetMetadata {
                key: key.into(),
                value: source.clone()
            }
        ),
        CommandResult::Success
    ));
    let defaults = FileMetadata {
        path: key.into(),
        version: 1,
        ..Default::default()
    }
    .encode_to_vec();
    let patch = |mime: &str| {
        Command::FileVersion(Operation::SetAttributes(super::super::FileAttributePatch {
            key: key.into(),
            defaults: defaults.clone(),
            update: FileAttributeUpdate {
                mime_type: Some(mime.into()),
                ..Default::default()
            },
        }))
    };
    assert!(matches!(
        apply(&mut sm, patch("too-early")),
        CommandResult::Error(_)
    ));
    let hash: [u8; 32] = Sha256::new()
        .chain_update(b"nexus.file-import.page.v1")
        .chain_update(0u64.to_be_bytes())
        .chain_update([0u8; 32])
        .chain_update(&body)
        .finalize()
        .into();
    let mut manifest = super::super::ImportManifest::default();
    manifest.add(key.as_bytes(), &source, &hash);
    let import = ImportPage {
        key: key.into(),
        attributes: source,
        created_at_ms: None,
        modified_at_ms: None,
        source_root: hash,
        next_page_hash: [0; 32],
        offset: 0,
        bytes: body,
    };
    assert!(matches!(
        apply(&mut sm, Command::FileVersion(Operation::ImportPage(import))),
        CommandResult::Success
    ));
    assert!(matches!(
        apply(
            &mut sm,
            Command::FileVersion(Operation::activate_publication(manifest.digest()))
        ),
        CommandResult::Success
    ));
    let first = apply(&mut sm, patch("application/old"));
    assert!(matches!(first, CommandResult::Value(_)));
    let original_len = sm.get_metadata(key).unwrap().unwrap().len();
    for _ in 0..20 {
        assert!(matches!(
            apply(&mut sm, patch("application/old")),
            CommandResult::Value(_)
        ));
    }
    assert_eq!(sm.get_metadata(key).unwrap().unwrap().len(), original_len);
    let CommandResult::Value(id) = apply(
        &mut sm,
        Command::FileVersion(Operation::Start(b"next".to_vec())),
    ) else {
        panic!("missing stage")
    };
    let stage = u64::from_be_bytes(id.try_into().unwrap());
    let result = apply(
        &mut sm,
        Command::FileVersion(Operation::Publish {
            change: crate::raft::file_versions::journal::Change::proposed(None),
            key: key.into(),
            attributes: defaults.clone(),
            stage,
            size: 4,
            expected: None,
        }),
    );
    assert!(matches!(result, CommandResult::Value(_)));
    let from = |s: &FullStateMachine| {
        let raw = s.get_metadata(key).unwrap().unwrap();
        assert_eq!(
            raw.windows(unknown.len())
                .filter(|bytes| *bytes == unknown)
                .count(),
            1
        );
        FileMetadata::decode(raw.as_slice()).unwrap()
    };
    let before = from(&sm);
    assert_eq!(
        (
            before.gen,
            before.mime_type.as_str(),
            before.ttl_seconds,
            before.owner_id.as_str()
        ),
        (4, "application/old", 20.0, "original-owner")
    );
    assert!(matches!(apply(&mut sm, patch("")), CommandResult::Value(_)));
    let snap = sm.snapshot().unwrap();
    let copy = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&copy).unwrap();
    restored.restore_snapshot(&snap).unwrap();
    let after = from(&restored);
    assert_eq!(after.mime_type, "");
    assert_eq!(
        (after.gen, &after.content_id),
        (before.gen, &before.content_id)
    );
    assert_eq!(
        restored
            .file_view()
            .unwrap()
            .file_body(&after.content_id, 0, None)
            .unwrap(),
        b"next"
    );
    let malformed =
        Command::FileVersion(Operation::SetAttributes(super::super::FileAttributePatch {
            key: "/new".into(),
            defaults: vec![255],
            update: FileAttributeUpdate::default(),
        }));
    assert!(matches!(
        apply(&mut restored, malformed),
        CommandResult::Error(_)
    ));
    assert!(restored.get_metadata("/new").unwrap().is_none());
}

#[test]
fn format_declaration_excludes_file_keys_from_local_and_remote_ec_before_publication() {
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    let file = Command::SetMetadata {
        key: "/paper".into(),
        value: FileMetadata {
            path: "/paper".into(),
            content_id: "stable".into(),
            gen: 1,
            ..Default::default()
        }
        .encode_to_vec(),
    };
    let units = "settings/units";
    let register = Command::SetMetadata {
        key: units.into(),
        value: b"metric".to_vec(),
    };
    let delete = Command::DeleteMetadata {
        key: "/paper".into(),
    };
    assert!(matches!(
        sm.apply(1, &file).unwrap(),
        CommandResult::Success
    ));
    let delayed = sm.ec_state_snapshot().unwrap();
    assert!(matches!(&delayed[..], [Command::SetMetadata { key, .. }] if key == "/paper"));
    assert!(matches!(
        sm.apply(2, &Command::EnableFileFormat).unwrap(),
        CommandResult::Success
    ));
    assert!(!sm.raft_publication_active().unwrap());
    assert!(sm.apply_local(&delete).is_err());
    assert!(matches!(
        sm.apply_ec_with_lww(&delete, u64::MAX).unwrap(),
        CommandResult::Success
    ));
    assert!(sm.get_metadata("/paper").unwrap().is_some());
    assert!(matches!(
        sm.apply_local(&register).unwrap(),
        CommandResult::Success
    ));
    let exported = sm.ec_state_snapshot().unwrap();
    assert!(matches!(&exported[..], [Command::SetMetadata { key, .. }] if key == units));
    let image = sm.snapshot().unwrap();
    let copy = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&copy).unwrap();
    restored.restore_snapshot(&image).unwrap();
    assert!(restored.apply_local(&delete).is_err());
    assert!(restored.get_metadata("/paper").unwrap().is_some());
    assert!(!restored.raft_publication_active().unwrap());

    // A previously exported file image can arrive after this zone has both
    // selected Raft for pathnames and committed a deletion.
    assert!(matches!(
        restored.apply(3, &delete).unwrap(),
        CommandResult::Success
    ));
    assert!(restored.get_metadata("/paper").unwrap().is_none());
    for cmd in &delayed {
        assert!(matches!(
            restored.apply_ec_with_lww(cmd, 0).unwrap(),
            CommandResult::Success
        ));
    }
    assert!(restored.get_metadata("/paper").unwrap().is_none());
    let recovered_db = RedbStore::open_temporary().unwrap();
    let mut recovered = FullStateMachine::new(&recovered_db).unwrap();
    recovered
        .restore_snapshot(&restored.snapshot().unwrap())
        .unwrap();
    assert!(recovered.get_metadata("/paper").unwrap().is_none());
    assert_eq!(
        recovered.get_metadata(units).unwrap(),
        Some(b"metric".to_vec())
    );
}

#[test]
fn a_native_delete_during_preparation_retires_the_binding_only_on_successful_selection() {
    let db = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    state.prepare_format_fixture();
    let key = "/retired";
    let id = "ledger";
    let attrs = FileMetadata {
        path: key.into(),
        content_id: id.into(),
        ..Default::default()
    }
    .encode_to_vec();
    let root = ImportPage::commitment(0, &[0; 32], &[]);
    for (index, command) in [
        Command::SetMetadata {
            key: key.into(),
            value: attrs.clone(),
        },
        Command::FileVersion(Operation::ImportPage(ImportPage {
            key: key.into(),
            attributes: attrs,
            created_at_ms: None,
            modified_at_ms: None,
            source_root: root,
            offset: 0,
            next_page_hash: [0; 32],
            bytes: Vec::new(),
        })),
        Command::DeleteMetadata { key: key.into() },
    ]
    .into_iter()
    .enumerate()
    {
        assert!(matches!(
            state.apply(index as u64 + 1, &command).unwrap(),
            CommandResult::Success
        ));
    }
    let select = |digest| Command::FileVersion(Operation::activate_publication(digest));
    assert!(matches!(
        state.apply(4, &select([0; 32])).unwrap(),
        CommandResult::Error(_)
    ));
    assert_eq!(
        state
            .file_view()
            .unwrap()
            .body_ref(key, id.into())
            .unwrap()
            .imported,
        Some(root)
    );
    assert!(matches!(
        state
            .apply(5, &select(super::super::ImportManifest::default().digest()))
            .unwrap(),
        CommandResult::Success
    ));
    let view = state.selected_file_view().unwrap().unwrap();
    assert!(view.metadata(key).unwrap().is_none());
    assert_eq!(view.body_ref(key, id.into()).unwrap().imported, None);
}
