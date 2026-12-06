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

fn file(backend_path: &str, size: u64) -> NativeEntry {
    NativeEntry::File {
        backend_path: backend_path.into(),
        size,
    }
}

fn observe(export: &NativeExport, selected: &NativeSelection, path: &str, size: u64) -> Operation {
    Operation::ObserveNative {
        export: export.clone(),
        selected: selected.clone(),
        path: path.into(),
        entry: file(
            path.strip_prefix(&export.root)
                .unwrap_or(path)
                .trim_start_matches('/'),
            size,
        ),
    }
}

/// Capture a real disk observation through the mounted kernel before submitting it to Raft.
fn disk_observation(
    disk: &Path,
    export: &NativeExport,
    selected: &NativeSelection,
    path: &str,
    discover: impl FnOnce(&Arc<Kernel>),
) -> Operation {
    use kernel::kernel::convenience::MountOptions;
    use kernel::meta_store::{LocalMetaStore, MetaStore};

    let kernel = Arc::new(Kernel::new());
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    let ctx = OperationContext::new("reader", "root", true, None, true);
    kernel
        .mount(
            &export.root,
            MountOptions::new(&ctx, "path-local")
                .with_backend(Arc::new(PathLocalBackend::new(disk, false).unwrap()))
                .with_metastore(store.clone()),
        )
        .unwrap();
    discover(&kernel);
    let stat = kernel.stat_for_peer(path, "root").unwrap().unwrap();
    assert_eq!(stat.entry_type, kernel::meta_store::DT_REG);
    let route = kernel
        .vfs_router_arc()
        .try_route(path, "root")
        .unwrap()
        .unwrap();
    assert!(store.get(path).unwrap().is_none());
    Operation::ObserveNative {
        export: export.clone(),
        selected: selected.clone(),
        path: stat.path,
        entry: NativeEntry::File {
            backend_path: route.backend_path,
            size: stat.size,
        },
    }
}

fn check_peer_read(kernel: &Kernel, path: &str, bytes: &[u8]) {
    let mut ctx = OperationContext::new("peer", "root", true, None, true);
    ctx.propagates_cross_node = true;
    assert_eq!(
        kernel
            .read_local_path_content(path, &ctx)
            .unwrap()
            .as_deref(),
        Some(bytes)
    );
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
    let sources = |root: &str| {
        members[survivor]
            .runtime_handle()
            .block_on(handles[survivor].native_sources_at(root))
            .unwrap()
    };
    assert!(sources("/shelf").is_empty());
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
    assert_eq!(
        sources("/shelf"),
        std::collections::BTreeMap::from([(export.member, a.attached_receipt().unwrap().unwrap())])
    );
    let source = tempfile::tempdir().unwrap();
    let leaf = "日记 1";
    let original = b"original";
    std::fs::write(source.path().join(leaf), original).unwrap();
    let first = disk_observation(source.path(), &export, &a, path, |kernel| {
        check_peer_read(kernel, path, original)
    });
    created(submit(origin, first.clone()).unwrap());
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
    assert!(rejected(first.clone()).contains("selection changed"));
    assert!(rejected(select(&export, a.revision, 2, true)).contains("selection changed"));
    assert!(rejected(select(&export, a.revision, 9, false)).contains("selection changed"));
    assert!(rejected(observe(&export, &a2, "/shelf-neighbor/escape", 1))
        .contains("outside native export"));
    let updated = b"edited while unmounted";
    std::fs::write(source.path().join(leaf), updated).unwrap();
    let current = disk_observation(source.path(), &export, &a2, path, |kernel| {
        check_peer_read(kernel, path, updated)
    });
    created(submit(origin, current).unwrap());
    assert_eq!(
        bincode::deserialize::<NativeEntry>(&value(
            submit(origin, observe(&export, &a2, path, 4)).unwrap()
        ))
        .unwrap(),
        file(leaf, 22)
    );
    assert!(
        rejected(observe(&export, &a2, &format!("{path}/child"), 1)).contains("parent is a file")
    );
    let nested = "/shelf/implicit/child";
    created(submit(origin, observe(&export, &a2, nested, 1)).unwrap());
    assert!(
        rejected(observe(&export, &a2, "/shelf/implicit", 2)).contains("directory has children")
    );
    // A declaration inside this disk routes its descendants to another mount.
    let nested_mount = FileMetadata {
        path: "/shelf/implicit".into(),
        entry_type: i32::from(kernel::meta_store::DT_MOUNT),
        target_zone_id: "reading-room".into(),
        ..Default::default()
    };
    created(
        members[leader]
            .runtime_handle()
            .block_on(handles[leader].propose(Command::SetMetadata {
                key: nested_mount.path.clone(),
                value: nested_mount.encode_to_vec(),
            }))
            .unwrap(),
    );
    assert_eq!(
        members[origin]
            .runtime_handle()
            .block_on(
                handles[origin].read_linearizable(|sm| sm.native_observation(&export, nested))
            )
            .unwrap()
            .unwrap(),
        None
    );

    // The parent finished a disk scan before the nested mount committed.
    // Deliver its observation through the follower after the namespace changed.
    let late = "/shelf/implicit/late";
    assert!(rejected(observe(&export, &a2, late, 11)).contains("occupied or reserved"));

    let other = NativeExport {
        member: handles[leader].id(),
        root: export.root.clone(),
    };
    let second: NativeSelection =
        bincode::deserialize(&value(submit(leader, select(&other, 0, 1, true)).unwrap())).unwrap();
    let both = std::collections::BTreeMap::from([
        (export.member, a2.attached_receipt().unwrap().unwrap()),
        (other.member, second.attached_receipt().unwrap().unwrap()),
    ]);
    assert_eq!(sources("/shelf"), both);
    assert!(sources("/shelf-neighbor").is_empty());
    let second_disk = tempfile::tempdir().unwrap();
    let separate = [b'z'; 77];
    std::fs::write(second_disk.path().join(leaf), separate).unwrap();
    let scan = disk_observation(second_disk.path(), &other, &second, path, |kernel| {
        let children = kernel
            .sys_readdir_checked(&other.root, "root", true, Default::default())
            .unwrap();
        assert!(children
            .iter()
            .any(|(child, kind)| child == path && *kind == kernel::meta_store::DT_REG));
    });
    created(submit(leader, scan).unwrap());
    assert_eq!(inspect(leader, &export), Some(file(leaf, 22)));
    assert_eq!(inspect(leader, &other), Some(file(leaf, 77)));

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
    assert_eq!(state.applied_native_sources("/shelf").unwrap(), both);
    assert_eq!(
        state.native_selection(&export).unwrap(),
        NativeExportState::Selected(a2.clone())
    );
    assert_eq!(state.native_observation(&export, control).unwrap(), None);
    assert_eq!(state.get_metadata(control).unwrap(), Some(authored));
    assert_eq!(
        state.native_observation(&export, nested).unwrap(),
        None,
        "the parent disk must not serve a child through a nested mount"
    );

    for (export, disk, expected) in [
        (&export, source.path(), updated.as_slice()),
        (&other, second_disk.path(), separate.as_slice()),
    ] {
        let Some(NativeEntry::File { backend_path, size }) =
            state.native_observation(export, path).unwrap()
        else {
            panic!("missing restored native file");
        };
        let backend = PathLocalBackend::new(disk, false).unwrap();
        let ctx = OperationContext::new("reader", "root", true, None, true);
        assert_eq!(backend.read_content(&backend_path, &ctx).unwrap(), expected);
        assert_eq!(size, expected.len() as u64);
    }
    let next = state.last_applied_index() + 1;
    assert!(
        matches!(state.apply(next, &Command::FileVersion(first)).unwrap(),
        CommandResult::Error(reason) if reason.contains("selection changed"))
    );
    assert_eq!(state.last_applied_index(), next);
    assert_eq!(
        state.native_observation(&export, path).unwrap(),
        Some(file(leaf, 22))
    );

    // Removing the boundary on the restored copy cannot reveal a row from
    // the delayed scan. The file observed before the mount is the control.
    created(
        state
            .apply(
                next + 1,
                &Command::DeleteMetadata {
                    key: nested_mount.path,
                },
            )
            .unwrap(),
    );
    assert_eq!(state.native_observation(&export, late).unwrap(), None);
    assert_eq!(
        state.native_observation(&export, nested).unwrap(),
        Some(file("implicit/child", 1))
    );

    let withdraw = select(&export, a2.revision, 4, false);
    let first_receipt = value(submit(origin, withdraw.clone()).unwrap());
    let recovered_receipt = value(submit(origin, withdraw.clone()).unwrap());
    assert_eq!(first_receipt, recovered_receipt);
    let detached: NativeSelection = bincode::deserialize(&recovered_receipt).unwrap();
    assert!(!detached.attached);
    assert_eq!(
        sources("/shelf"),
        std::collections::BTreeMap::from([(
            other.member,
            second.attached_receipt().unwrap().unwrap()
        )])
    );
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
    assert!(rejected(withdraw).contains("selection changed"));
    assert_eq!(inspect(leader, &export), None);
    assert_eq!(inspect(leader, &other), Some(file(leaf, 77)));
    created(submit(origin, observe(&export, &fresh, path, 35)).unwrap());
    assert_eq!(gc(), 0);
    assert_eq!(inspect(leader, &export), Some(file(leaf, 35)));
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
    assert_eq!(inspect(leader, &other), Some(file(leaf, 77)));
    members[survivor].shutdown();
    let minority = members[leader]
        .runtime_handle()
        .block_on(async {
            tokio::time::timeout(DEADLINE, handles[leader].native_sources_at("/shelf")).await
        })
        .expect("source discovery exceeded the test deadline");
    assert!(
        matches!(
            minority,
            Err(nexus_raft::raft::RaftError::ReadBarrierTimeout)
        ),
        "{minority:?}"
    );
    members[leader].shutdown();
}

#[test]
fn an_empty_native_mount_armed_without_quorum_registers_after_a_voter_returns() {
    use kernel::kernel::convenience::MountOptions;
    let zone = "native-quorum";
    let databases: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (members, addresses, _) = start_voting_zone(zone, &databases);
    let leader = enable_voting_file_format(&members, zone);
    let source = (leader + 1) % members.len();
    let mut members: Vec<_> = members.into_iter().map(Some).collect();
    let local = members[source].take().unwrap();
    let node = local.get_zone(zone).unwrap().consensus_node();
    let runtime = local.runtime_handle();
    let root = "/external";
    assert!(runtime
        .block_on(node.native_sources_at(root))
        .unwrap()
        .is_empty());
    for peer in members.into_iter().flatten() {
        peer.shutdown();
    }

    let kernel = Arc::new(Kernel::new());
    let disk = tempfile::tempdir().unwrap();
    let ctx = OperationContext::new("operator", "root", true, None, true);
    kernel
        .mount(
            "/",
            MountOptions::new(&ctx, "root").with_metastore(Arc::new(
                kernel::meta_store::LocalMetaStore::in_memory().unwrap(),
            )),
        )
        .unwrap();
    kernel
        .mount(
            root,
            MountOptions::new(&ctx, "path-local")
                .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap()))
                .with_metastore(Arc::new(ZoneMetaStore::new(
                    node.clone(),
                    runtime.clone(),
                    "/".into(),
                ))),
        )
        .unwrap();
    let (armed, completed) = std::sync::mpsc::channel();
    let observer = Arc::clone(&kernel);
    let arming = std::thread::spawn(move || {
        observer.arm_metadata_sync(root, "root");
        armed.send(()).unwrap();
    });
    completed
        .recv_timeout(Duration::from_secs(3))
        .expect("local arm must not wait for a quorum");
    arming.join().unwrap();
    let unavailable = runtime.block_on(node.native_sources_at(root));
    assert!(
        matches!(
            unavailable,
            Err(nexus_raft::raft::RaftError::ReadBarrierTimeout)
        ),
        "{unavailable:?}"
    );
    assert!(runtime
        .block_on(node.with_state_machine(|s| s.applied_native_sources(root)))
        .unwrap()
        .is_empty());

    let peer = start(
        41 + leader as u64,
        databases[leader].path(),
        &addresses[leader],
        Some(member_tls_paths(databases[leader].path())),
    );
    let recovered = peer.get_zone(zone).unwrap().consensus_node();
    let deadline = Instant::now() + DEADLINE;
    let selected = loop {
        if let Ok(sources) = peer
            .runtime_handle()
            .block_on(recovered.native_sources_at(root))
        {
            if !sources.is_empty() {
                break sources;
            }
        }
        assert!(
            Instant::now() < deadline,
            "another voter did not see the installed source"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(
        selected.keys().copied().collect::<Vec<_>>(),
        [node.config().id]
    );
    assert_eq!(
        runtime.block_on(node.native_sources_at(root)).unwrap(),
        selected
    );
    drop(kernel);
    peer.shutdown();
    local.shutdown();
}
