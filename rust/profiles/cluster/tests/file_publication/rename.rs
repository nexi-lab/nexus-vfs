use super::workspace::Workspace;
use super::*;
use kernel::meta_store::FileMetadata;
use nexus_raft::raft::StateMachine;
use prost::Message;

#[test]
fn mounted_rename_preserves_both_tracked_paths_and_the_replaced_body() {
    use nexus_raft::transport::proto::nexus::core::FileMetadata as WireMetadata;
    let workspace = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = workspace.new_owner();
    let from_id = workspace.track(owner, "/left/from", b"contents being moved");
    let to_id = workspace.track(owner, "/left/to", b"contents being replaced");
    let moved = workspace.caller.sys_rename("/left/from", "/left/to", &ctx);
    let source = workspace
        .observer
        .try_stat("/right/from", "root")
        .unwrap()
        .map(|s| s.content_id);
    let dest = workspace.observer.read("/right/to", &ctx, 0, 0).unwrap();
    let restored = workspace.cold_image();
    let view = restored.published_file_view().unwrap().unwrap();
    let history = view.journal_entries(&owner).unwrap();
    assert!(
        moved
            .as_ref()
            .is_ok_and(|result| result.hit && result.success),
        "rename={moved:?}, source={source:?}, destination={:?}, history={}",
        dest.data,
        history.len()
    );
    assert!(source.is_none());
    assert_eq!(
        dest.data.as_deref(),
        Some(b"contents being moved".as_slice())
    );
    assert_eq!(
        view.file_body(&to_id, 0, None).unwrap(),
        b"contents being replaced"
    );
    assert_eq!(history.len(), 4);
    let content = |bytes: &[u8]| WireMetadata::decode(bytes).unwrap().content_id;
    assert_eq!(history[2].path, "/archive/from");
    assert_eq!(
        history[2].before.as_deref().map(content),
        Some(from_id.clone())
    );
    assert!(history[2].after.is_none());
    assert_eq!(history[3].path, "/archive/to");
    assert_eq!(history[3].before.as_deref().map(content), Some(to_id));
    assert_eq!(history[3].after.as_deref().map(content), Some(from_id));
    assert_ne!(history[2].event, history[3].event);
}

#[test]
fn directory_move_records_every_affected_path_and_releases_them_together() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = w.new_owner();
    w.files
        .replace_file(
            FileMetadata {
                path: "/left/books/a".into(),
                ..Default::default()
            },
            b"first",
            0,
            None,
        )
        .unwrap();
    w.track(owner, "/left/books/b", b"second");
    let rival = w.new_owner();
    let result = w
        .caller
        .sys_rename("/left/books", "/left/shelf", &ctx)
        .unwrap();
    assert!(result.success && result.is_directory);
    assert!(result.old_content_id.is_none());
    assert!(w
        .observer
        .try_stat("/right/books", "root")
        .unwrap()
        .is_none());
    for (name, body) in [("a", b"first".as_slice()), ("b", b"second".as_slice())] {
        let dest = format!("/right/shelf/{name}");
        assert_eq!(
            w.observer.read(&dest, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(body)
        );
        for root in ["books", "shelf"] {
            let path = format!("/left/{root}/{name}");
            assert!(w
                .files
                .replace_file(
                    FileMetadata {
                        path,
                        ..Default::default()
                    },
                    b"rival",
                    0,
                    Some(rival)
                )
                .is_err());
        }
    }
    let restored = w.cold_image();
    let view = restored.published_file_view().unwrap().unwrap();
    let entries = view.journal_entries(&owner).unwrap();
    assert_eq!(
        entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
        [
            "/archive/books/b",
            "/archive/books/a",
            "/archive/shelf/a",
            "/archive/books/b",
            "/archive/shelf/b"
        ]
    );
    assert_eq!(
        entries
            .iter()
            .map(|e| e.event)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        5
    );
    assert!(matches!(
        w.apply(Command::FileVersion(Operation::CommitParticipant(owner))),
        CommandResult::Success
    ));
    for path in ["/left/books/a", "/left/shelf/b"] {
        w.track(rival, path, b"new owner");
    }
}

#[test]
fn refused_rename_preserves_original_bytes_and_both_transaction_histories() {
    use kernel::kernel::KernelError;
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let a = w.new_owner();
    let b = w.new_owner();
    w.track(a, "/left/first", b"A");
    w.track(b, "/left/second", b"B");
    let mut cold = w.cold_image();
    for is_pas in [false, true] {
        let command = Command::RenameMetadata {
            old_key: "/archive/first".into(),
            new_key: "/archive/second".into(),
            is_pas,
        };
        let index = cold.last_applied_index() + 1;
        assert!(matches!(cold.apply(index, &command).unwrap(),
            CommandResult::Error(msg) if msg.contains("replicated file publication")));
    }
    assert!(w
        .caller
        .sys_rename("/left/first", "/left/second", &ctx)
        .is_err());
    for (name, data) in [("first", b"A"), ("second", b"B")] {
        assert_eq!(
            w.observer
                .read(&format!("/right/{name}"), &ctx, 0, 0)
                .unwrap()
                .data
                .as_deref(),
            Some(data.as_slice())
        );
    }
    assert!(
        w.caller
            .sys_rename("/left/first", "/left/first", &ctx)
            .unwrap()
            .success
    );
    assert!(matches!(
        w.caller.sys_rename("/left/missing", "/left/second", &ctx),
        Err(KernelError::FileNotFound(_))
    ));
    assert!(matches!(
        w.caller.sys_rename("/left/first", "/left/second/new", &ctx),
        Err(KernelError::FileExists(_))
    ));
    w.track(b, "/left/existing/child", b"child");
    assert!(matches!(
        w.caller.sys_rename("/left/first", "/left/existing", &ctx),
        Err(KernelError::FileExists(_))
    ));
    assert!(matches!(
        w.caller.sys_rename("/left/existing", "/left/second", &ctx),
        Err(KernelError::FileExists(_))
    ));
    assert!(w
        .caller
        .sys_rename("/left/existing", "/left/existing/nested", &ctx)
        .is_err());
    w.files.unlink_file("/left/second", Some(b)).unwrap();
    assert!(w
        .caller
        .sys_rename("/left/first", "/left/second", &ctx)
        .is_err());
    let cold = w.cold_image();
    let v = cold.published_file_view().unwrap().unwrap();
    assert!(v.metadata("/archive/first").unwrap().is_some());
    assert!(v.metadata("/archive/second").unwrap().is_none());
    assert_eq!(v.journal_entries(&a).unwrap().len(), 1);
    assert_eq!(v.journal_entries(&b).unwrap().len(), 3);
}

#[test]
fn mounted_rename_commits_one_entry_regardless_of_body_size() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let store = w.manager.get_zone("documents").unwrap().consensus_node();
    let state = || {
        w.manager
            .runtime_handle()
            .block_on(store.read_linearizable(|sm| {
                (
                    sm.last_applied_index(),
                    sm.published_file_view()
                        .unwrap()
                        .unwrap()
                        .objects_and_stages()
                        .unwrap(),
                )
            }))
            .unwrap()
    };
    let bodies = [vec![7; 4096], vec![11; 2 * 1024 * 1024]];
    let paths = [
        ["/left/small", "/left/small-next"],
        ["/left/large", "/left/large-next"],
    ];
    for tracked in [false, true] {
        let owner = tracked.then(|| w.new_owner());
        for (pair, body) in paths.iter().zip(&bodies) {
            w.files
                .replace_file(
                    FileMetadata {
                        path: pair[0].into(),
                        ..Default::default()
                    },
                    body,
                    0,
                    owner,
                )
                .unwrap();
        }
        let initial = state();
        let mut times = [Vec::new(), Vec::new()];
        for turn in 0..24 {
            for i in [turn % 2, 1 - turn % 2] {
                let started = Instant::now();
                let result = w
                    .caller
                    .sys_rename(paths[i][turn % 2], paths[i][1 - turn % 2], &ctx)
                    .unwrap();
                times[i].push(started.elapsed().as_micros());
                assert!(result.success);
            }
        }
        let (index, objects) = state();
        assert_eq!(index - initial.0, 48);
        assert_eq!(objects, initial.1);
        for i in 0..2 {
            let path = paths[i][0].replace("/left/", "/right/");
            assert_eq!(
                w.observer.read(&path, &ctx, 0, 0).unwrap().data.as_ref(),
                Some(&bodies[i])
            );
            times[i].sort_unstable();
            eprintln!(
                "rename tracked={tracked} bytes={} samples={} p50_us={} p95_us={}",
                bodies[i].len(),
                times[i].len(),
                times[i][11],
                times[i][22]
            );
        }
    }
}

#[test]
fn implicit_directory_rename_respects_the_reserved_destination_root() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let from = w.new_owner();
    let to = w.new_owner();
    w.track(to, "/left/destination", b"prior file");
    w.files.unlink_file("/left/destination", Some(to)).unwrap();
    w.track(from, "/left/source/child", b"tracked child");
    let outcome = w
        .caller
        .sys_rename("/left/source", "/left/destination", &ctx);
    assert!(
        outcome.is_err(),
        "rename crossed another transaction's reserved directory root: {outcome:?}"
    );
    assert_eq!(
        w.observer
            .read("/right/source/child", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"tracked child".as_slice())
    );
    assert!(w
        .observer
        .try_stat("/right/destination", "root")
        .unwrap()
        .is_none());
    assert!(matches!(
        w.apply(Command::FileVersion(Operation::CommitParticipant(from))),
        CommandResult::Success
    ));
    assert!(
        w.caller
            .sys_rename("/left/source", "/left/destination", &ctx)
            .unwrap()
            .success
    );
    let state = w.cold_image();
    let v = state.published_file_view().unwrap().unwrap();
    let history = v.journal_entries(&to).unwrap();
    assert_eq!(
        history.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
        [
            "/archive/destination",
            "/archive/destination",
            "/archive/source/child",
            "/archive/destination/child"
        ]
    );
}
