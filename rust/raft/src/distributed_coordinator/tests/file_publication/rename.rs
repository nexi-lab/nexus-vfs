use super::*;
use crate::raft::StateMachine;
use crate::storage::RedbStore;
use crate::zone_meta_store::files::ReplicatedFiles;
use kernel::meta_store::FileMetadata;
use prost::Message;

use crate::raft::file_versions::journal::Id;

struct Workspace {
    manager: Arc<ZoneManager>,
    disk: tempfile::TempDir,
    caller: Arc<Kernel>,
    observer: Arc<Kernel>,
    files: ReplicatedFiles,
}

impl Workspace {
    fn new() -> Self {
        let disk = tempfile::tempdir().unwrap();
        let address = "127.0.0.1:0";
        let manager = start(83, disk.path(), address, None);
        let zone = manager.create_zone("documents").unwrap();
        assert!(zone.wait_for_leader(DEADLINE));
        select_empty_zone(&manager, "documents");
        for mount in ["/left", "/right"] {
            manager
                .mount_subtree("root", mount, "documents", "/archive", false)
                .unwrap();
        }
        let files = ReplicatedFiles(Arc::new(ZoneMetaStore::new_with_subtree(
            zone.consensus_node(),
            manager.runtime_handle(),
            "/left".into(),
            "/archive".into(),
        )));
        let caller = mount_kernel(&manager, address, None);
        let observer = mount_kernel(&manager, address, None);
        Self {
            manager,
            disk,
            caller,
            observer,
            files,
        }
    }

    fn new_owner(&self) -> Id {
        let id = *uuid::Uuid::now_v7().as_bytes();
        assert!(matches!(
            self.apply(Command::FileVersion(Operation::OpenParticipant(id))),
            CommandResult::Success
        ));
        id
    }

    fn apply(&self, command: Command) -> CommandResult {
        let node = self.manager.get_zone("documents").unwrap().consensus_node();
        self.manager
            .runtime_handle()
            .block_on(node.propose(command))
            .unwrap()
    }

    fn track(&self, owner: Id, path: &str, bytes: &[u8]) -> String {
        self.files
            .replace_file(
                FileMetadata {
                    path: path.into(),
                    ..Default::default()
                },
                bytes,
                0,
                Some(owner),
            )
            .unwrap()
            .selected
            .content_id
            .unwrap()
    }

    fn cold_image(&self) -> crate::raft::FullStateMachine {
        let node = self.manager.get_zone("documents").unwrap().consensus_node();
        let snapshot = self
            .manager
            .runtime_handle()
            .block_on(node.read_linearizable(|s| s.snapshot().unwrap()))
            .unwrap();
        let db = RedbStore::open(self.disk.path().join(uuid::Uuid::now_v7().to_string())).unwrap();
        let mut restored = crate::raft::FullStateMachine::new(&db).unwrap();
        restored.restore_snapshot(&snapshot).unwrap();
        restored
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.manager.shutdown();
    }
}

#[test]
fn mounted_rename_preserves_both_tracked_paths_and_the_replaced_body() {
    use crate::transport::proto::nexus::core::FileMetadata as WireMetadata;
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
    let view = restored.selected_file_view().unwrap().unwrap();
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
    let view = restored.selected_file_view().unwrap().unwrap();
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
    let v = cold.selected_file_view().unwrap().unwrap();
    assert!(v.metadata("/archive/first").unwrap().is_some());
    assert!(v.metadata("/archive/second").unwrap().is_none());
    assert_eq!(v.journal_entries(&a).unwrap().len(), 1);
    assert_eq!(v.journal_entries(&b).unwrap().len(), 3);
}

fn move_command() -> Command {
    Command::FileVersion(Operation::Rename {
        from: "/archive/from".into(),
        to: "/archive/to".into(),
        event: [0, 0, 0, 0, 0, 17, 0x70, 0, 0x80, 0, 1, 2, 3, 4, 5, 6],
    })
}

#[test]
#[ignore = "subprocess for the committed rename interruption test"]
fn interrupt_move() {
    let db = RedbStore::open(std::env::var_os("NEXUS_TEST_FILE_JOURNAL_DB").unwrap()).unwrap();
    let mut state = crate::raft::FullStateMachine::new(&db).unwrap();
    let index = state.last_applied_index() + 1;
    assert!(matches!(
        state.apply(index, &move_command()).unwrap(),
        CommandResult::Value(_)
    ));
    assert_eq!(
        std::env::var("NEXUS_TEST_FILE_JOURNAL_STOP").unwrap(),
        "rename-after-commit"
    );
    std::process::exit(73)
}

#[test]
fn interrupted_rename_recovers_both_names_and_replays_the_same_two_events() {
    use crate::transport::proto::nexus::core::FileMetadata as WireMetadata;
    let w = Workspace::new();
    let owner = w.new_owner();
    let from = w.track(owner, "/left/from", b"source");
    let to = w.track(owner, "/left/to", b"target");
    let base = w.cold_image();
    let image = base.snapshot().unwrap();
    let previous_index = base.last_applied_index();
    let mut final_events = None;
    for (point, code, committed) in [
        ("after-journal", 72, false),
        ("rename-after-source-removal", 74, false),
        ("rename-after-commit", 73, true),
    ] {
        let path = w.disk.path().join(format!("{point}.redb"));
        {
            let db = RedbStore::open(&path).unwrap();
            crate::raft::FullStateMachine::new(&db)
                .unwrap()
                .restore_snapshot(&image)
                .unwrap();
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "distributed_coordinator::tests::file_publication::rename::interrupt_move",
            ])
            .env("NEXUS_TEST_FILE_JOURNAL_DB", &path)
            .env("NEXUS_TEST_FILE_JOURNAL_STOP", point)
            .status()
            .unwrap();
        assert_eq!(child.code(), Some(code), "{point}");
        let db = RedbStore::open(&path).unwrap();
        let mut state = crate::raft::FullStateMachine::new(&db).unwrap();
        let view = state.selected_file_view().unwrap().unwrap();
        let identity = |name| {
            view.metadata(name)
                .unwrap()
                .map(|raw| WireMetadata::decode(raw.as_slice()).unwrap().content_id)
        };
        assert_eq!(
            identity("/archive/from"),
            (!committed).then(|| from.clone())
        );
        assert_eq!(
            identity("/archive/to"),
            Some(if committed { from.clone() } else { to.clone() })
        );
        assert_eq!(
            view.journal_entries(&owner).unwrap().len(),
            if committed { 4 } else { 2 }
        );
        assert_eq!(view.file_body(&from, 0, None).unwrap(), b"source");
        assert_eq!(view.file_body(&to, 0, None).unwrap(), b"target");
        assert_eq!(
            state.last_applied_index(),
            previous_index + u64::from(committed)
        );
        drop(view);
        for _ in 0..2 {
            state.apply(previous_index + 1, &move_command()).unwrap();
        }
        let done = state.selected_file_view().unwrap().unwrap();
        assert!(done.metadata("/archive/from").unwrap().is_none());
        let target = done.metadata("/archive/to").unwrap().unwrap();
        assert_eq!(
            WireMetadata::decode(target.as_slice()).unwrap().content_id,
            from
        );
        let history = done.journal_entries(&owner).unwrap();
        assert_eq!(history.len(), 4);
        if let Some(expected) = &final_events {
            assert_eq!(&history, expected);
        } else {
            final_events = Some(history);
        }
    }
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
                    sm.selected_file_view()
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
    let v = state.selected_file_view().unwrap().unwrap();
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
