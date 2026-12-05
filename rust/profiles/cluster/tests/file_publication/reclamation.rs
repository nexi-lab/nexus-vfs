use super::workspace::Workspace;
use super::*;
use nexus_raft::raft::file_publication_trials::{journal::Change, MAX_STAGING_BYTES, PAGE};
use nexus_raft::raft::{FullStateMachine, StateMachine};
use nexus_raft::transport::proto::nexus::core::FileMetadata;
use prost::Message;

fn begin(w: &Workspace, bytes: &[u8]) -> u64 {
    let reply = w.apply(Command::FileVersion(Operation::Start(bytes.to_vec())));
    let CommandResult::Value(id) = reply else {
        panic!("{reply:?}")
    };
    u64::from_be_bytes(id.try_into().unwrap())
}

fn reclaim(stage: u64, observed_size: u64) -> Command {
    Command::FileVersion(Operation::ReclaimStage {
        stage,
        observed_size,
    })
}

fn publish(stage: u64, size: u64) -> Command {
    let path = "/archive/winner";
    Command::FileVersion(Operation::Publish {
        key: path.into(),
        attributes: FileMetadata {
            path: path.into(),
            ..Default::default()
        }
        .encode_to_vec(),
        stage,
        size,
        expected: None,
        change: Change::proposed(None),
    })
}

fn counts(sm: &FullStateMachine) -> (usize, usize, usize) {
    sm.published_file_view()
        .unwrap()
        .unwrap()
        .objects_and_stages()
        .unwrap()
}

#[test]
fn bounded_extents_reopen_as_pages_and_publish_only_the_complete_prefix() {
    let w = Workspace::new();
    let contents: Vec<u8> = (0..MAX_STAGING_BYTES + PAGE + 17)
        .map(|offset| ((offset / PAGE) * 11 + offset % 197) as u8)
        .collect();
    let extent = |op| w.apply(Command::FileVersion(op));
    assert!(matches!(
        extent(Operation::Start(contents.clone())),
        CommandResult::Error(_)
    ));
    assert_eq!(counts(&w.cold_image()), (0, 0, 0));
    let (first, tail) = contents.split_at(MAX_STAGING_BYTES);
    let stage = begin(&w, first);
    let append = |offset, bytes: &[u8]| {
        extent(Operation::Extend {
            stage,
            offset,
            bytes: bytes.to_vec(),
        })
    };
    let offset = first.len() as u64;
    for rejected in [
        append(0, tail),
        append(offset, &contents),
        append(offset, &[]),
    ] {
        assert!(matches!(rejected, CommandResult::Error(_)));
    }
    assert!(matches!(
        w.apply(publish(stage, contents.len() as u64)),
        CommandResult::Error(_)
    ));
    assert!(matches!(append(offset, tail), CommandResult::Success));
    assert!(matches!(append(offset, tail), CommandResult::Error(_)));
    assert!(matches!(
        append(contents.len() as u64, b"late"),
        CommandResult::Error(_)
    ));

    let mut cold = w.cold_image();
    let pages = contents.len().div_ceil(PAGE);
    assert_eq!(counts(&cold), (0, 1, pages));
    assert!(cold
        .published_file_view()
        .unwrap()
        .unwrap()
        .metadata("/archive/winner")
        .unwrap()
        .is_none());
    let command = publish(stage, contents.len() as u64);
    assert!(matches!(
        cold.apply(cold.last_applied_index() + 1, &command).unwrap(),
        CommandResult::Value(_)
    ));
    assert!(matches!(w.apply(command), CommandResult::Value(_)));
    assert_eq!(counts(&cold), (1, 0, pages));
    let view = cold.published_file_view().unwrap().unwrap();
    let row = view.metadata("/archive/winner").unwrap().unwrap();
    let metadata = FileMetadata::decode(row.as_slice()).unwrap();
    assert_eq!(
        view.file_body(&metadata.content_id, 0, None).unwrap(),
        contents
    );
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let live = w.observer.read("/right/winner", &ctx, 0, 0).unwrap();
    assert_eq!(live.data.as_deref(), Some(contents.as_slice()));
    for boundary in [PAGE, MAX_STAGING_BYTES, contents.len() - 17] {
        let offset = boundary - 3;
        let range = view
            .file_body(&metadata.content_id, offset as u64, Some(8))
            .unwrap();
        assert_eq!(range, contents[offset..offset + 8]);
    }
}

#[test]
fn unpublished_stage_fences_a_delayed_writer_and_resumes_from_a_cold_snapshot() {
    let w = Workspace::new();
    let owner = w.new_owner();
    let predecessor = w.track(owner, "/left/keep", b"first");
    let ctx = OperationContext::new("owner", "root", true, None, true);
    assert!(
        w.observer
            .write("/right/keep", &ctx, b"second", 0)
            .unwrap()
            .hit
    );
    let successor = w
        .observer
        .read("/right/keep", &ctx, 0, 0)
        .unwrap()
        .content_id
        .unwrap();
    let page = vec![13; PAGE];
    let stage = begin(&w, &page);
    for n in 1..9 {
        assert!(matches!(
            w.apply(Command::FileVersion(Operation::Extend {
                stage,
                offset: (n * PAGE) as u64,
                bytes: page.clone()
            })),
            CommandResult::Success
        ));
    }
    let total = (9 * PAGE) as u64;
    assert!(matches!(
        w.apply(reclaim(stage, PAGE as u64)),
        CommandResult::Success
    ));
    assert_eq!(counts(&w.cold_image()), (2, 1, 11));
    assert!(matches!(
        w.apply(reclaim(stage, total)),
        CommandResult::Success
    ));
    assert_eq!(counts(&w.cold_image()), (2, 1, 7));

    // Even with the exact remaining prefix, a paused writer cannot expose or extend it.
    let prefix = (5 * PAGE) as u64;
    for delayed in [
        publish(stage, total),
        publish(stage, prefix),
        Command::FileVersion(Operation::Extend {
            stage,
            offset: prefix,
            bytes: page,
        }),
    ] {
        assert!(matches!(w.apply(delayed), CommandResult::Error(_)));
    }
    let mut restored = w.cold_image();
    let command = reclaim(stage, total);
    for expected in [(2, 1, 3), (2, 0, 2), (2, 0, 2)] {
        assert!(matches!(w.apply(command.clone()), CommandResult::Success));
        let next = restored.last_applied_index() + 1;
        assert!(matches!(
            restored.apply(next, &command).unwrap(),
            CommandResult::Success
        ));
        assert_eq!(counts(&restored), expected);
        assert_eq!(counts(&w.cold_image()), expected);
    }
    let view = restored.published_file_view().unwrap().unwrap();
    assert!(view.metadata("/archive/winner").unwrap().is_none());
    assert_eq!(view.file_body(&predecessor, 0, None).unwrap(), b"first");
    assert_eq!(view.file_body(&successor, 0, None).unwrap(), b"second");
    assert_eq!(view.journal_entries(&owner).unwrap().len(), 2);
}

#[test]
fn a_winning_publication_survives_delayed_reclamation_and_empty_stages_can_retire() {
    let w = Workspace::new();
    let empty = begin(&w, b"");
    let stage = begin(&w, b"winner");
    assert!(matches!(
        w.apply(publish(stage, 6)),
        CommandResult::Value(_)
    ));
    assert!(matches!(w.apply(reclaim(empty, 0)), CommandResult::Success));
    assert!(matches!(w.apply(reclaim(stage, 6)), CommandResult::Success));
    assert_eq!(counts(&w.cold_image()), (1, 0, 1));
    let ctx = OperationContext::new("reader", "root", true, None, true);
    assert_eq!(
        w.observer
            .read("/right/winner", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"winner".as_slice())
    );
}

#[test]
fn four_refused_mounted_writes_release_only_their_provisional_pages() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = w.new_owner();
    let original = w.track(owner, "/left/guard", b"kept");
    let payload = vec![7; PAGE + 17];
    for _ in 0..4 {
        assert!(w
            .observer
            .write("/right/guard/child", &ctx, &payload, 0)
            .is_err());
    }
    let old = w.cold_image();
    let snapshot = old.published_file_view().unwrap().unwrap();
    assert_eq!(counts(&old), (1, 4, 9));
    let mut cursor = None;
    for _ in 0..4 {
        let (stage, size) = snapshot.next_provisional_stage(cursor).unwrap().unwrap();
        cursor = Some(stage);
        assert_eq!(size, payload.len() as u64);
        assert!(matches!(
            w.apply(reclaim(stage, size)),
            CommandResult::Success
        ));
    }
    assert!(snapshot.next_provisional_stage(cursor).unwrap().is_none());
    let restored = w.cold_image();
    assert_eq!(counts(&restored), (1, 0, 1));
    let view = restored.published_file_view().unwrap().unwrap();
    assert_eq!(view.file_body(&original, 0, None).unwrap(), b"kept");
    assert_eq!(view.journal_entries(&owner).unwrap().len(), 1);
    assert!(view.metadata("/archive/guard/child").unwrap().is_none());
}

pub(super) fn reclaim_next_provisional(manager: &ZoneManager, zone: &str) -> Option<(u64, u64)> {
    let node = manager.get_zone(zone).unwrap().consensus_node();
    manager.runtime_handle().block_on(async {
        let snapshot = node
            .read_linearizable(|state| state.published_file_view().unwrap().unwrap())
            .await
            .unwrap();
        let (stage, size) = snapshot.next_provisional_stage(None).unwrap()?;
        drop(snapshot);
        assert!(matches!(
            node.propose(reclaim(stage, size)).await.unwrap(),
            CommandResult::Success
        ));
        Some((stage, size))
    })
}

#[test]
#[ignore = "measure retained file bodies and encoded snapshots across mounted overwrites"]
fn cold_snapshot_footprint_after_overwrite_and_unlink() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let original = b"original protected bytes";
    let next = b"new protected contents";
    let protected = "/left/protected";
    assert!(w.caller.write(protected, &ctx, original, 0).unwrap().hit);
    let owner = w.new_owner();
    w.track(owner, protected, next);
    let node = w.manager.get_zone("documents").unwrap().consensus_node();
    let measure = |phase| {
        let live = w
            .manager
            .runtime_handle()
            .block_on(node.read_linearizable(|state| state.snapshot().unwrap()))
            .unwrap();
        let db = nexus_raft::storage::RedbStore::open_temporary().unwrap();
        let mut cold = FullStateMachine::new(&db).unwrap();
        cold.restore_snapshot(&live).unwrap();
        let view = cold.published_file_view().unwrap().unwrap();
        let (published, provisional, pages) = view.objects_and_stages().unwrap();
        println!("FILE_FOOTPRINT {phase} snapshot_bytes={} published={published} provisional={provisional} pages={pages}", live.len());
        let history = view.journal_entries(&owner).unwrap();
        let [change] = history.as_slice() else {
            panic!("expected one tracked write")
        };
        for (image, expected) in [
            (change.before.as_ref().unwrap(), original.as_slice()),
            (change.after.as_ref().unwrap(), next.as_slice()),
        ] {
            let metadata = FileMetadata::decode(&image[..]).unwrap();
            assert_eq!(
                view.version_body(&metadata.content_id, image.imported.as_ref(), 0, None)
                    .unwrap(),
                expected
            );
        }
        view.metadata("/archive/transient").unwrap()
    };

    assert!(measure("before").is_none());
    let mut bytes = vec![0; 2 * 1024 * 1024];
    for version in 1..=8 {
        bytes.fill(version);
        assert!(
            w.observer
                .write("/right/transient", &ctx, &bytes, 0)
                .unwrap()
                .hit
        );
        if version == 1 || version == 8 {
            let image = measure(if version == 1 { "first" } else { "eighth" }).unwrap();
            assert_eq!(
                FileMetadata::decode(image.as_slice()).unwrap().size,
                bytes.len() as i64
            );
            let read = w.caller.read("/left/transient", &ctx, 0, 0).unwrap();
            assert_eq!(read.data.as_deref(), Some(bytes.as_slice()));
        }
    }
    assert!(w.caller.unlink("/left/transient", &ctx, false).unwrap().hit);
    assert!(measure("unlinked").is_none());
    assert_eq!(
        w.observer
            .read("/right/protected", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(next.as_slice())
    );
}

#[test]
fn unencodable_attributes_leave_no_file_stage_or_namespace_change() {
    use kernel::abc::object_store::FilePublisher;
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let path = "/left/document";
    let original = b"previous version";
    assert!(w.caller.write(path, &ctx, original, 0).unwrap().hit);
    let proposed = vec![5; PAGE + 1];
    for (key, offset, modified, created) in [
        ("/left/new", 0, Some(i64::MAX), None),
        (path, 1, None, Some(i64::MAX)),
    ] {
        let attributes = kernel::meta_store::FileMetadata {
            path: key.into(),
            modified_at_ms: modified,
            created_at_ms: created,
            ..Default::default()
        };
        let Err(error) = w.files.replace(attributes, &proposed, offset) else {
            panic!("unencodable file attributes were accepted")
        };
        assert!(error.to_string().contains("time"), "{error}");
    }
    let state = w.cold_image();
    let view = state.published_file_view().unwrap().unwrap();
    assert!(view.metadata("/archive/new").unwrap().is_none());
    assert_eq!(
        w.observer
            .read("/right/document", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(original.as_slice())
    );
    assert_eq!(counts(&state), (1, 0, 1));
}
