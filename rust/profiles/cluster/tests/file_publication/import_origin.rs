use super::*;
use kernel::kernel::convenience::MountOptions;
use nexus_raft::raft::file_publication_trials::ImportPage;

pub(super) fn write_legacy_file(
    manager: &ZoneManager,
    zone: &str,
    address: &str,
    backend: Arc<dyn ObjectStore>,
    key: &str,
    bytes: &[u8],
    ctx: &OperationContext,
) -> (Kernel, ImportPage) {
    let node = manager.get_zone(zone).unwrap().consensus_node();
    let runtime = manager.runtime_handle();
    let native = Kernel::new();
    native.set_self_address(address);
    let store = ZoneMetaStore::new(node.clone(), runtime.clone(), "/".into());
    native
        .mount(
            "/",
            MountOptions::new(ctx, backend.name())
                .with_backend(backend.clone())
                .with_metastore(Arc::new(store)),
        )
        .unwrap();
    let written = native.write(key, ctx, bytes, 0).unwrap();
    assert!(written.hit);
    let source = backend
        .read_content(&written.content_id.unwrap(), ctx)
        .unwrap();
    assert_eq!(source, bytes);
    let owned_key = key.to_owned();
    let attributes = runtime
        .block_on(node.read_linearizable(move |sm| sm.get_metadata(&owned_key)))
        .unwrap()
        .unwrap()
        .unwrap();
    (native, single_page(key, attributes, source))
}

pub(super) fn single_page(key: &str, attributes: Vec<u8>, source: Vec<u8>) -> ImportPage {
    ImportPage {
        key: key.into(),
        attributes,
        source_root: ImportPage::commitment(0, &[0; 32], &source),
        offset: 0,
        next_page_hash: [0; 32],
        bytes: source,
        created_at_ms: None,
        modified_at_ms: None,
    }
}

pub(super) fn import_manifest(pages: &[ImportPage]) -> [u8; 32] {
    let mut sorted: Vec<_> = pages.iter().collect();
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    let mut manifest = ImportManifest::default();
    for page in sorted {
        manifest.add(page.key.as_bytes(), &page.attributes, &page.source_root);
    }
    manifest.digest()
}

fn two_legacy_sources(colliding_handles: bool) {
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    let database = tempfile::tempdir().unwrap();
    let pas_disk = tempfile::tempdir().unwrap();
    let cas_disk = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(41, database.path(), address, None);
    let zone = "archive";
    let archive = manager.create_zone(zone).unwrap();
    assert!(archive.wait_for_leader(DEADLINE));
    let runtime = manager.runtime_handle();
    let node = archive.consensus_node();
    let cas = Arc::new(
        backends::storage::cas_local::CasLocalBackend::new(cas_disk.path(), false).unwrap(),
    );
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let (cas_writer, cas_page) = write_legacy_file(
        &manager,
        zone,
        address,
        cas,
        "/indexed",
        b"file from CAS",
        &ctx,
    );
    let cas_id = FileMetadata::decode(cas_page.attributes.as_slice())
        .unwrap()
        .content_id;
    let pas_path = if colliding_handles {
        format!("/{cas_id}")
    } else {
        "/named".into()
    };
    let pas = Arc::new(PathLocalBackend::new(pas_disk.path(), false).unwrap());
    let (pas_writer, pas_page) = write_legacy_file(
        &manager,
        zone,
        address,
        pas,
        &pas_path,
        b"file from PAS",
        &ctx,
    );
    let pas_id = FileMetadata::decode(pas_page.attributes.as_slice())
        .unwrap()
        .content_id;
    assert_eq!(pas_id == cas_id, colliding_handles);
    let pages = [cas_page, pas_page];
    let manifest = import_manifest(&pages);
    let read = |kernel: &Kernel, key: &str| kernel.read(key, &ctx, 0, 0).unwrap().data.unwrap();
    for (writer, page) in [&cas_writer, &pas_writer].into_iter().zip(&pages) {
        assert_eq!(read(writer, &page.key), page.bytes);
    }
    runtime.block_on(node.enable_file_format()).unwrap();
    let submit = |op| {
        runtime
            .block_on(node.propose(Command::FileVersion(op)))
            .unwrap()
    };
    let first = submit(Operation::ImportPage(pages[0].clone()));
    assert!(matches!(first, CommandResult::Success), "{first:?}");
    let mut unchecked = pages.clone();
    unchecked[1].source_root = pages[0].source_root;
    assert!(matches!(
        submit(Operation::activate_publication(import_manifest(&unchecked))),
        CommandResult::Error(_)
    ));
    let second = submit(Operation::ImportPage(pages[1].clone()));
    let selection = submit(Operation::activate_publication(manifest));
    assert!(
        matches!(second, CommandResult::Success),
        "second independently verified source: {second:?}, activation: {selection:?}"
    );
    assert!(matches!(selection, CommandResult::Success), "{selection:?}");
    drop((cas_writer, pas_writer));
    cas_disk.close().unwrap();
    pas_disk.close().unwrap();
    manager
        .mount_subtree("root", "/archive", zone, "/", false)
        .unwrap();
    let mounted = mount_kernel(&manager, address, None);
    for (page, original_id) in pages.iter().zip([&cas_id, &pas_id]) {
        let path = format!("/archive{}", page.key);
        assert_eq!(read(&mounted, &path), page.bytes);
        assert_eq!(
            mounted.try_stat(&path, "root").unwrap().unwrap().content_id,
            Some(original_id.clone())
        );
    }
    // An imported PAS handle can still equal the relative path on a newly
    // attached disk. The published version owns both attributes and bytes.
    manager.mount("root", "/mirror", zone, false).unwrap();
    let replacement = tempfile::tempdir().unwrap();
    let file = replacement.path().join(pas_path.trim_start_matches('/'));
    std::fs::write(&file, b"x").unwrap();
    mounted
        .attach_backend(
            "/mirror",
            &ctx,
            zone,
            "path-local",
            Arc::new(PathLocalBackend::new(replacement.path(), false).unwrap()),
        )
        .unwrap();
    let alias = format!("/mirror{pas_path}");
    for prefix in ["/archive", "/mirror"] {
        let reads: Vec<_> = pages
            .iter()
            .map(|page| kernel::kernel::ReadRequest {
                path: format!("{prefix}{}", page.key),
                offset: 10,
                len: Some(3),
                timeout_ms: 0,
            })
            .collect();
        mounted.set_read_batch_max_aggregate_bytes(5);
        let limited = mounted.sys_read(&reads, &ctx);
        assert_eq!(limited.len(), 2);
        assert_eq!(
            limited[0].as_ref().unwrap().data.as_deref(),
            Some(&pages[0].bytes[10..13])
        );
        assert!(
            matches!(&limited[1], Err(kernel::kernel::KernelError::IOError(message))
            if message.contains("declared aggregate"))
        );
        mounted.set_read_batch_max_aggregate_bytes(6);
        for (row, original) in mounted.sys_read(&reads, &ctx).into_iter().zip(&pages) {
            assert_eq!(
                row.unwrap().data.as_deref(),
                Some(&original.bytes[10..13]),
                "batch path {prefix}{}",
                original.key,
            );
        }
    }
    mounted.set_read_batch_max_aggregate_bytes(usize::MAX);
    for present in [true, false] {
        if !present {
            std::fs::remove_file(&file).unwrap();
        }
        assert_eq!(read(&mounted, &alias), pages[1].bytes);
        let mut batch = mounted
            .try_stat_batch(std::slice::from_ref(&alias), "root")
            .unwrap();
        assert_eq!(batch.len(), 1);
        for observed in [
            mounted.try_stat(&alias, "root").unwrap(),
            batch.pop().unwrap(),
            mounted.stat_for_peer(&alias, "root").unwrap(),
        ] {
            let observed = observed.expect("published file remains visible through the disk alias");
            assert_eq!(
                observed.size,
                pages[1].bytes.len() as u64,
                "published Stat while namesake present={present}"
            );
            assert_eq!(observed.content_id.as_ref(), Some(&pas_id));
            assert!(!observed.is_directory);
        }
    }
    let pinned = runtime
        .block_on(node.read_linearizable(|sm| sm.published_file_view()))
        .unwrap()
        .unwrap()
        .unwrap();
    let stale = pinned.body_ref(&pas_path, pas_id.clone()).unwrap();
    if colliding_handles {
        assert!(pinned.file_body(&pas_id, 0, None).is_err());
    }
    let owner = *uuid::Uuid::now_v7().as_bytes();
    assert!(matches!(
        submit(Operation::OpenParticipant(owner)),
        CommandResult::Success
    ));
    use nexus_raft::raft::file_publication_trials::{journal::Change, FileAttributePatch};
    let attribute = submit(Operation::SetAttributes(
        FileAttributePatch {
            key: pas_path.clone(),
            defaults: Vec::new(),
            update: kernel::abc::meta_store::FileAttributeUpdate {
                mime_type: Some("text/plain".into()),
                ..Default::default()
            },
        },
        Change::proposed(Some(owner)),
    ));
    assert!(
        !matches!(attribute, CommandResult::Error(_)),
        "{attribute:?}"
    );
    let target = format!("/archive{pas_path}");
    let moved = mounted
        .sys_rename("/archive/indexed", &target, &ctx)
        .unwrap();
    assert!(moved.hit && moved.success);
    let after_rename = runtime
        .block_on(node.read_linearizable(|state| state.published_file_view()))
        .unwrap()
        .unwrap()
        .unwrap();
    let records = after_rename.journal_records(&owner).unwrap();
    drop(after_rename);
    let (destination, moved) = records
        .iter()
        .find(|(_, entry)| {
            entry.path == pas_path
                && entry
                    .before
                    .as_ref()
                    .is_some_and(|image| image.imported == Some(pages[1].source_root))
                && entry
                    .after
                    .as_ref()
                    .is_some_and(|image| image.imported == Some(pages[0].source_root))
        })
        .expect("rename recorded both destination images");
    let (source, _) = records
        .iter()
        .find(|(_, entry)| entry.path == "/indexed" && entry.after.is_none())
        .expect("rename recorded the removed source");
    assert!(pinned
        .journal_body(&owner, &pas_path, destination, VersionSide::Before)
        .unwrap()
        .is_none());
    assert_eq!(read(&mounted, &target), b"file from CAS");
    assert_eq!(
        mounted.read_local_zone_content(zone, &pas_path).unwrap(),
        b"file from CAS"
    );
    assert_eq!(
        pinned
            .head_body(&pas_path, &pas_id, contracts::FileRange::WHOLE)
            .unwrap(),
        b"file from PAS"
    );

    // Publish a partial update prepared against the destination before the rename.
    let CommandResult::Value(index) = submit(Operation::Start(b"stale".to_vec())) else {
        panic!("missing stage");
    };
    let update = submit(Operation::Publish {
        key: pas_path.clone(),
        attributes: pages[1].attributes.clone(),
        stage: u64::from_be_bytes(index.try_into().unwrap()),
        size: 5,
        expected: Some(stale),
        change: Change::proposed(None),
    });
    assert!(
        matches!(update, CommandResult::Error(ref reason) if reason.contains("changed during partial write")),
        "{update:?}"
    );
    use kernel::kernel::syscall::KernelSyscall;
    assert!(
        KernelSyscall::sys_write(&*mounted, &target, &ctx, b"X", 5)
            .unwrap()
            .hit
    );
    assert_eq!(read(&mounted, &target), b"file Xrom CAS");
    assert!(
        KernelSyscall::sys_write(&*mounted, &target, &ctx, b"new!", 0)
            .unwrap()
            .hit
    );
    assert!(
        KernelSyscall::sys_write(&*mounted, &target, &ctx, b"X", 1)
            .unwrap()
            .hit
    );
    assert_eq!(read(&mounted, &target), b"nXw!");

    use nexus_raft::raft::StateMachine;
    let snapshot = runtime
        .block_on(node.read_linearizable(|sm| sm.snapshot()))
        .unwrap()
        .unwrap();
    // Restore both journal sides through the same live file owner after losing the source disks.
    use nexus_raft::raft::file_publication_trials::ReplicatedFiles;
    let files = ReplicatedFiles(Arc::new(ZoneMetaStore::new(
        node.clone(),
        runtime.clone(),
        "/archive".into(),
    )));
    for (side, expected, root) in [
        (VersionSide::Before, b"file from PAS", pages[1].source_root),
        (VersionSide::After, b"file from CAS", pages[0].source_root),
    ] {
        let result = files
            .restore_recorded_body(&target, owner, destination.clone(), side)
            .unwrap();
        assert_eq!(result.selected.gen, result.previous.unwrap().gen + 1);
        assert_eq!(read(&mounted, &target), expected);
        let committed = runtime
            .block_on(node.read_linearizable(|sm| sm.published_file_view()))
            .unwrap()
            .unwrap()
            .unwrap();
        let id = result.selected.content_id.unwrap();
        assert_eq!(
            committed.body_ref(&pas_path, id).unwrap().imported,
            Some(root)
        );
        let (_, last) = committed.journal_records(&owner).unwrap().pop().unwrap();
        assert_eq!(last.path, pas_path);
        assert_eq!(last.after.unwrap().imported, Some(root));
    }
    drop(pinned);
    manager.shutdown();
    let restored_disk = tempfile::tempdir().unwrap();
    let db =
        nexus_raft::storage::RedbStore::open(restored_disk.path().join("restored.redb")).unwrap();
    let mut restored = nexus_raft::raft::FullStateMachine::new(&db).unwrap();
    restored.restore_snapshot(&snapshot).unwrap();
    let cold = restored.published_file_view().unwrap().unwrap();
    use nexus_raft::raft::file_publication_trials::journal::VersionSide;
    for (side, expected) in [
        (VersionSide::Before, b"file from PAS"),
        (VersionSide::After, b"file from CAS"),
    ] {
        assert_eq!(
            cold.journal_body(&owner, &pas_path, destination, side)
                .unwrap()
                .as_deref(),
            Some(expected.as_slice())
        );
    }
    assert!(cold
        .journal_body(&[0; 16], &pas_path, destination, VersionSide::Before)
        .unwrap()
        .is_none());
    assert!(cold
        .journal_body(&owner, "/indexed", destination, VersionSide::Before)
        .unwrap()
        .is_none());
    assert!(cold
        .journal_body(&owner, "/indexed", source, VersionSide::After)
        .unwrap()
        .is_none());
    assert!(cold.journal_entries(&owner).unwrap().contains(moved));
    let current =
        FileMetadata::decode(cold.metadata(&pas_path).unwrap().unwrap().as_slice()).unwrap();
    assert_eq!(
        cold.head_body(&pas_path, &current.content_id, contracts::FileRange::WHOLE)
            .unwrap(),
        b"nXw!"
    );
}

#[test]
fn independent_legacy_sources_with_distinct_handles_survive_cutover() {
    two_legacy_sources(false);
}

#[test]
fn independent_legacy_sources_with_the_same_handle_survive_cutover() {
    two_legacy_sources(true);
}

#[test]
fn interrupted_source_import_preserves_the_replacement_at_its_original_handle() {
    use nexus_raft::raft::{
        file_publication_trials::ReplicatedFiles, FullStateMachine, StateMachine,
    };
    use nexus_raft::storage::RedbStore;
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let raft = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(41, raft.path(), address, None);
    let name = "archive";
    let zone = manager.create_zone(name).unwrap();
    assert!(zone.wait_for_leader(DEADLINE));
    let node = zone.consensus_node();
    let rt = manager.runtime_handle();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let backend = Arc::new(PathLocalBackend::new(disk.path(), false).unwrap());
    let key = "/ledger";
    let page_size = nexus_raft::raft::file_publication_trials::PAGE;
    let (_, mut obsolete) = write_legacy_file(
        &manager,
        name,
        address,
        backend.clone(),
        key,
        &vec![3; page_size + 17],
        &ctx,
    );
    let tail = obsolete.bytes.split_off(page_size);
    obsolete.next_page_hash = ImportPage::commitment(page_size as u64, &[0; 32], &tail);
    obsolete.source_root = ImportPage::commitment(0, &obsolete.next_page_hash, &obsolete.bytes);
    let delayed = ImportPage {
        offset: page_size as u64,
        bytes: tail,
        next_page_hash: [0; 32],
        ..obsolete.clone()
    };
    let handle = FileMetadata::decode(obsolete.attributes.as_slice())
        .unwrap()
        .content_id;
    let propose = |op| {
        let reply = rt.block_on(node.propose(Command::FileVersion(op))).unwrap();
        assert!(matches!(reply, CommandResult::Success), "{reply:?}");
    };
    rt.block_on(node.enable_file_format()).unwrap();
    propose(Operation::ImportPage(obsolete));
    let replacement = b"new source contents";
    let (_, current) = write_legacy_file(&manager, name, address, backend, key, replacement, &ctx);
    assert_eq!(
        FileMetadata::decode(current.attributes.as_slice())
            .unwrap()
            .content_id,
        handle
    );
    let manifest = import_manifest(std::slice::from_ref(&current));
    propose(Operation::ImportPage(current));
    propose(Operation::activate_publication(manifest));
    let result = rt
        .block_on(node.propose(Command::FileVersion(Operation::ImportPage(delayed))))
        .unwrap();
    assert!(
        matches!(result, CommandResult::Error(reason) if reason.contains("import has already closed"))
    );
    drop(disk);
    let snapshot = rt
        .block_on(node.read_linearizable(|sm| sm.snapshot().unwrap()))
        .unwrap();
    let db = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&db).unwrap();
    restored.restore_snapshot(&snapshot).unwrap();
    let view = restored.published_file_view().unwrap().unwrap();
    let (published, provisional, pages) = view.objects_and_stages().unwrap();
    println!(
        "COLD_IMPORT snapshot_bytes={} published={published} provisional={provisional} pages={pages} ordinary_stage={:?}",
        snapshot.len(),
        view.next_provisional_stage(None).unwrap()
    );
    assert_eq!(
        view.head_body(key, &handle, contracts::FileRange::WHOLE)
            .unwrap(),
        replacement
    );
    let files = ReplicatedFiles(Arc::new(ZoneMetaStore::new(node, rt, "/".into())));
    assert_eq!(files.read_content(&handle, &ctx).unwrap(), replacement);
    assert_eq!(view.file_body(&handle, 0, None).unwrap(), replacement);
    manager.shutdown();
}
