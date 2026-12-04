use super::*;
use crate::raft::file_versions::ImportPage;
use kernel::kernel::convenience::MountOptions;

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
    let page = ImportPage {
        key: key.into(),
        attributes,
        source_root: ImportPage::commitment(0, &[0; 32], &source),
        offset: 0,
        next_page_hash: [0; 32],
        bytes: source,
        created_at_ms: None,
        modified_at_ms: None,
    };
    (native, page)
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
    use crate::transport::proto::nexus::core::FileMetadata;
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
    let second = submit(Operation::ImportPage(pages[1].clone()));
    let selection = submit(Operation::ActivatePublication(manifest));
    if !matches!(second, CommandResult::Success) {
        assert!(
            matches!(selection, CommandResult::Error(_)),
            "{selection:?}"
        );
        assert!(!runtime
            .block_on(node.read_linearizable(|state| state.raft_publication_active()))
            .unwrap()
            .unwrap());
        for (writer, page) in [&cas_writer, &pas_writer].into_iter().zip(&pages) {
            assert_eq!(read(writer, &page.key), page.bytes);
        }
    }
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
    for (page, original_id) in pages.iter().zip([cas_id, pas_id]) {
        let path = format!("/archive{}", page.key);
        assert_eq!(read(&mounted, &path), page.bytes);
        assert_eq!(
            mounted.try_stat(&path, "root").unwrap().unwrap().content_id,
            Some(original_id)
        );
    }
    manager.shutdown();
}

#[test]
fn independent_legacy_sources_with_distinct_handles_survive_cutover() {
    two_legacy_sources(false);
}

#[test]
fn independent_legacy_sources_with_the_same_handle_survive_cutover() {
    two_legacy_sources(true);
}
