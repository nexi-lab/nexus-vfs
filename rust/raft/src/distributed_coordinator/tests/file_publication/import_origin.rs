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

fn changed_source_at_cutover(external_write: bool) {
    let database = tempfile::tempdir().unwrap();
    let source_disk = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(41, database.path(), address, None);
    let zone = "archive";
    let archive = manager.create_zone(zone).unwrap();
    assert!(archive.wait_for_leader(DEADLINE));
    let runtime = manager.runtime_handle();
    let node = archive.consensus_node();
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let pas = Arc::new(PathLocalBackend::new(source_disk.path(), false).unwrap());
    let key = "/ledger";
    let (writer, page) = write_legacy_file(&manager, zone, address, pas, key, b"old body", &ctx);
    let captured = page.attributes.clone();
    let manifest = import_manifest(std::slice::from_ref(&page));
    let updated = b"new body";
    runtime.block_on(node.enable_file_format()).unwrap();
    let submit = |op| {
        runtime
            .block_on(node.propose(Command::FileVersion(op)))
            .unwrap()
    };
    let prepared = submit(Operation::ImportPage(page));
    assert!(matches!(prepared, CommandResult::Success), "{prepared:?}");
    if external_write {
        std::fs::write(source_disk.path().join("ledger"), updated).unwrap();
    } else {
        assert!(writer.write(key, &ctx, updated, 0).unwrap().hit);
    }
    assert_eq!(writer.read(key, &ctx, 0, 0).unwrap().data.unwrap(), updated);
    let current = runtime
        .block_on(node.read_linearizable(|sm| sm.get_metadata("/ledger")))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(current == captured, external_write);
    let selected = submit(Operation::ActivatePublication(manifest));
    let active = runtime
        .block_on(node.read_linearizable(|sm| sm.raft_publication_active()))
        .unwrap()
        .unwrap();
    if active {
        manager
            .mount_subtree("root", "/archive", zone, "/", false)
            .unwrap();
        let mounted = mount_kernel(&manager, address, None);
        let visible = mounted
            .read("/archive/ledger", &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap();
        assert_eq!(
            visible, updated,
            "activation {selected:?} selected an older source"
        );
    } else {
        assert!(matches!(selected, CommandResult::Error(_)), "{selected:?}");
        assert_eq!(writer.read(key, &ctx, 0, 0).unwrap().data.unwrap(), updated);
    }
    manager.shutdown();
}

#[test]
fn a_vfs_overwrite_after_import_staging_survives_cutover() {
    changed_source_at_cutover(false);
}

#[test]
fn an_external_overwrite_after_import_staging_survives_cutover() {
    changed_source_at_cutover(true);
}
