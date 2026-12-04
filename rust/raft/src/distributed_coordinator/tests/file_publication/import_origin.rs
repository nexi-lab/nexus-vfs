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
