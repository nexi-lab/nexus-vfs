//! A late mount opener and a lost registration reply through the actual zone store.
use super::*;
use kernel::abc::meta_store::NativeMountReceipt;
use kernel::abc::meta_store::NativeMountRegistration;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

pub(super) struct Controlled {
    store: Arc<PausedStore>,
    inner: Box<dyn NativeMountRegistration>,
    tried: AtomicBool,
}

impl Controlled {
    pub(super) fn new(store: Arc<PausedStore>, inner: Box<dyn NativeMountRegistration>) -> Self {
        Self {
            store,
            inner,
            tried: AtomicBool::new(false),
        }
    }
}

impl NativeMountRegistration for Controlled {
    fn confirm(&self, source: &NativeMountLifetime) -> StoreResult<Option<NativeMountReceipt>> {
        self.store.wait();
        let result = self.inner.confirm(source)?;
        let PauseAt::Registration {
            receipts,
            lose_first,
        } = &self.store.at
        else {
            panic!("expected a registration probe");
        };
        receipts.send(result.map(|r| r.revision)).unwrap();
        if *lose_first && !self.tried.swap(true, Ordering::Relaxed) {
            return Err(kernel::meta_store::MetaStoreError::Unavailable(
                "lost committed reply".into(),
            ));
        }
        Ok(result)
    }
}

#[test]
fn replaced_mount_cannot_reclaim_its_subtree_after_the_new_owner_loses_a_reply() {
    let home = tempfile::tempdir().unwrap();
    let manager = nexus_raft::ZoneManager::with_node_id(
        "source",
        41,
        home.path().to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
    )
    .unwrap();
    manager.allow_storage_upgrade();
    let zone = manager.create_zone("library").unwrap();
    let budget = Duration::from_secs(30);
    assert!(zone.wait_for_leader(budget));
    let node = zone.consensus_node();
    let runtime = manager.runtime_handle();
    assert!(matches!(
        runtime.block_on(node.enable_file_format()).unwrap(),
        nexus_raft::raft::CommandResult::Success
    ));
    let store = Arc::new(
        nexus_raft::zone_meta_store::ZoneMetaStore::new_with_subtree(
            node.clone(),
            runtime.clone(),
            "/shelf".into(),
            "/library/books".into(),
        ),
    );
    let kernel = Arc::new(Kernel::new());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    kernel
        .mount(
            "/",
            MountOptions::new(&ctx, "root")
                .with_metastore(Arc::new(LocalMetaStore::in_memory().unwrap())),
        )
        .unwrap();
    let attach = |disk: &std::path::Path, gate: Option<ReadGate>, lose_first| {
        let (receipts, received) = mpsc::channel();
        let adapter = Arc::new(PausedStore {
            inner: store.clone(),
            pause: std::sync::Mutex::new(gate),
            at: PauseAt::Registration {
                receipts,
                lose_first,
            },
        });
        kernel
            .mount(
                "/shelf",
                MountOptions::new(&ctx, "path-local")
                    .with_backend(Arc::new(PathLocalBackend::new(disk, false).unwrap()))
                    .with_metastore(adapter),
            )
            .unwrap();
        kernel.arm_metadata_sync("/shelf", "root");
        received
    };
    let original = tempfile::tempdir().unwrap();
    let replacement = tempfile::tempdir().unwrap();
    let (entered, waiting) = mpsc::channel();
    let (resume, gate) = mpsc::channel();
    let old = attach(original.path(), Some((entered, gate)), false);
    waiting.recv_timeout(budget).unwrap();
    let route = || {
        kernel
            .vfs_router_arc()
            .try_route("/shelf", "root")
            .unwrap()
            .unwrap()
            .observer
    };
    let first = route();
    assert_eq!(first.confirmed_revision(), None);
    let new = attach(replacement.path(), None, true);
    let selected = new.recv_timeout(budget).unwrap().unwrap();
    resume.send(()).unwrap();
    assert_eq!(
        old.recv_timeout(budget).unwrap(),
        None,
        "retired installation"
    );
    assert_eq!(
        new.recv_timeout(budget).unwrap(),
        Some(selected),
        "same request after a lost reply"
    );
    let installed = route();
    let deadline = std::time::Instant::now() + budget;
    while installed.confirmed_revision() != Some(selected) {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(first.confirmed_revision(), None);
    let projected = store
        .native_read_sources(
            "/shelf/part/title",
            kernel::abc::meta_store::NativeLookup::File,
        )
        .unwrap()
        .unwrap();
    assert_eq!(projected.zone_path, "/library/books/part/title");
    assert_eq!(projected.selected.root, "/library/books");
    assert_eq!(projected.local_member, 41);
    assert_eq!(projected.selected.members[&41].revision, selected);
    assert!(runtime
        .block_on(node.native_sources_at("/shelf"))
        .unwrap()
        .is_empty());
    let sources = runtime
        .block_on(node.native_sources_at("/library/books"))
        .unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[&41].revision, selected);
    let next = attach(original.path(), None, false);
    assert_eq!(installed.confirmed_revision(), None);
    next.recv_timeout(budget).unwrap().unwrap();
    drop(kernel);
    manager.shutdown();
}
