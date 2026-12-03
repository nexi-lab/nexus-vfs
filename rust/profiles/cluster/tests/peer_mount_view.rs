//! Peer reads use the metadata view attached to the disk that serves them.
use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::{ObjectStore, StorageError, WriteResult};
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext};
use kernel::meta_store::{LocalMetaStore, MetaStore};
use nexus_raft::{blob_fetcher, blob_fetcher_handler};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

struct DiskRead {
    disk: PathLocalBackend,
    read: mpsc::Sender<()>,
    resume: Mutex<Option<mpsc::Receiver<()>>>,
}

impl ObjectStore for DiskRead {
    fn name(&self) -> &str {
        self.disk.name()
    }

    fn read_content(&self, id: &str, ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
        let bytes = self.disk.read_content(id, ctx)?;
        if let Some(resume) = self.resume.lock().unwrap().take() {
            self.read.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        Ok(bytes)
    }

    fn write_content(
        &self,
        bytes: &[u8],
        id: &str,
        ctx: &OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        self.disk.write_content(bytes, id, ctx, offset)
    }
}

#[test]
fn replacing_a_mount_view_during_a_peer_read_keeps_the_new_store_clean() {
    let kernel = Arc::new(Kernel::new());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ledger"), b"old contents").unwrap();
    let (read, waiting) = mpsc::channel();
    let (resume, gate) = mpsc::channel();
    let options = MountOptions::new(&ctx, "path-local")
        .with_backend(Arc::new(DiskRead {
            disk: PathLocalBackend::new(dir.path(), false).unwrap(),
            read,
            resume: Mutex::new(Some(gate)),
        }))
        .with_metastore(Arc::new(LocalMetaStore::in_memory().unwrap()));
    kernel.mount("/shelf", options).unwrap();

    let slot = blob_fetcher::new_blob_fetcher_slot();
    kernel.stash_blob_fetcher_slot(Box::new(slot.clone()));
    blob_fetcher_handler::install(&kernel);
    let handler = slot.read().clone().unwrap();
    let path = "/shelf/ledger";
    let reader = handler.clone();
    let request = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(reader.read(path))
    });
    waiting.recv_timeout(Duration::from_secs(10)).unwrap();
    let router = kernel.vfs_router_arc();
    let key = router.route(path, "root").unwrap().mount_point;
    let replacement = Arc::new(LocalMetaStore::in_memory().unwrap());
    router.install_metastore(&key, replacement.clone());
    resume.send(()).unwrap();
    assert_eq!(request.join().unwrap().unwrap(), b"old contents");
    assert!(
        replacement.get(path).unwrap().is_none(),
        "the earlier read populated the replacement store"
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(
        runtime.block_on(handler.read(path)).unwrap(),
        b"old contents"
    );
    let fresh = replacement.get(path).unwrap().unwrap();
    assert_eq!((fresh.size, fresh.content_id.as_deref()), (12, None));
}

/// A failed metadata read must stop the routed request before disk discovery.
#[derive(Default)]
struct Unavailable(std::sync::atomic::AtomicUsize);

type StoreResult<T> = Result<T, kernel::meta_store::MetaStoreError>;

impl MetaStore for Unavailable {
    fn get(&self, _: &str) -> StoreResult<Option<kernel::meta_store::FileMetadata>> {
        Err(kernel::meta_store::MetaStoreError::Unavailable(
            "read barrier".into(),
        ))
    }
    fn put(&self, _: &str, _: kernel::meta_store::FileMetadata) -> StoreResult<()> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    fn exists(&self, path: &str) -> StoreResult<bool> {
        self.get(path).map(|row| row.is_some())
    }
    fn delete(&self, _: &str) -> StoreResult<bool> {
        unreachable!()
    }
    fn list(&self, _: &str) -> StoreResult<Vec<kernel::meta_store::FileMetadata>> {
        unreachable!()
    }
}

#[tokio::test]
async fn an_unavailable_mount_view_does_not_discover_a_file() {
    let kernel = Arc::new(Kernel::new());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ledger"), b"on disk").unwrap();
    let store = Arc::new(Unavailable::default());
    kernel
        .mount(
            "/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_backend(Arc::new(PathLocalBackend::new(dir.path(), false).unwrap()))
                .with_metastore(store.clone()),
        )
        .unwrap();
    let slot = blob_fetcher::new_blob_fetcher_slot();
    kernel.stash_blob_fetcher_slot(Box::new(slot.clone()));
    blob_fetcher_handler::install(&kernel);
    let handler = slot.read().clone().unwrap();
    assert!(handler.read("/shelf/ledger").await.is_err());
    assert_eq!(store.0.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[test]
fn a_peer_looks_up_an_unlisted_name_only_on_a_mounted_filesystem() {
    use kernel::vfs_router::{BackendRole, MountEntry};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct EmptyFilesystem(AtomicUsize);

    impl ObjectStore for EmptyFilesystem {
        fn name(&self) -> &str {
            "empty-filesystem"
        }

        fn read_content(&self, name: &str, _: &OperationContext) -> Result<Vec<u8>, StorageError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(StorageError::NotFound(name.to_owned()))
        }

        fn write_content(
            &self,
            _: &[u8],
            _: &str,
            _: &OperationContext,
            _: u64,
        ) -> Result<WriteResult, StorageError> {
            unreachable!("read-only fixture")
        }
    }

    for (role, expected) in [
        (BackendRole::MountedFilesystem, 1),
        (BackendRole::ContentStorage, 0),
    ] {
        let kernel = Kernel::new();
        let ctx = OperationContext::new("librarian", "root", true, None, true);
        let backend = Arc::new(EmptyFilesystem::default());
        let mut mount = MountEntry::new(Some(backend.clone())).with_target_zone("library");
        mount.backend_role = role;
        let router = kernel.vfs_router_arc();
        router.add("/shelf", "root", mount);
        router.install_metastore(
            "/root/shelf",
            Arc::new(LocalMetaStore::in_memory().unwrap()),
        );

        assert!(kernel
            .read_local_path_content("/shelf/unlisted", &ctx)
            .unwrap()
            .is_none());
        assert_eq!(backend.0.load(Ordering::Relaxed), expected);
        assert!(kernel
            .read_local_zone_content("library", "/unlisted")
            .is_err());
        assert_eq!(backend.0.load(Ordering::Relaxed), 2 * expected);
    }
}
