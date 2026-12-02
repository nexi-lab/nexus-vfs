//! A real disk scan must preserve a concurrent syscall write across database reopen.
use backends::storage::path_local::PathLocalBackend;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext};
use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, MetadataInsert};
use std::sync::Arc;
use std::time::Duration;

type ReadGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

struct PausedRead {
    inner: Arc<dyn MetaStore>,
    pause: std::sync::Mutex<Option<ReadGate>>,
}
type StoreResult<T> = Result<T, kernel::meta_store::MetaStoreError>;

impl MetaStore for PausedRead {
    fn get(&self, path: &str) -> StoreResult<Option<FileMetadata>> {
        let row = self.inner.get(path)?;
        if row.is_none() && path.ends_with("/ledger") {
            let pause = self.pause.lock().unwrap().take();
            if let Some((inspected, resume)) = pause {
                inspected.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(15)).unwrap();
            }
        }
        Ok(row)
    }
    fn put(&self, path: &str, row: FileMetadata) -> StoreResult<()> {
        self.inner.put(path, row)
    }
    fn insert_if_absent(&self, row: FileMetadata) -> StoreResult<MetadataInsert> {
        self.inner.insert_if_absent(row)
    }
    fn delete(&self, path: &str) -> StoreResult<bool> {
        self.inner.delete(path)
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<FileMetadata>> {
        self.inner.list(prefix)
    }
    fn exists(&self, path: &str) -> StoreResult<bool> {
        self.inner.exists(path)
    }
}

#[test]
fn a_disk_scan_preserves_a_successful_concurrent_write_after_reopen() {
    let disk = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let db = state.path().join("local.redb");
    let ledger = "/shelf/ledger";
    let payload = b"the writer owns this image";
    std::fs::write(disk.path().join("ledger"), b"old").unwrap();
    let committed = {
        let store = Arc::new(LocalMetaStore::open(&db).unwrap());
        let kernel = Arc::new(Kernel::new());
        let ctx = OperationContext::new("librarian", "root", true, None, true);
        let (inspected, waiting) = std::sync::mpsc::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let delayed = PausedRead {
            inner: store.clone(),
            pause: std::sync::Mutex::new(Some((inspected, paused))),
        };
        let options = MountOptions::new(&ctx, "path-local")
            .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap()))
            .with_metastore(Arc::new(delayed));
        kernel.mount("/shelf", options).unwrap();
        let observer = kernel.clone();
        let scan = std::thread::spawn(move || observer.arm_metadata_sync("/shelf", "root"));
        waiting.recv_timeout(Duration::from_secs(15)).unwrap();
        assert!(kernel.write(ledger, &ctx, payload, 0).unwrap().hit);
        let committed = store.get(ledger).unwrap().unwrap();
        assert_eq!(committed.size, payload.len() as u64);
        resume.send(()).unwrap();
        scan.join().unwrap();
        assert_eq!(store.get(ledger).unwrap().as_ref(), Some(&committed));
        assert_eq!(std::fs::read(disk.path().join("ledger")).unwrap(), payload);
        kernel.release_metastores();
        committed
    };
    let reopened = LocalMetaStore::open(&db).unwrap();
    assert_eq!(reopened.get(ledger).unwrap(), Some(committed));
}

#[test]
fn a_version_zero_directory_is_occupied() {
    use kernel::meta_store::{DT_DIR, DT_REG};
    let store = LocalMetaStore::in_memory().unwrap();
    let directory = FileMetadata {
        path: "/shelf".into(),
        entry_type: DT_DIR,
        version: 0,
        ..Default::default()
    };
    let observed = FileMetadata {
        entry_type: DT_REG,
        version: 1,
        ..directory.clone()
    };
    assert_eq!(
        store.insert_if_absent(directory.clone()).unwrap(),
        MetadataInsert::Created
    );
    assert_eq!(
        store.insert_if_absent(observed).unwrap(),
        MetadataInsert::Occupied(DT_DIR)
    );
    assert_eq!(store.get("/shelf").unwrap(), Some(directory));
}

#[test]
fn peer_content_discovery_uses_the_mount_that_served_the_bytes() {
    use nexus_raft::blob_fetcher::BlobFetcher;
    use nexus_raft::blob_fetcher_handler::KernelBlobFetcher;
    let disk = tempfile::tempdir().unwrap();
    std::fs::write(disk.path().join("ledger"), b"old").unwrap();
    let kernel = Arc::new(Kernel::new());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let original = Arc::new(LocalMetaStore::in_memory().unwrap());
    let replacement = Arc::new(LocalMetaStore::in_memory().unwrap());
    let (inspected, waiting) = std::sync::mpsc::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let delayed = PausedRead {
        inner: original.clone(),
        pause: std::sync::Mutex::new(Some((inspected, paused))),
    };
    kernel
        .mount(
            "/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap()))
                .with_metastore(Arc::new(delayed)),
        )
        .unwrap();
    let ledger = "/shelf/ledger";
    let router = kernel.vfs_router_arc();
    let mount_key = router.route(ledger, "root").unwrap().mount_point;
    let fetcher = KernelBlobFetcher::new(kernel.clone());
    let read = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fetcher.read(ledger))
    });
    waiting.recv_timeout(Duration::from_secs(15)).unwrap();
    router.install_metastore(&mount_key, replacement.clone());
    resume.send(()).unwrap();
    assert_eq!(read.join().unwrap().unwrap(), b"old");
    assert!(replacement.get(ledger).unwrap().is_none());
    let fetcher = KernelBlobFetcher::new(kernel.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(runtime.block_on(fetcher.read(ledger)).unwrap(), b"old");
    let observed = replacement.get(ledger).unwrap().unwrap();
    assert_eq!(
        (observed.size, observed.content_id.as_deref()),
        (3, Some("ledger"))
    );
}
