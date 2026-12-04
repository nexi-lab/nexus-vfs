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
    check_mount_replacement(false);
}

#[test]
fn a_retired_disk_read_does_not_publish_into_the_remounted_namespace() {
    check_mount_replacement(true);
}

#[test]
fn replacement_disk_exposes_its_own_size_after_an_earlier_discovery_committed() {
    use nexus_raft::blob_fetcher::BlobFetcher;
    let state = tempfile::tempdir().unwrap();
    let db = state.path().join("metadata.redb");
    let disks = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let path = "/shelf/ledger";
    let before = b"old contents";
    let after = b"contents on the replacement disk";
    std::fs::write(disks[0].path().join("ledger"), before).unwrap();
    std::fs::write(disks[1].path().join("ledger"), after).unwrap();
    let size = {
        let store = Arc::new(LocalMetaStore::open(&db).unwrap());
        let kernel = Arc::new(Kernel::new());
        let ctx = OperationContext::new("librarian", "root", true, None, true);
        kernel
            .mount(
                "/",
                MountOptions::new(&ctx, "memory").with_metastore(store.clone()),
            )
            .unwrap();
        let attach = |disk: &std::path::Path| {
            kernel
                .mount(
                    "/shelf",
                    MountOptions::new(&ctx, "path-local")
                        .with_backend(Arc::new(PathLocalBackend::new(disk, false).unwrap()))
                        .with_metastore(store.clone()),
                )
                .unwrap()
        };
        attach(disks[0].path());
        let peer = blob_fetcher_handler::KernelBlobFetcher::new(kernel.clone());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(rt.block_on(peer.read(path)).unwrap(), before);
        assert_eq!(store.get(path).unwrap().unwrap().size, before.len() as u64);
        assert!(kernel.unlink("/shelf", &ctx, false).unwrap().hit);
        attach(disks[1].path());
        assert_eq!(rt.block_on(peer.read(path)).unwrap(), after);
        kernel.try_stat(path, "root").unwrap().unwrap().size
    };
    let cold = LocalMetaStore::open(&db)
        .unwrap()
        .get(path)
        .unwrap()
        .unwrap();
    assert_eq!((size, cold.size), (after.len() as u64, after.len() as u64));
}

fn check_mount_replacement(remount_disk: bool) {
    let kernel = Arc::new(Kernel::new());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let state = tempfile::tempdir().unwrap();
    let database = state.path().join("metadata.redb");
    let original = Arc::new(LocalMetaStore::open(&database).unwrap());
    kernel
        .mount(
            "/",
            MountOptions::new(&ctx, "memory").with_metastore(original.clone()),
        )
        .unwrap();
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
        .with_metastore(original.clone());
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
    let replacement_disk = tempfile::tempdir().unwrap();
    let next_bytes = b"contents on the replacement disk";
    let (replacement, expected): (_, &[u8]) = if remount_disk {
        assert!(kernel.unlink("/shelf", &ctx, false).unwrap().hit);
        std::fs::write(replacement_disk.path().join("ledger"), next_bytes).unwrap();
        let options = MountOptions::new(&ctx, "path-local")
            .with_backend(Arc::new(
                PathLocalBackend::new(replacement_disk.path(), false).unwrap(),
            ))
            .with_metastore(original.clone());
        kernel.mount("/shelf", options).unwrap();
        (original.clone(), next_bytes)
    } else {
        let router = kernel.vfs_router_arc();
        let key = router.route(path, "root").unwrap().mount_point;
        let replacement = Arc::new(LocalMetaStore::in_memory().unwrap());
        router.install_metastore(&key, replacement.clone());
        (replacement, b"old contents")
    };
    assert!(replacement.get(path).unwrap().is_none());
    resume.send(()).unwrap();
    assert_eq!(request.join().unwrap().unwrap(), b"old contents");
    let after_resume = replacement.get(path).unwrap().map(|row| row.size);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(runtime.block_on(handler.read(path)).unwrap(), expected);
    let fresh = replacement.get(path).unwrap().unwrap();
    assert_eq!(fresh.content_id, None);
    let mounted_size = kernel.try_stat(path, "root").unwrap().unwrap().size;
    if remount_disk {
        *slot.write() = None;
        drop(handler);
        drop(kernel);
        drop(replacement);
        drop(original);
        let reopened = LocalMetaStore::open(&database).unwrap();
        assert_eq!(
            (
                after_resume,
                fresh.size,
                mounted_size,
                reopened.get(path).unwrap().unwrap().size
            ),
            (
                None,
                expected.len() as u64,
                expected.len() as u64,
                expected.len() as u64
            ),
            "row after retired read, row after fresh read, mounted Stat, cold row"
        );
    } else {
        assert_eq!(
            (after_resume, fresh.size, mounted_size),
            (None, expected.len() as u64, expected.len() as u64)
        );
    }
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
