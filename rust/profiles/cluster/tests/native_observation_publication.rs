//! Live disk reads and registration of mounted native filesystems.
use backends::storage::path_local::PathLocalBackend;
use kernel::abc::meta_store::NativeMountLifetime;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext};
use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore};
use std::sync::Arc;
use std::time::Duration;

type ReadGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

enum PauseAt {
    Read,
    Registration {
        receipts: std::sync::mpsc::Sender<Option<std::num::NonZeroU64>>,
        lose_first: bool,
    },
    List(&'static str),
}

struct PausedStore {
    inner: Arc<dyn MetaStore>,
    pause: std::sync::Mutex<Option<ReadGate>>,
    at: PauseAt,
}
type StoreResult<T> = Result<T, kernel::meta_store::MetaStoreError>;

impl PausedStore {
    fn wait(&self) {
        let gate = self.pause.lock().unwrap().take();
        if let Some((entered, resume)) = gate {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(15)).unwrap();
        }
    }
}

#[path = "native_observation_publication/standalone.rs"]
mod standalone;

#[path = "native_observation_publication/registration.rs"]
mod registration;

impl MetaStore for PausedStore {
    fn native_mount_registration(
        self: Arc<Self>,
        path: &str,
    ) -> Option<Box<dyn kernel::abc::meta_store::NativeMountRegistration>> {
        let inner = self.inner.clone().native_mount_registration(path)?;
        Some(Box::new(registration::Controlled::new(self, inner)))
    }

    fn get(&self, path: &str) -> StoreResult<Option<FileMetadata>> {
        let row = self.inner.get(path)?;
        if matches!(self.at, PauseAt::Read) && row.is_none() && path.ends_with("/ledger") {
            self.wait();
        }
        Ok(row)
    }
    fn put(&self, path: &str, row: FileMetadata) -> StoreResult<()> {
        self.inner.put(path, row)
    }
    fn delete(&self, path: &str) -> StoreResult<bool> {
        self.inner.delete(path)
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<FileMetadata>> {
        let rows = self.inner.list(prefix)?;
        if matches!(self.at, PauseAt::List(path) if path == prefix) {
            self.wait();
        }
        Ok(rows)
    }
    fn exists(&self, path: &str) -> StoreResult<bool> {
        self.inner.exists(path)
    }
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
    let delayed = PausedStore {
        at: PauseAt::Read,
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
    let mount_key = router
        .try_route(ledger, "root")
        .unwrap()
        .unwrap()
        .mount_point;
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
    assert!(original.get(ledger).unwrap().is_none());
    assert!(replacement.get(ledger).unwrap().is_none());
}

#[test]
fn an_unreadable_mount_cannot_return_a_successful_partial_directory() {
    let home = tempfile::tempdir().unwrap();
    let disk = home.path().join("disk");
    let saved = home.path().join("saved");
    let backend = PathLocalBackend::new(&disk, false).unwrap();
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let kernel = Kernel::new();
    kernel
        .mount(
            "/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_metastore(store.clone())
                .with_backend(Arc::new(backend)),
        )
        .unwrap();
    assert!(kernel.write("/shelf/known", &ctx, b"known", 0).unwrap().hit);
    let virtual_file = "/shelf/virtual/control";
    store
        .put(
            virtual_file,
            FileMetadata {
                path: virtual_file.to_owned(),
                entry_type: kernel::meta_store::DT_PIPE,
                ..Default::default()
            },
        )
        .unwrap();
    let virtual_listing = || {
        (
            kernel.sys_readdir_checked("/shelf/virtual", "root", true, Default::default()),
            kernel.sys_readdir_peer_dispatch("/shelf/virtual", "root", true),
        )
    };
    let listing = || kernel.sys_readdir_checked("/shelf", "root", true, Default::default());
    let peer_listing = || kernel.sys_readdir_peer_dispatch("/shelf", "root", true);
    let before = listing().unwrap();
    assert!(before.iter().any(|(name, _)| name == "/shelf/known"));
    assert_eq!(peer_listing().unwrap(), before);
    assert!(matches!(
        kernel.sys_readdir_checked("/shelf/known", "root", true, Default::default()),
        Err(kernel::kernel::KernelError::InvalidPath(_))
    ));

    // read_dir fails at the mount root on both Unix and Windows. The accepted
    // VFS write still exists in the namespace while the disk is inaccessible.
    std::fs::rename(&disk, &saved).unwrap();
    let absent_disk = (listing(), peer_listing());
    let absent_nested = virtual_listing();
    let known = "/shelf/known";
    let paths = [known.to_owned()];
    assert!(matches!(
        kernel.try_stat(known, "root"),
        Err(kernel::kernel::KernelError::BackendError(_))
    ));
    assert!(matches!(
        kernel.stat_for_peer(known, "root"),
        Err(kernel::kernel::KernelError::BackendError(_))
    ));
    assert!(matches!(
        kernel.try_stat_batch(&paths, "root"),
        Err(kernel::kernel::KernelError::BackendError(_))
    ));
    assert!(kernel.read_local_path_content(known, &ctx).is_err());
    std::fs::write(&disk, b"not a directory").unwrap();
    let client = listing();
    let peer = peer_listing();
    let replaced_nested = virtual_listing();
    assert!(store.get("/shelf/known").unwrap().is_some());
    std::fs::remove_file(&disk).unwrap();
    std::fs::rename(saved, &disk).unwrap();
    assert_eq!(
        kernel
            .read_local_path_content(known, &ctx)
            .unwrap()
            .unwrap(),
        b"known"
    );
    assert_eq!(listing().unwrap(), before);
    assert_eq!(peer_listing().unwrap(), before);
    assert!(
        client.is_err() && peer.is_err(),
        "client={client:?}, peer={peer:?}"
    );
    assert!(
        absent_disk.0.is_err() && absent_disk.1.is_err(),
        "{absent_disk:?}"
    );

    assert!(
        absent_nested.0.is_err() && absent_nested.1.is_err(),
        "nested listing while the disk was absent: {absent_nested:?}"
    );
    assert!(
        matches!(
            replaced_nested,
            (
                Err(kernel::kernel::KernelError::BackendError(_)),
                Err(kernel::kernel::KernelError::BackendError(_))
            )
        ),
        "nested listing while the disk root was a file: {replaced_nested:?}"
    );
    let (entries, peer_entries) = virtual_listing();
    let entries = entries.unwrap();
    assert_eq!(entries, peer_entries.unwrap());
    assert!(entries.iter().any(|(path, _)| path == virtual_file));
    std::fs::remove_file(disk.join("known")).unwrap();
    assert!(kernel.try_stat(known, "root").unwrap().is_none());
    assert!(kernel.stat_for_peer(known, "root").unwrap().is_none());
    assert!(kernel.try_stat_batch(&paths, "root").unwrap()[0].is_none());
    assert!(kernel
        .read_local_path_content(known, &ctx)
        .unwrap()
        .is_none());
}

#[path = "native_observation_publication/directory.rs"]
mod directory;
