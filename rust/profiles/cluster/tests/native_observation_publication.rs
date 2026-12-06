//! A real disk scan must preserve a concurrent syscall write across database reopen.
use backends::storage::path_local::PathLocalBackend;
use kernel::abc::meta_store::NativeMountLifetime;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext};
use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, MetadataInsert};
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
    Insert(std::sync::mpsc::Sender<MetadataInsert>),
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
    fn insert_observation(
        &self,
        row: FileMetadata,
        source: &NativeMountLifetime,
    ) -> StoreResult<MetadataInsert> {
        if let PauseAt::Insert(receipt) = &self.at {
            self.wait();
            let result = self.inner.insert_observation(row, source)?;
            receipt.send(result).unwrap();
            return Ok(result);
        }
        self.inner.insert_observation(row, source)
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
        let delayed = PausedStore {
            at: PauseAt::Read,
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

#[test]
fn queued_observation_cannot_register_after_the_same_disk_and_store_return() {
    let disk = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let database = state.path().join("metadata.redb");
    let file = "/shelf/ledger";
    let current = b"contents after reattachment";
    {
        let store = Arc::new(LocalMetaStore::open(&database).unwrap());
        let kernel = Arc::new(Kernel::new());
        let ctx = OperationContext::new("librarian", "root", true, None, true);
        kernel
            .mount(
                "/",
                MountOptions::new(&ctx, "memory").with_metastore(store.clone()),
            )
            .unwrap();
        let (entered, waiting) = std::sync::mpsc::channel();
        let (resume, gate) = std::sync::mpsc::channel();
        let (receipt, received) = std::sync::mpsc::channel();
        let adapter = Arc::new(PausedStore {
            inner: store.clone(),
            at: PauseAt::Insert(receipt),
            pause: std::sync::Mutex::new(Some((entered, gate))),
        });
        let backend = Arc::new(PathLocalBackend::new(disk.path(), false).unwrap());
        let attach = || {
            kernel
                .mount(
                    "/shelf",
                    MountOptions::new(&ctx, "path-local")
                        .with_backend(backend.clone())
                        .with_metastore(adapter.clone()),
                )
                .unwrap()
        };
        attach();
        std::fs::write(disk.path().join("ledger"), b"old").unwrap();
        let observer = kernel.clone();
        let scan = std::thread::spawn(move || observer.arm_metadata_sync("/shelf", "root"));
        waiting.recv_timeout(Duration::from_secs(15)).unwrap();
        std::fs::write(disk.path().join("ledger"), current).unwrap();
        attach();
        resume.send(()).unwrap();
        scan.join().unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(15)).unwrap(),
            MetadataInsert::Retired
        );
        assert!(store.get(file).unwrap().is_none());
        kernel.arm_metadata_sync("/shelf", "root");
        assert_eq!(
            received.recv_timeout(Duration::from_secs(15)).unwrap(),
            MetadataInsert::Created
        );
        assert_eq!(
            kernel.try_stat(file, "root").unwrap().unwrap().size,
            current.len() as u64
        );
    }
    assert_eq!(
        LocalMetaStore::open(&database)
            .unwrap()
            .get(file)
            .unwrap()
            .unwrap()
            .size,
        current.len() as u64
    );
}

#[test]
#[ignore = "measures cold native catalog retention after a completed periodic scan"]
fn measure_native_catalog_after_external_file_turnover() {
    let disk = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let file = db.path().join("catalog.redb");
    let ctx = OperationContext::new("observer", "root", true, None, true);
    let store = Arc::new(LocalMetaStore::open(&file).unwrap());
    let kernel = Arc::new(Kernel::new());
    kernel
        .mount(
            "/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_metastore(store.clone())
                .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap())),
        )
        .unwrap();
    for n in 0..128 {
        std::fs::write(disk.path().join(format!("entry-{n:04}")), b"x").unwrap();
    }
    kernel.arm_metadata_sync("/shelf", "root");
    let names = || store.list("/shelf/").unwrap().len();
    assert_eq!(names(), 128);
    for n in 0..128 {
        std::fs::remove_file(disk.path().join(format!("entry-{n:04}"))).unwrap();
    }
    // The second name is created after the first is observed. A later scan
    // has therefore started after the first scan finished enumerating the disk.
    for marker in ["sentinel", "checkpoint"] {
        std::fs::write(disk.path().join(marker), marker).unwrap();
        let path = format!("/shelf/{marker}");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while store.get(&path).unwrap().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "periodic scan did not observe {marker}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let visible = kernel
        .sys_readdir_checked("/shelf", "root", true, Default::default())
        .unwrap();
    assert!(visible.iter().any(|(p, _)| p.ends_with("/checkpoint")));
    let listed_removed = visible.iter().filter(|(p, _)| p.contains("entry-")).count();
    let stat_removed = kernel
        .try_stat("/shelf/entry-0000", "root")
        .unwrap()
        .is_some();
    let rows = names();
    let live = std::fs::read_dir(disk.path()).unwrap().count();
    println!("LOCAL_NATIVE_TURNOVER after_scan_catalog={rows} live_disk_files={live} listed_removed={listed_removed} stat_removed={stat_removed}");
    kernel.release_metastores();
    drop(kernel);
    drop(store);
    let cold = LocalMetaStore::open(&file).unwrap();
    assert!(cold.get("/shelf/sentinel").unwrap().is_some());
    println!(
        "LOCAL_NATIVE_TURNOVER reopened_catalog={} database_bytes={}",
        cold.list("/shelf/").unwrap().len(),
        std::fs::metadata(file).unwrap().len()
    );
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
