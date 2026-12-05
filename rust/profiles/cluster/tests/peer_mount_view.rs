//! Peer reads use the metadata view attached to the disk that serves them.
use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::{ObjectStore, StorageError, WriteResult};
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext};
use kernel::meta_store::{LocalMetaStore, MetaStore};
use nexus_raft::{blob_fetcher, blob_fetcher_handler};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn peer_discovery_remains_readable_after_reopening_the_catalog() {
    use nexus_raft::blob_fetcher::BlobFetcher;
    use nexus_raft::blob_fetcher_handler::KernelBlobFetcher;

    let disk = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let database = state.path().join("catalog.redb");
    let path = "/shelf/books/ledger";
    let payload = b"ledger on the mounted disk";
    std::fs::create_dir(disk.path().join("books")).unwrap();
    std::fs::write(disk.path().join("books/ledger"), payload).unwrap();
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let mount = || {
        let store = Arc::new(LocalMetaStore::open(&database).unwrap());
        let kernel = Arc::new(Kernel::new());
        kernel
            .mount(
                "/shelf",
                MountOptions::new(&ctx, "path-local")
                    .with_metastore(store.clone())
                    .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap())),
            )
            .unwrap();
        (store, kernel)
    };
    {
        let (store, kernel) = mount();
        assert!(store.get(path).unwrap().is_none());
        assert_eq!(
            KernelBlobFetcher::new(kernel).read(path).await.unwrap(),
            payload
        );
    }

    let (store, kernel) = mount();
    let fetcher = KernelBlobFetcher::new(kernel.clone());
    assert_eq!(fetcher.read_in_zone("root", path).await.unwrap(), payload);
    assert_eq!(
        kernel.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
        Some(payload.as_slice())
    );
    let row = store.get(path).unwrap().unwrap();
    assert_eq!(row.content_id.as_deref(), Some("books/ledger"));
}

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
    assert_eq!(fresh.content_id.as_deref(), Some("ledger"));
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

#[test]
fn native_names_are_scoped_to_their_byte_host_in_peer_and_batch_reads() {
    use kernel::kernel::ReadRequest;
    use kernel::meta_store::{FileMetadata, DT_REG};
    use kernel::vfs_router::MountEntry;

    let kernel = Kernel::new();
    kernel.set_self_address("local:2126");
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let dir = tempfile::tempdir().unwrap();
    let body = b"only on the local disk";
    std::fs::write(dir.path().join("ledger"), body).unwrap();
    let backend = Arc::new(PathLocalBackend::new(dir.path(), false).unwrap());
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    let router = kernel.vfs_router_arc();
    router.add(
        "/shelf",
        "root",
        MountEntry::new(Some(backend)).with_target_zone("library"),
    );
    router.install_metastore("/root/shelf", store.clone());
    for (name, writer) in [
        ("local", Some("local:2126")),
        ("foreign", Some("other:2126")),
        ("legacy", None),
    ] {
        let path = format!("/shelf/{name}");
        let row = FileMetadata {
            path: path.clone(),
            content_id: Some("ledger".into()),
            entry_type: DT_REG,
            size: body.len() as u64,
            last_writer_address: writer.map(str::to_owned),
            ..Default::default()
        };
        store.put(&path, row.clone()).unwrap();
        let global = kernel.read_local_path_content(&path, &ctx);
        let scoped = kernel.read_local_zone_content("library", &format!("/{name}"));
        if name == "foreign" {
            assert!(global.is_err());
            assert!(scoped.is_err());
        } else {
            assert_eq!(global.unwrap().unwrap(), body);
            assert_eq!(scoped.unwrap(), body);
        }
        assert_eq!(store.get(&path).unwrap(), Some(row));
    }

    for names in [["local", "foreign"], ["foreign", "local"]] {
        let requests = names.map(|name| ReadRequest {
            path: format!("/shelf/{name}"),
            offset: 0,
            len: None,
            timeout_ms: 0,
        });
        for (name, result) in names.into_iter().zip(kernel.sys_read(&requests, &ctx)) {
            if name == "local" {
                assert_eq!(result.unwrap().data.unwrap(), body);
            } else {
                assert!(
                    result.is_err(),
                    "a local path cannot satisfy a foreign read"
                );
            }
        }
    }
}
