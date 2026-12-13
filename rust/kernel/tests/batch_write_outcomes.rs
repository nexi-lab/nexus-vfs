mod common;

use std::sync::{Arc, Mutex};

use kernel::abc::object_store::{ObjectStore, StorageError, WriteResult};
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, KernelError, OperationContext, WriteRequest};
use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, MetaStoreError};
use kernel::{FileEvent, FileEventType, MutationObserver};

struct RefusingStore {
    local: LocalMetaStore,
    reads_before_refusal: Mutex<Option<usize>>,
    refuse_next_put: std::sync::atomic::AtomicBool,
}

impl RefusingStore {
    fn open(directory: &std::path::Path) -> Self {
        Self {
            local: LocalMetaStore::open(&directory.join("namespace.redb")).unwrap(),
            reads_before_refusal: Mutex::new(None),
            refuse_next_put: Default::default(),
        }
    }
}

impl MetaStore for RefusingStore {
    fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
        if path == "/files/existing" {
            let mut remaining = self.reads_before_refusal.lock().unwrap();
            match remaining.as_mut() {
                Some(0) => {
                    *remaining = None;
                    return Err(MetaStoreError::Visibility(
                        kernel::meta_store::VisibilityError {
                            reason: kernel::meta_store::MetadataVisibility::ReplicaBehind {
                                required: 13,
                                applied: 12,
                            },
                            message: "waiting for file revision".into(),
                        },
                    ));
                }
                Some(count) => *count -= 1,
                None => {}
            }
        }
        self.local.get(path)
    }

    fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError> {
        if path.ends_with("/refused")
            || self
                .refuse_next_put
                .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(MetaStoreError::IOError("injected commit failure".into()));
        }
        self.local.put(path, metadata)
    }

    fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.local.delete(path)
    }

    fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
        self.local.list(prefix)
    }

    fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.local.exists(path)
    }
}

#[derive(Default)]
struct Writes(Mutex<Vec<String>>);

impl MutationObserver for Writes {
    fn on_mutation(&self, event: &FileEvent) {
        if event.event_type == FileEventType::FileWrite {
            self.0.lock().unwrap().push(event.path.clone());
        }
    }
}

#[derive(Default)]
struct RefusingBackend(common::MemBackend);

impl ObjectStore for RefusingBackend {
    fn name(&self) -> &str {
        "refusing-memory"
    }

    fn write_content(
        &self,
        content: &[u8],
        content_id: &str,
        ctx: &OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        if content == b"refuse" {
            return Err(StorageError::IOError(std::io::Error::other(
                "injected backend failure",
            )));
        }
        self.0.write_content(content, content_id, ctx, offset)
    }

    fn read_content(
        &self,
        content_id: &str,
        ctx: &OperationContext,
    ) -> Result<Vec<u8>, StorageError> {
        self.0.read_content(content_id, ctx)
    }
}

#[test]
fn mixed_offsets_read_the_version_written_by_the_preceding_item() {
    let kernel = Kernel::new();
    let ctx = common::admin_ctx();
    kernel.mount("/", MountOptions::new(&ctx, "mem")).unwrap();
    kernel
        .mount(
            "/files",
            MountOptions::new(&ctx, "mem").with_backend(Arc::new(common::MemBackend::default())),
        )
        .unwrap();
    let file = "/files/image";
    kernel.write(file, &ctx, b"abcd", 0).unwrap();

    let requests = [
        (file, &b"X"[..], 2),
        ("/files/absent", &b"?"[..], 3),
        ("/files/other", &b"saved"[..], 0),
        (file, &b"Y"[..], 6),
    ]
    .map(|(path, content, offset)| WriteRequest {
        path: path.into(),
        content: content.into(),
        offset,
    });
    let results = kernel.sys_write(&requests, &ctx);
    assert_eq!(results.len(), requests.len());
    assert!(matches!(&results[0], Ok(r) if r.hit && r.size == 4));
    assert!(matches!(
        &results[1],
        Err(kernel::kernel::KernelError::FileNotFound(_))
    ));
    assert!(matches!(&results[2], Ok(r) if r.hit));
    assert!(matches!(&results[3], Ok(r) if r.hit && r.size == 7));
    assert_eq!(
        kernel.read(file, &ctx, 0, 0).unwrap().data.unwrap(),
        b"abXd\0\0Y"
    );
    assert_eq!(
        kernel
            .read("/files/other", &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        b"saved"
    );
}

#[test]
fn a_backend_failure_is_an_error_while_its_sibling_commits() {
    let kernel = Kernel::new();
    let ctx = common::admin_ctx();
    kernel.mount("/", MountOptions::new(&ctx, "mem")).unwrap();
    kernel
        .mount(
            "/files",
            MountOptions::new(&ctx, "mem").with_backend(Arc::new(RefusingBackend::default())),
        )
        .unwrap();
    let writes = Arc::new(Writes::default());
    let handle = kernel.enlist_hook_only_service("write-observer").unwrap();
    kernel.register_service_observer(&handle, writes.clone(), "writes".into(), u32::MAX);
    let requests = [
        WriteRequest {
            path: "/files/refused".into(),
            content: b"refuse".to_vec(),
            offset: 0,
        },
        WriteRequest {
            path: "/files/kept".into(),
            content: b"saved".to_vec(),
            offset: 0,
        },
    ];

    let results = kernel.sys_write(&requests, &ctx);

    let error = results[0]
        .as_ref()
        .err()
        .expect("backend failure must be reported");
    assert!(error.to_string().contains("injected backend failure"));
    assert!(matches!(&results[1], Ok(result) if result.hit));
    assert_eq!(
        kernel
            .read("/files/kept", &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        b"saved"
    );
    assert!(kernel.read("/files/refused", &ctx, 0, 0).is_err());
    assert_eq!(*writes.0.lock().unwrap(), ["/files/kept"]);
}

#[test]
fn a_commit_failure_keeps_its_request_identity_after_a_miss() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(RefusingStore::open(directory.path()));
    let kernel = Kernel::new();
    let ctx = common::admin_ctx();
    kernel.mount("/", MountOptions::new(&ctx, "mem")).unwrap();
    kernel
        .mount(
            "/files",
            MountOptions::new(&ctx, "mem")
                .with_backend(Arc::new(common::MemBackend::default()))
                .with_metastore(store.clone()),
        )
        .unwrap();
    // A second mount uses the actual global metastore and grouped commit.
    kernel
        .mount(
            "/global",
            MountOptions::new(&ctx, "mem").with_backend(Arc::new(common::MemBackend::default())),
        )
        .unwrap();
    let writes = Arc::new(Writes::default());
    let handle = kernel.enlist_hook_only_service("write-observer").unwrap();
    kernel.register_service_observer(&handle, writes.clone(), "writes".into(), u32::MAX);
    let paths = [
        "/unmounted/miss",
        "/files/kept",
        "/files/refused",
        "/global/kept",
    ];
    let requests: Vec<_> = paths
        .iter()
        .map(|path| WriteRequest {
            path: (*path).into(),
            content: path.as_bytes().to_vec(),
            offset: 0,
        })
        .collect();

    let results = kernel.sys_write(&requests, &ctx);

    assert_eq!(results.len(), requests.len());
    assert!(matches!(&results[0], Ok(result) if !result.hit));
    assert!(
        matches!(&results[1], Ok(result) if result.hit),
        "a sibling failure must preserve a committed result"
    );
    let error = results[2]
        .as_ref()
        .err()
        .expect("failed commit must be an error on its original request");
    assert!(error.to_string().contains("injected commit failure"));
    assert!(matches!(&results[3], Ok(result) if result.hit));
    assert!(store.exists("/files/kept").unwrap());
    assert!(!store.exists("/files/refused").unwrap());
    assert_eq!(
        kernel
            .read("/files/kept", &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        b"/files/kept"
    );
    assert_eq!(
        kernel
            .read("/global/kept", &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        b"/global/kept"
    );
    assert_eq!(*writes.0.lock().unwrap(), ["/files/kept", "/global/kept"]);

    // A failed request releases its lock, allowing a subsequent write to finish.
    assert!(kernel.write("/files/refused", &ctx, b"retry", 0).is_err());
    assert!(
        kernel
            .write("/files/another", &ctx, b"next", 0)
            .unwrap()
            .hit
    );
}

#[test]
fn a_refused_file_revision_cannot_be_published_as_a_successful_create() {
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(RefusingStore::open(directory.path()));
    let backend = Arc::new(common::MemBackend::default());
    let kernel = Kernel::new();
    let ctx = common::admin_ctx();
    kernel.mount("/", MountOptions::new(&ctx, "mem")).unwrap();
    kernel
        .mount(
            "/files",
            MountOptions::new(&ctx, "mem")
                .with_backend(backend.clone())
                .with_metastore(store.clone()),
        )
        .unwrap();
    let path = "/files/existing";
    kernel.write(path, &ctx, b"first", 0).unwrap();
    let previous = kernel.write(path, &ctx, b"saved", 0).unwrap();
    assert_eq!(previous.gen, 2);
    let object = previous.content_id.unwrap();
    let writes = Arc::new(Writes::default());
    let observer = kernel.enlist_hook_only_service("write-observer").unwrap();
    kernel.register_service_observer(&observer, writes.clone(), "writes".into(), u32::MAX);

    for (count, offset, reads_before_refusal) in [(1, 0, 0), (1, 2, 1), (1, 0, 1), (2, 0, 1)] {
        let mut requests = vec![WriteRequest {
            path: path.into(),
            content: b"other".to_vec(),
            offset,
        }];
        if count == 2 {
            requests.push(WriteRequest {
                path: "/files/sibling".into(),
                content: b"ok".to_vec(),
                offset: 0,
            });
        }
        *store.reads_before_refusal.lock().unwrap() = Some(reads_before_refusal);
        let results = kernel.sys_write(&requests, &ctx);
        assert!(
            matches!(&results[0],Err(KernelError::MetadataVisibility(e))
            if matches!(e.reason, kernel::meta_store::MetadataVisibility::ReplicaBehind{required:13,applied:12})),
            "unexpected outcome: {:?}",
            results[0].as_ref().map(|r| (r.gen, r.version, r.is_new))
        );
        if count == 2 {
            assert!(results[1].as_ref().unwrap().hit);
        }
        assert_eq!(
            backend.read_content(&object, &ctx).unwrap(),
            b"saved",
            "refused base lookup changed the body (items={count}, offset={offset})"
        );
        assert_eq!(store.get(path).unwrap().unwrap().gen, 2);
    }
    assert_eq!(*writes.0.lock().unwrap(), ["/files/sibling"]);
    let next = kernel.write(path, &ctx, b"again", 0).unwrap();
    assert_eq!(next.gen, 3);
}

// Both writers reach the same namespace through independent kernel instances.
// Let the second writer finish while the first is performing backend I/O.
#[test]
fn an_overwrite_observes_a_revision_committed_during_backend_io() {
    struct InterleavedBackend {
        disk: Arc<common::MemBackend>,
        peer: Arc<Kernel>,
        peer_generation: Mutex<Option<u64>>,
    }

    impl ObjectStore for InterleavedBackend {
        fn name(&self) -> &str {
            "interleaved"
        }

        fn write_content(
            &self,
            data: &[u8],
            key: &str,
            ctx: &OperationContext,
            offset: u64,
        ) -> Result<WriteResult, StorageError> {
            if data == b"last" {
                let other = self.peer.write("/files/item", ctx, b"peer", 0).unwrap();
                *self.peer_generation.lock().unwrap() = Some(other.gen);
            }
            self.disk.write_content(data, key, ctx, offset)
        }

        fn read_content(&self, key: &str, ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
            self.disk.read_content(key, ctx)
        }
    }

    for batched in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalMetaStore::open(&dir.path().join("namespace.redb")).unwrap());
        let ctx = common::admin_ctx();
        let disk = Arc::new(common::MemBackend::default());
        let peer = Arc::new(Kernel::new());
        let writer = Kernel::new();
        let backend = Arc::new(InterleavedBackend {
            disk: disk.clone(),
            peer: peer.clone(),
            peer_generation: Mutex::new(None),
        });
        for (kernel, backend) in [
            (&*peer, disk as Arc<dyn ObjectStore>),
            (&writer, backend.clone()),
        ] {
            kernel.mount("/", MountOptions::new(&ctx, "mem")).unwrap();
            kernel
                .mount(
                    "/files",
                    MountOptions::new(&ctx, "mem")
                        .with_backend(backend)
                        .with_metastore(store.clone()),
                )
                .unwrap();
        }
        let path = "/files/item";
        let original = peer.write(path, &ctx, b"base", 0).unwrap();
        let mut requests = vec![WriteRequest {
            path: path.into(),
            content: b"last".to_vec(),
            offset: 0,
        }];
        if batched {
            requests.push(WriteRequest {
                path: "/files/sibling".into(),
                content: b"ok".to_vec(),
                offset: 0,
            });
        }
        let mut written = writer.sys_write(&requests, &ctx).into_iter();
        let last = written.next().unwrap().unwrap();
        for result in written {
            assert!(result.unwrap().hit);
        }
        assert_eq!(
            *backend.peer_generation.lock().unwrap(),
            Some(original.gen + 1)
        );
        assert_eq!(last.gen, original.gen + 2, "batched={batched}");
        assert_eq!(store.get(path).unwrap().unwrap().gen, last.gen);
        let read = peer.read(path, &ctx, 0, 0).unwrap();
        assert_eq!(read.gen, last.gen);
        assert_eq!(read.data.as_deref(), Some(b"last".as_slice()));
    }
}

#[test]
fn an_in_flight_write_commits_to_its_original_global_store() {
    struct SwitchStore {
        kernel: std::sync::Weak<Kernel>,
        next: Mutex<Option<std::path::PathBuf>>,
        files: common::MemBackend,
    }

    impl ObjectStore for SwitchStore {
        fn name(&self) -> &str {
            "memory"
        }

        fn write_content(
            &self,
            data: &[u8],
            id: &str,
            ctx: &OperationContext,
            offset: u64,
        ) -> Result<WriteResult, StorageError> {
            let written = self.files.write_content(data, id, ctx, offset)?;
            if let Some(new) = self.next.lock().unwrap().take() {
                self.kernel
                    .upgrade()
                    .unwrap()
                    .set_metastore_path(new.to_str().unwrap())
                    .unwrap();
            }
            Ok(written)
        }

        fn read_content(&self, id: &str, ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
            self.files.read_content(id, ctx)
        }
    }

    for count in [1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original.redb");
        let next = dir.path().join("next.redb");
        let kernel = Arc::new(Kernel::new());
        kernel
            .set_metastore_path(original.to_str().unwrap())
            .unwrap();
        let ctx = common::admin_ctx();
        let backend = Arc::new(SwitchStore {
            kernel: Arc::downgrade(&kernel),
            next: Mutex::new(None),
            files: Default::default(),
        });
        kernel
            .mount(
                "/",
                MountOptions::new(&ctx, "memory").with_backend(backend.clone()),
            )
            .unwrap();
        let reqs: Vec<_> = (0..count)
            .map(|i| WriteRequest {
                path: format!("/file-{i}"),
                content: b"next".to_vec(),
                offset: 0,
            })
            .collect();
        for req in &reqs {
            assert_eq!(kernel.write(&req.path, &ctx, b"base", 0).unwrap().gen, 1);
        }
        *backend.next.lock().unwrap() = Some(next.clone());
        for result in kernel.sys_write(&reqs, &ctx) {
            assert_eq!(result.unwrap().gen, 2);
        }
        kernel.release_metastores();
        let old_store = LocalMetaStore::open(&original).unwrap();
        let new_store = LocalMetaStore::open(&next).unwrap();
        for req in &reqs {
            assert_eq!(old_store.get(&req.path).unwrap().unwrap().gen, 2);
            assert!(new_store.get(&req.path).unwrap().is_none());
        }
    }
}

#[cfg(unix)]
#[test]
fn a_failed_write_keeps_the_descriptor_of_the_published_revision() {
    use std::path::PathBuf;

    struct LocalObjects(PathBuf);

    impl ObjectStore for LocalObjects {
        fn name(&self) -> &str {
            "local-objects"
        }

        fn write_content(
            &self,
            data: &[u8],
            _id: &str,
            _ctx: &OperationContext,
            _offset: u64,
        ) -> Result<WriteResult, StorageError> {
            let mut object =
                tempfile::NamedTempFile::new_in(&self.0).map_err(StorageError::IOError)?;
            std::io::Write::write_all(&mut object, data).map_err(StorageError::IOError)?;
            let (_, path) = object.keep().unwrap();
            let id = path.file_name().unwrap().to_str().unwrap().to_owned();
            Ok(WriteResult {
                content_id: id.clone(),
                version: id,
                size: data.len() as u64,
            })
        }

        fn read_content(&self, id: &str, _ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
            std::fs::read(self.0.join(id)).map_err(StorageError::IOError)
        }

        fn resolve_physical_path(&self, id: &str) -> Option<PathBuf> {
            Some(self.0.join(id))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(RefusingStore::open(dir.path()));
    let kernel = Kernel::new();
    let ctx = common::admin_ctx();
    kernel
        .mount(
            "/",
            MountOptions::new(&ctx, "local-objects")
                .with_backend(Arc::new(LocalObjects(dir.path().into())))
                .with_metastore(store.clone()),
        )
        .unwrap();
    let path = "/files/existing";
    let published = kernel.write(path, &ctx, b"committed", 0).unwrap();
    store
        .refuse_next_put
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(kernel.write(path, &ctx, b"unpublished", 0).is_err());
    let read = kernel.read(path, &ctx, 0, 0).unwrap();
    assert_eq!(read.content_id, published.content_id);
    assert_eq!(read.data.as_deref(), Some(&b"committed"[..]));
}
