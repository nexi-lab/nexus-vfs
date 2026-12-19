#![cfg(feature = "driver-path-local")]

use std::path::Path;
use std::sync::{Arc, Mutex};

use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::ObjectStore;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext, WriteRequest};
use kernel::meta_store::{
    FileMetadata, LocalMetaStore, MetaStore, MetaStoreError, MetadataVisibility, VisibilityError,
};

#[derive(Clone, Copy)]
enum Failure {
    BeforeCommit,
    LostReply,
    /// No answer, and the row was not stored. The caller cannot tell this
    /// from `LostReply`.
    Unanswered,
    /// Stored, and reported as not yet readable here.
    NotVisible,
}

struct Namespace {
    rows: LocalMetaStore,
    next: Mutex<Option<Failure>>,
}

impl MetaStore for Namespace {
    fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError> {
        let failure = self.next.lock().unwrap().take();
        match failure {
            Some(Failure::BeforeCommit) => {
                return Err(MetaStoreError::IOError("file head refused".into()))
            }
            Some(Failure::Unanswered) => {
                return Err(MetaStoreError::OutcomeUnknown(
                    "file head request unanswered".into(),
                ))
            }
            _ => {}
        }
        self.rows.put(path, metadata)?;
        match failure {
            Some(Failure::LostReply) => Err(MetaStoreError::OutcomeUnknown(
                "file head reply lost".into(),
            )),
            Some(Failure::NotVisible) => Err(MetaStoreError::Visibility(VisibilityError {
                reason: MetadataVisibility::CommittedNotVisible {
                    committed: None,
                    applied: 0,
                },
                message: "file head not yet visible".into(),
            })),
            _ => Ok(()),
        }
    }

    fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
        self.rows.get(path)
    }

    fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.rows.delete(path)
    }

    fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
        self.rows.list(prefix)
    }

    fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.rows.exists(path)
    }
}

fn mount(root: &Path, ctx: &OperationContext) -> (Kernel, Arc<Namespace>) {
    let store = Arc::new(Namespace {
        rows: LocalMetaStore::open(&root.join("metadata.redb")).unwrap(),
        next: Mutex::default(),
    });
    let disk = Arc::new(PathLocalBackend::new(&root.join("files"), true).unwrap());
    let kernel = Kernel::new();
    kernel
        .mount(
            "/",
            MountOptions::new(ctx, "path_local")
                .with_metastore(store.clone())
                .with_backend(disk),
        )
        .unwrap();
    (kernel, store)
}

#[derive(Clone, Copy)]
enum Edit {
    Replace,
    Patch,
    Batch,
}

fn overwrite(edit: Edit, failure: Failure) {
    let dir = tempfile::tempdir().unwrap();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let path = "/ledger";
    let (kernel, store) = mount(dir.path(), &ctx);
    let first = kernel.write(path, &ctx, b"original", 0).unwrap();
    *store.next.lock().unwrap() = Some(failure);
    let replacement = match edit {
        Edit::Replace => {
            assert!(kernel.write(path, &ctx, b"modified", 0).is_err());
            b"modified"
        }
        Edit::Patch => {
            assert!(kernel.write(path, &ctx, b"XYZ", 2).is_err());
            b"orXYZnal"
        }
        Edit::Batch => {
            let requests = [
                WriteRequest {
                    path: path.into(),
                    content: b"modified".to_vec(),
                    offset: 0,
                },
                WriteRequest {
                    path: "/sibling".into(),
                    content: b"accepted".to_vec(),
                    offset: 0,
                },
            ];
            let results = kernel.sys_write(&requests, &ctx);
            assert_eq!(results.len(), 2);
            assert!(results[0].is_err());
            assert!(results[1].as_ref().unwrap().hit);
            b"modified"
        }
    };
    assert!(store.next.lock().unwrap().is_none());
    drop((kernel, store));

    let (reopened, store) = mount(dir.path(), &ctx);
    if matches!(edit, Edit::Batch) {
        let sibling = reopened.read("/sibling", &ctx, 0, 0).unwrap();
        assert_eq!(sibling.data.as_deref(), Some(b"accepted".as_slice()));
    }
    let (generation, bytes) = match failure {
        Failure::BeforeCommit => (first.gen, b"original"),
        Failure::LostReply | Failure::NotVisible => (first.gen + 1, replacement),
        // The row may yet be stored, so the bytes it would name stay.
        Failure::Unanswered => (first.gen, replacement),
    };
    assert_eq!(store.get(path).unwrap().unwrap().gen, generation);
    let read = reopened.read(path, &ctx, 0, 0).unwrap();
    assert_eq!(read.gen, generation);
    assert_eq!(read.data.as_deref(), Some(bytes.as_slice()));
}

#[test]
fn a_refused_overwrite_preserves_the_acknowledged_generation_after_reopen() {
    overwrite(Edit::Replace, Failure::BeforeCommit);
}

#[test]
fn a_lost_reply_preserves_the_committed_generation_after_reopen() {
    overwrite(Edit::Replace, Failure::LostReply);
}

#[test]
fn a_refused_partial_write_preserves_the_acknowledged_bytes_after_reopen() {
    overwrite(Edit::Patch, Failure::BeforeCommit);
}

#[test]
fn a_lost_partial_write_reply_preserves_the_committed_bytes_after_reopen() {
    overwrite(Edit::Patch, Failure::LostReply);
}

#[test]
fn a_refused_batch_item_preserves_its_original_and_its_committed_sibling() {
    overwrite(Edit::Batch, Failure::BeforeCommit);
}

#[test]
fn a_lost_batch_item_reply_preserves_both_committed_items() {
    overwrite(Edit::Batch, Failure::LostReply);
}

#[test]
fn an_overwrite_whose_outcome_is_unknown_keeps_its_bytes() {
    for edit in [Edit::Replace, Edit::Patch, Edit::Batch] {
        overwrite(edit, Failure::Unanswered);
    }
}

#[test]
fn a_committed_overwrite_that_is_not_yet_visible_keeps_its_bytes() {
    for edit in [Edit::Replace, Edit::Patch, Edit::Batch] {
        overwrite(edit, Failure::NotVisible);
    }
}

/// A kernel over `backend`, with `content` acknowledged at `/ledger` unless
/// it is empty.
struct Ledger {
    dir: tempfile::TempDir,
    ctx: OperationContext,
    kernel: Kernel,
    store: Arc<Namespace>,
    generation: u64,
}

impl Ledger {
    const PATH: &'static str = "/ledger";

    fn over(backend: impl Fn(&Path) -> Arc<dyn ObjectStore>, content: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ctx = OperationContext::new("owner", "root", true, None, true);
        let store = Arc::new(Namespace {
            rows: LocalMetaStore::open(&dir.path().join("metadata.redb")).unwrap(),
            next: Mutex::default(),
        });
        let kernel = Kernel::new();
        kernel
            .mount(
                "/",
                MountOptions::new(&ctx, "path_local")
                    .with_metastore(store.clone())
                    .with_backend(backend(&dir.path().join("files"))),
            )
            .unwrap();
        let generation = match content {
            [] => 0,
            content => kernel.write(Self::PATH, &ctx, content, 0).unwrap().gen,
        };
        Self {
            dir,
            ctx,
            kernel,
            store,
            generation,
        }
    }

    fn path_local(content: &[u8]) -> Self {
        Self::over(
            |root| Arc::new(PathLocalBackend::new(root, true).unwrap()),
            content,
        )
    }

    /// Run `write` against a store that refuses its next row.
    fn refuse<T>(&self, write: impl FnOnce(&Kernel, &OperationContext) -> T) -> T {
        *self.store.next.lock().unwrap() = Some(Failure::BeforeCommit);
        let outcome = write(&self.kernel, &self.ctx);
        assert!(self.store.next.lock().unwrap().is_none());
        outcome
    }

    fn file(&self) -> std::path::PathBuf {
        self.dir.path().join("files/ledger")
    }

    /// The acknowledged generation still reads `content`.
    fn reads(&self, content: &[u8]) {
        assert_eq!(
            self.store.get(Self::PATH).unwrap().unwrap().gen,
            self.generation
        );
        let read = self.kernel.read(Self::PATH, &self.ctx, 0, 0).unwrap();
        assert_eq!(read.gen, self.generation);
        assert!(read.data.as_deref() == Some(content));
        assert!(std::fs::read(self.file()).unwrap() == content);
    }
}

#[test]
fn a_refused_create_leaves_no_file() {
    let ledger = Ledger::path_local(b"");
    assert!(ledger
        .refuse(|kernel, ctx| kernel.write(Ledger::PATH, ctx, b"created", 0))
        .is_err());
    assert!(ledger.store.get(Ledger::PATH).unwrap().is_none());
    assert!(!ledger.file().exists());
}

#[test]
fn a_refused_patch_past_the_end_restores_the_length() {
    let ledger = Ledger::path_local(b"original");
    assert!(ledger
        .refuse(|kernel, ctx| kernel.write(Ledger::PATH, ctx, b"WXYZ", 6))
        .is_err());
    ledger.reads(b"original");
}

#[test]
fn a_refused_overwrite_of_a_large_file_restores_every_byte() {
    let original: Vec<u8> = (0..5 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    let ledger = Ledger::path_local(&original);
    assert!(ledger
        .refuse(|kernel, ctx| kernel.write(Ledger::PATH, ctx, b"short", 0))
        .is_err());
    ledger.reads(&original);
    let beside: Vec<_> = std::fs::read_dir(ledger.dir.path().join("files"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(beside, ["ledger"]);
}

#[cfg(unix)]
#[test]
fn a_refused_overwrite_keeps_the_file_other_programs_hold() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let ledger = Ledger::path_local(b"original");
    std::fs::set_permissions(ledger.file(), std::fs::Permissions::from_mode(0o640)).unwrap();
    let before = std::fs::metadata(ledger.file()).unwrap();
    assert!(ledger
        .refuse(|kernel, ctx| kernel.write(Ledger::PATH, ctx, b"modified", 0))
        .is_err());
    ledger.reads(b"original");
    let after = std::fs::metadata(ledger.file()).unwrap();
    assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
}

#[test]
fn a_refused_copy_restores_its_destination_and_an_unanswered_one_keeps_it() {
    for (failure, kept) in [
        (Failure::BeforeCommit, b"original".as_slice()),
        (Failure::LostReply, b"imported".as_slice()),
    ] {
        let mut ledger = Ledger::path_local(b"original");
        ledger
            .kernel
            .write("/source", &ledger.ctx, b"imported", 0)
            .unwrap();
        *ledger.store.next.lock().unwrap() = Some(failure);
        assert!(ledger
            .kernel
            .sys_copy("/source", Ledger::PATH, &ledger.ctx)
            .is_err());
        assert!(ledger.store.next.lock().unwrap().is_none());
        if matches!(failure, Failure::LostReply) {
            ledger.generation += 1;
        }
        ledger.reads(kept);
    }
}

#[cfg(feature = "driver-local-connector")]
#[test]
fn a_refused_write_to_an_external_folder_leaves_its_file_as_it_was() {
    use backends::storage::local_connector::LocalConnectorBackend;
    let external = |root: &Path| -> Arc<dyn ObjectStore> {
        std::fs::create_dir_all(root).unwrap();
        Arc::new(LocalConnectorBackend::new(root, false, true).unwrap())
    };
    let edits: [(&[u8], u64); 2] = [(b"modified", 0), (b"XYZ", 2)];
    for (content, offset) in edits {
        let ledger = Ledger::over(external, b"original");
        assert!(ledger
            .refuse(|kernel, ctx| kernel.write(Ledger::PATH, ctx, content, offset))
            .is_err());
        ledger.reads(b"original");
    }
    let ledger = Ledger::over(external, b"");
    assert!(ledger
        .refuse(|kernel, ctx| kernel.write(Ledger::PATH, ctx, b"created", 0))
        .is_err());
    assert!(!ledger.file().exists());
}

type Ask = Box<dyn Fn() -> Result<(), MetaStoreError> + Send + Sync>;

/// A store whose reads and writes of rows first ask the test.
struct Interposed {
    rows: LocalMetaStore,
    put: Ask,
    get: Ask,
}

impl MetaStore for Interposed {
    fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError> {
        (self.put)()?;
        self.rows.put(path, metadata)
    }

    fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
        (self.get)()?;
        self.rows.get(path)
    }

    fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.rows.delete(path)
    }

    fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
        self.rows.list(prefix)
    }

    fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.rows.exists(path)
    }
}

/// A kernel over one path-local volume in `dir`, holding `/ledger` with the
/// content `original`, whose later row writes and reads first ask `put` and
/// `get`. They are given the file behind `/ledger`.
fn interposed(
    dir: &Path,
    ctx: &OperationContext,
    put: impl Fn(&Path) -> Result<(), MetaStoreError> + Send + Sync + 'static,
    get: impl Fn(&Path) -> Result<(), MetaStoreError> + Send + Sync + 'static,
) -> Kernel {
    use std::sync::atomic::{AtomicBool, Ordering};
    fn once_armed(
        armed: &Arc<AtomicBool>,
        file: std::path::PathBuf,
        ask: impl Fn(&Path) -> Result<(), MetaStoreError> + Send + Sync + 'static,
    ) -> Ask {
        let armed = armed.clone();
        Box::new(move || {
            if armed.load(Ordering::SeqCst) {
                ask(&file)
            } else {
                Ok(())
            }
        })
    }
    let armed = Arc::new(AtomicBool::new(false));
    let file = dir.join("files/ledger");
    let kernel = Kernel::new();
    kernel
        .mount(
            "/",
            MountOptions::new(ctx, "path_local")
                .with_metastore(Arc::new(Interposed {
                    rows: LocalMetaStore::open(&dir.join("metadata.redb")).unwrap(),
                    put: once_armed(&armed, file.clone(), put),
                    get: once_armed(&armed, file, get),
                }))
                .with_backend(Arc::new(
                    PathLocalBackend::new(&dir.join("files"), true).unwrap(),
                )),
        )
        .unwrap();
    kernel.write("/ledger", ctx, b"original", 0).unwrap();
    armed.store(true, Ordering::SeqCst);
    kernel
}

#[test]
fn a_refusal_does_not_undo_what_another_program_wrote_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let kernel = interposed(
        dir.path(),
        &ctx,
        |file| {
            std::fs::write(file, b"edited by another program").unwrap();
            Err(MetaStoreError::IOError("file head refused".into()))
        },
        |_| Ok(()),
    );
    let refused = kernel.write("/ledger", &ctx, b"modified", 0).err().unwrap();
    assert!(refused.to_string().contains("another program"), "{refused}");
    assert_eq!(
        std::fs::read(dir.path().join("files/ledger")).unwrap(),
        b"edited by another program"
    );
}

#[test]
fn a_write_whose_row_cannot_be_read_after_it_leaves_the_file_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    // Rows cannot be read while the file holds the bytes of the write.
    let kernel = interposed(
        dir.path(),
        &ctx,
        |_| Ok(()),
        |file| match std::fs::read(file) {
            Ok(bytes) if bytes == b"modified" => {
                Err(MetaStoreError::IOError("file head unreadable".into()))
            }
            _ => Ok(()),
        },
    );
    assert!(kernel.write("/ledger", &ctx, b"modified", 0).is_err());
    assert_eq!(
        std::fs::read(dir.path().join("files/ledger")).unwrap(),
        b"original"
    );
    let read = kernel.read("/ledger", &ctx, 0, 0).unwrap();
    assert_eq!(read.data.as_deref(), Some(b"original".as_slice()));
}
