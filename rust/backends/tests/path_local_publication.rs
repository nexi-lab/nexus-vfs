#![cfg(feature = "driver-path-local")]

use std::path::Path;
use std::sync::{Arc, Mutex};

use backends::storage::path_local::PathLocalBackend;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext, WriteRequest};
use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, MetaStoreError};

#[derive(Clone, Copy)]
enum Failure {
    BeforeCommit,
    LostReply,
}

struct Namespace {
    rows: LocalMetaStore,
    next: Mutex<Option<Failure>>,
}

impl MetaStore for Namespace {
    fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError> {
        let failure = self.next.lock().unwrap().take();
        if matches!(failure, Some(Failure::BeforeCommit)) {
            return Err(MetaStoreError::IOError("file head refused".into()));
        }
        self.rows.put(path, metadata)?;
        if matches!(failure, Some(Failure::LostReply)) {
            return Err(MetaStoreError::OutcomeUnknown(
                "file head reply lost".into(),
            ));
        }
        Ok(())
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
        Failure::LostReply => (first.gen + 1, replacement),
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
