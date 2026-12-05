use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::{ObjectStore, StorageError, WriteResult};
use kernel::kernel::OperationContext;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub(super) struct NativeStore {
    inner: PathLocalBackend,
    pub(super) reads: AtomicUsize,
    pub(super) writes: AtomicUsize,
    pub(super) after_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl NativeStore {
    pub(super) fn open(path: &std::path::Path) -> Self {
        Self {
            inner: PathLocalBackend::new(path, true).unwrap(),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            after_read: Mutex::new(None),
        }
    }
}

impl ObjectStore for NativeStore {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn write_content(
        &self,
        content: &[u8],
        content_id: &str,
        ctx: &OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.write_content(content, content_id, ctx, offset)
    }

    fn read_content(
        &self,
        content_id: &str,
        ctx: &OperationContext,
    ) -> Result<Vec<u8>, StorageError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let result = self.inner.read_content(content_id, ctx)?;
        let callback = self.after_read.lock().unwrap().take();
        if let Some(callback) = callback {
            callback();
        }
        Ok(result)
    }
}
