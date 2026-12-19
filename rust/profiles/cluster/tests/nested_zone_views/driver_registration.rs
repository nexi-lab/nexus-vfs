use super::{mounted_library, store};
use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::{ObjectStore, StorageError, WriteResult};
use kernel::core::cas::engine::CASEngine;
use kernel::kernel::convenience::KernelConvenience;
use kernel::kernel::OperationContext;
use kernel::meta_store::MetaStore;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

struct OpeningDisk {
    disk: PathLocalBackend,
    opening: mpsc::Sender<()>,
    resume: Mutex<Option<mpsc::Receiver<()>>>,
}

impl OpeningDisk {
    fn paused(root: &std::path::Path) -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (opening, waiting) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let disk = Self {
            disk: PathLocalBackend::new(root, false).unwrap(),
            opening,
            resume: Mutex::new(Some(resume)),
        };
        (Arc::new(disk), waiting, release)
    }
}

impl ObjectStore for OpeningDisk {
    fn name(&self) -> &str {
        self.disk.name()
    }

    fn as_cas(&self) -> Option<&CASEngine> {
        if let Some(resume) = self.resume.lock().unwrap().take() {
            self.opening.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(30)).unwrap();
        }
        None
    }

    fn read_content(&self, key: &str, ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
        self.disk.read_content(key, ctx)
    }

    fn write_content(
        &self,
        bytes: &[u8],
        key: &str,
        ctx: &OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        self.disk.write_content(bytes, key, ctx, offset)
    }
}

in_each_store_format!(
    a_delayed_driver_open_cannot_replace_a_recreated_mount,
    an_unrelated_recreated_mount_preserves_a_delayed_driver_open,
    an_export_open_cannot_attach_through_a_withdrawn_and_recreated_alias,
    an_opening_export_allows_a_disk_in_an_independent_zone_to_attach,
);

fn a_delayed_driver_open_cannot_replace_a_recreated_mount(storage_upgrade: bool) {
    open_across_recreation("/shelf", storage_upgrade);
}

fn an_unrelated_recreated_mount_preserves_a_delayed_driver_open(storage_upgrade: bool) {
    open_across_recreation("/other", storage_upgrade);
}

fn open_across_recreation(recreated: &str, storage_upgrade: bool) {
    let state = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(state.path(), storage_upgrade);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    std::fs::write(first.path().join("ledger"), b"old disk").unwrap();
    std::fs::write(second.path().join("ledger"), b"replacement disk").unwrap();
    let (old, waiting, release) = OpeningDisk::paused(first.path());
    let path = "/old/shelf";
    let changing = format!("/old{recreated}");
    let changing_file = format!("{changing}/ledger");
    let read = |file: &str| kernel.read(file, &ctx, 0, 0).unwrap().data.unwrap();
    let declarations = store(&manager, "library");
    let replacement = Arc::new(PathLocalBackend::new(second.path(), false).unwrap());
    let attach_replacement = || {
        kernel
            .attach_backend(
                &changing,
                &ctx,
                "library",
                "path-local",
                replacement.clone(),
            )
            .unwrap()
    };
    std::thread::scope(|threads| {
        let installing =
            threads.spawn(|| kernel.attach_backend(path, &ctx, "library", "path-local", old));
        waiting.recv_timeout(Duration::from_secs(30)).unwrap();
        if changing != path {
            attach_replacement();
        }
        let original = declarations.get(recreated).unwrap().unwrap();
        kernel.unlink(&changing, &ctx, false).unwrap();
        assert!(declarations.get(recreated).unwrap().is_none());
        attach_replacement();
        let current = declarations.get(recreated).unwrap().unwrap();
        assert_eq!(current.target_zone_id, original.target_zone_id);
        assert_eq!(current.target_subtree, original.target_subtree);
        assert_eq!(read(&changing_file), b"replacement disk");
        release.send(()).unwrap();
        let result = installing.join().unwrap();
        assert_eq!(
            read(&changing_file),
            b"replacement disk",
            "late open replaced the selected disk"
        );
        if changing == path {
            assert!(
                matches!(result, Err(kernel::kernel::KernelError::WouldBlock(_))),
                "{result:?}"
            );
        } else {
            result.unwrap();
            assert_eq!(read("/old/shelf/ledger"), b"old disk");
        }
    });
    manager.shutdown();
}

fn an_export_open_cannot_attach_through_a_withdrawn_and_recreated_alias(storage_upgrade: bool) {
    let state = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(state.path(), storage_upgrade);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let disk = tempfile::tempdir().unwrap();
    std::fs::write(disk.path().join("ledger"), b"local export").unwrap();
    let (old, waiting, release) = OpeningDisk::paused(disk.path());
    std::thread::scope(|threads| {
        let installing =
            threads.spawn(|| kernel.attach_backend("/old", &ctx, "library", "path-local", old));
        waiting.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(
            manager.unmount("root", "/old").unwrap().as_deref(),
            Some("library")
        );
        manager.mount("root", "/old", "library", true).unwrap();
        release.send(()).unwrap();
        assert!(matches!(
            installing.join().unwrap(),
            Err(kernel::kernel::KernelError::WouldBlock(_))
        ));
    });
    assert!(kernel
        .read("/old/ledger", &ctx, 0, 0)
        .ok()
        .and_then(|read| read.data)
        .is_none());
    let new = Arc::new(PathLocalBackend::new(disk.path(), false).unwrap());
    kernel
        .attach_backend("/old", &ctx, "library", "path-local", new)
        .unwrap();
    assert_eq!(
        kernel
            .read("/old/ledger", &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        b"local export"
    );
    manager.shutdown();
}

fn an_opening_export_allows_a_disk_in_an_independent_zone_to_attach(storage_upgrade: bool) {
    let state = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(state.path(), storage_upgrade);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    std::fs::write(second.path().join("ledger"), b"books").unwrap();
    let (library, waiting, release) = OpeningDisk::paused(first.path());
    let books = Arc::new(PathLocalBackend::new(second.path(), false).unwrap());
    let competing = books.clone();
    let (done, finished) = mpsc::channel();
    std::thread::scope(|threads| {
        let opening =
            threads.spawn(|| kernel.attach_backend("/old", &ctx, "library", "path-local", library));
        waiting.recv_timeout(Duration::from_secs(30)).unwrap();
        let conflicting = threads.spawn(|| {
            kernel.attach_backend("/competing", &ctx, "library", "path-local", competing)
        });
        let independent = threads.spawn(|| {
            let result = kernel.attach_backend("/separate", &ctx, "books", "path-local", books);
            done.send(()).unwrap();
            result
        });
        let completed_while_open = finished.recv_timeout(Duration::from_secs(10)).is_ok();
        release.send(()).unwrap();
        opening.join().unwrap().unwrap();
        independent.join().unwrap().unwrap();
        assert!(conflicting.join().unwrap().is_err());
        assert!(store(&manager, "root").get("/competing").unwrap().is_none());
        assert_eq!(
            kernel
                .read("/separate/ledger", &ctx, 0, 0)
                .unwrap()
                .data
                .unwrap(),
            b"books"
        );
        assert!(
            completed_while_open,
            "the library disk blocked the books mount"
        );
    });
    manager.shutdown();
}
