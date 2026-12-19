use super::{PauseAt, PausedStore};
use backends::storage::path_local::PathLocalBackend;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::syscall::ReaddirOpts;
use kernel::kernel::{Kernel, OperationContext};
use kernel::meta_store::{LocalMetaStore, MetaStore, DT_DIR, DT_MOUNT, DT_REG};
use std::{path::Path, sync::Arc, time::Duration};

fn catalog() -> Arc<dyn MetaStore> {
    Arc::new(LocalMetaStore::in_memory().unwrap())
}

fn mount(
    kernel: &Kernel,
    ctx: &OperationContext,
    path: &str,
    disk: &Path,
    store: Arc<dyn MetaStore>,
) {
    kernel
        .mount(
            path,
            MountOptions::new(ctx, "path-local")
                .with_backend(Arc::new(PathLocalBackend::new(disk, false).unwrap()))
                .with_metastore(store),
        )
        .unwrap();
}

/// Pause a permitted read at the policy boundary while the operator installs another disk.
struct ReadPolicy(std::sync::Mutex<Option<super::ReadGate>>);

impl kernel::PermissionProvider for ReadPolicy {
    fn check(
        &self,
        path: &str,
        route: Option<&kernel::vfs_router::RouteResult>,
        permission: kernel::Permission,
        _: &OperationContext,
    ) -> Result<(), kernel::kernel::KernelError> {
        if path == "/shelf/report" && matches!(permission, kernel::Permission::Read) {
            let gate = self.0.lock().unwrap().take();
            if let Some((entered, resume)) = gate {
                assert!(route.is_some());
                entered.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(15)).unwrap();
            }
        }
        Ok(())
    }
}

#[test]
fn read_keeps_its_granted_mount_for_a_single_request() {
    assert_read_keeps_mount(false);
}

#[test]
fn read_keeps_its_granted_mount_for_each_batch_item() {
    assert_read_keeps_mount(true);
}

fn assert_read_keeps_mount(batch: bool) {
    let kernel = Arc::new(Kernel::new());
    let operator = OperationContext::new("operator", "root", true, None, true);
    let reader = OperationContext::new("reader", "root", false, None, false);
    let old = tempfile::tempdir().unwrap();
    let new = tempfile::tempdir().unwrap();
    for (disk, bytes) in [(&old, b"old"), (&new, b"new")] {
        for name in ["report", "other"] {
            std::fs::write(disk.path().join(name), bytes).unwrap();
        }
    }
    let root = tempfile::tempdir().unwrap();
    mount(&kernel, &operator, "/", root.path(), catalog());
    mount(&kernel, &operator, "/shelf", old.path(), catalog());
    let (entered, waiting) = std::sync::mpsc::channel();
    let (resume, gate) = std::sync::mpsc::channel();
    kernel.set_permission_provider(Arc::new(Box::new(ReadPolicy(std::sync::Mutex::new(Some(
        (entered, gate),
    ))))));
    let reading = std::thread::spawn({
        let kernel = Arc::clone(&kernel);
        move || {
            let request = |path: &str| kernel::kernel::ReadRequest {
                path: path.to_owned(),
                offset: 0,
                len: None,
                timeout_ms: 0,
            };
            let mut requests = vec![request("/shelf/report")];
            if batch {
                requests.push(request("/shelf/other"));
            }
            kernel.sys_read(&requests, &reader)
        }
    });
    waiting.recv_timeout(Duration::from_secs(15)).unwrap();
    mount(&kernel, &operator, "/shelf", new.path(), catalog());
    resume.send(()).unwrap();
    let items = reading
        .join()
        .unwrap()
        .into_iter()
        .map(|item| item.unwrap().data.unwrap())
        .collect::<Vec<_>>();
    assert_eq!(items[0], b"old", "batch={batch}");
    if batch {
        assert_eq!(items[1], b"new");
    }
    assert_eq!(
        kernel
            .read("/shelf/report", &operator, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        b"new"
    );
}

#[test]
fn a_directory_scan_observes_names_and_types_on_the_same_mount_during_replacement() {
    let old = tempfile::tempdir().unwrap();
    let new = tempfile::tempdir().unwrap();
    let kernel = Arc::new(Kernel::new());
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    let root = tempfile::tempdir().unwrap();
    mount(&kernel, &ctx, "/", root.path(), catalog());
    let (captured, paused) = std::sync::mpsc::channel();
    let (resume, waiting) = std::sync::mpsc::channel();
    let old_store = PausedStore {
        inner: catalog(),
        at: PauseAt::List("/shelf/reports/"),
        pause: std::sync::Mutex::new(Some((captured, waiting))),
    };
    mount(&kernel, &ctx, "/shelf", old.path(), Arc::new(old_store));
    let visible = "/shelf/reports/report";
    assert!(kernel.write(visible, &ctx, b"old", 0).unwrap().hit);
    let original = old.path().join("reports");
    let replacement = new.path().join("reports");
    std::fs::remove_file(original.join("report")).unwrap();
    std::fs::create_dir(original.join("report")).unwrap();
    std::fs::write(original.join("original"), b"a").unwrap();
    std::fs::create_dir(&replacement).unwrap();
    std::fs::write(replacement.join("report"), b"new").unwrap();
    std::fs::write(replacement.join("replacement"), b"b").unwrap();
    let listing = std::thread::spawn({
        let kernel = kernel.clone();
        move || kernel.sys_readdir_checked("/shelf/reports", "root", true, Default::default())
    });
    paused.recv_timeout(Duration::from_secs(15)).unwrap();
    mount(&kernel, &ctx, "/shelf", new.path(), catalog());
    resume.send(()).unwrap();
    let first = listing.join().unwrap().unwrap();
    let second = kernel
        .sys_readdir_peer_dispatch("/shelf/reports", "root", true)
        .unwrap();
    assert_eq!(
        second,
        vec![
            ("/shelf/reports/replacement".into(), DT_REG),
            (visible.into(), DT_REG)
        ]
    );
    assert_eq!(
        first,
        vec![
            ("/shelf/reports/original".into(), DT_REG),
            (visible.into(), DT_DIR)
        ]
    );
}

#[test]
fn listing_a_parent_skips_native_references_covered_by_a_child_mount() {
    let parent = tempfile::tempdir().unwrap();
    let child = tempfile::tempdir().unwrap();
    let kernel = Kernel::new();
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    mount(&kernel, &ctx, "/shelf", parent.path(), catalog());
    let covered = "/shelf/nested/old";
    assert!(kernel.write(covered, &ctx, b"old", 0).unwrap().hit);
    mount(&kernel, &ctx, "/shelf/nested", child.path(), catalog());
    let visible = "/shelf/nested/live";
    assert!(kernel.write(visible, &ctx, b"live", 0).unwrap().hit);

    // The covered row is still in the parent's catalog. A lookup on its disk
    // would now fail because the former directory has become an ordinary file.
    let nested = parent.path().join("nested");
    std::fs::remove_file(nested.join("old")).unwrap();
    std::fs::remove_dir(&nested).unwrap();
    std::fs::write(nested, b"covered").unwrap();
    let point = kernel.try_stat("/shelf/nested", "root").unwrap().unwrap();
    assert_eq!(point.entry_type, DT_MOUNT);
    let flat = vec![("/shelf/nested".to_string(), DT_MOUNT)];
    assert_eq!(
        kernel
            .sys_readdir_checked("/shelf", "root", true, Default::default())
            .unwrap(),
        flat
    );
    assert_eq!(
        kernel
            .sys_readdir_peer_dispatch("/shelf", "root", true)
            .unwrap(),
        flat
    );
    let recursive = ReaddirOpts {
        recursive: true,
        ..Default::default()
    };
    assert_eq!(
        kernel
            .sys_readdir_checked("/shelf", "root", true, recursive)
            .unwrap(),
        vec![
            ("/shelf/nested".to_string(), DT_MOUNT),
            (visible.to_owned(), DT_REG)
        ]
    );
}
