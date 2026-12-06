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
