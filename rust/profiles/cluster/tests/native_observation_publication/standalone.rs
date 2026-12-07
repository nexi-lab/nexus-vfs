//! Ordinary and peer reads of a standalone passthrough mount across a cold reopen.
use super::{
    FileMetadata, Kernel, KernelConvenience, LocalMetaStore, MetaStore, MountOptions,
    OperationContext, PathLocalBackend,
};
use kernel::{
    kernel::syscall::KernelSyscall, meta_store::DT_REG, FileEvent, FileEventType, MutationObserver,
};
use std::{fs, sync::Arc};

#[derive(Default)]
struct Writes(std::sync::Mutex<Vec<String>>);

impl MutationObserver for Writes {
    fn on_mutation(&self, event: &FileEvent) {
        self.0.lock().unwrap().push(event.path.clone());
    }
}

#[test]
fn only_authored_files_enter_the_durable_catalog_across_disk_turnover() {
    let home = tempfile::tempdir().unwrap();
    let disk = home.path().join("disk");
    fs::create_dir(&disk).unwrap();
    let database = home.path().join("catalog.redb");
    let caller = OperationContext::new("reader", "root", true, None, true);
    let mut peer = caller.clone();
    peer.propagates_cross_node = true;
    let authored = "/shelf/authored";
    let external = "/shelf/external";
    fs::write(disk.join("external"), b"old").unwrap();
    let turnover = disk.join("turnover");
    fs::create_dir(&turnover).unwrap();
    for n in 0..128 {
        fs::write(turnover.join(n.to_string()), b"x").unwrap();
    }
    for generation in 0..2 {
        let store = Arc::new(LocalMetaStore::open(&database).unwrap());
        let kernel = Arc::new(Kernel::new());
        kernel
            .mount(
                "/shelf",
                MountOptions::new(&caller, "path-local")
                    .with_metastore(store.clone())
                    .with_backend(Arc::new(PathLocalBackend::new(&disk, false).unwrap())),
            )
            .unwrap();
        let writes = Arc::new(Writes::default());
        kernel.register_observer(
            writes.clone(),
            "writes".into(),
            FileEventType::FileWrite as u32,
        );
        if generation == 0 {
            assert!(kernel.write(authored, &caller, b"owned", 0).unwrap().hit);
        }
        kernel.arm_metadata_sync("/shelf", "root");
        let observed = kernel
            .sys_readdir_checked(
                "/shelf",
                "root",
                true,
                kernel::kernel::syscall::ReaddirOpts {
                    recursive: true,
                    limit: None,
                },
            )
            .unwrap();
        let churn_count = observed
            .iter()
            .filter(|(path, _)| path.starts_with("/shelf/turnover/"))
            .count();
        assert_eq!(churn_count, if generation == 0 { 128 } else { 0 });
        if generation == 0 {
            for n in 0..128 {
                fs::remove_file(turnover.join(n.to_string())).unwrap();
            }
        }
        let current: &[u8] = if generation == 0 {
            b"old"
        } else {
            b"new after restart"
        };
        let names = kernel
            .sys_readdir_checked("/shelf", "root", true, Default::default())
            .unwrap();
        assert!(names.iter().any(|(name, _)| name == external));
        assert!(names.iter().any(|(name, _)| name == authored));
        assert_eq!(
            kernel.try_stat(external, "root").unwrap().unwrap().size,
            current.len() as u64
        );
        assert_eq!(
            KernelSyscall::sys_read(kernel.as_ref(), external, &caller, 0, 0)
                .unwrap()
                .data
                .as_deref(),
            Some(current)
        );
        assert_eq!(
            kernel
                .read_local_path_content(external, &peer)
                .unwrap()
                .as_deref(),
            Some(current)
        );
        assert_eq!(
            kernel.read_local_zone_content("root", external).unwrap(),
            current
        );
        assert_eq!(
            KernelSyscall::sys_read(kernel.as_ref(), authored, &caller, 0, 0)
                .unwrap()
                .data
                .as_deref(),
            Some(b"owned".as_slice())
        );
        fs::remove_file(disk.join("external")).unwrap();
        let names = kernel
            .sys_readdir_checked("/shelf", "root", true, Default::default())
            .unwrap();
        assert!(!names.iter().any(|(name, _)| name == external));
        assert!(kernel.try_stat(external, "root").unwrap().is_none());
        assert!(store.get(authored).unwrap().is_some());
        assert!(
            store.get(external).unwrap().is_none(),
            "reading an external disk file created a durable row"
        );
        let written = writes.0.lock().unwrap().clone();
        if generation == 0 {
            assert_eq!(written, [authored]);
        } else {
            assert!(written.is_empty());
        }
        assert_eq!(
            store
                .list("/shelf/")
                .unwrap()
                .iter()
                .map(|row| row.path.as_str())
                .collect::<Vec<_>>(),
            [authored]
        );
        kernel.release_metastores();
        drop(kernel);
        drop(store);
        if generation == 0 {
            fs::write(disk.join("external"), b"new after restart").unwrap();
        }
    }
    let reopened = LocalMetaStore::open(&database).unwrap();
    assert!(reopened.get(authored).unwrap().is_some());
    assert!(reopened.get(external).unwrap().is_none());
}

#[test]
fn an_existing_native_file_row_survives_external_edits_and_removal() {
    let home = tempfile::tempdir().unwrap();
    let disk = home.path().join("disk");
    fs::create_dir(&disk).unwrap();
    let database = home.path().join("catalog.redb");
    let key = "/shelf/ledger";
    let row = FileMetadata {
        path: key.into(),
        content_id: Some("ledger".into()),
        zone_id: Some("root".into()),
        size: 3,
        version: 1,
        entry_type: DT_REG,
        created_at_ms: Some(1000),
        modified_at_ms: Some(1000),
        ..Default::default()
    };
    LocalMetaStore::open(&database)
        .unwrap()
        .put(key, row.clone())
        .unwrap();
    fs::write(disk.join("ledger"), b"disk revision").unwrap();
    let store = Arc::new(LocalMetaStore::open(&database).unwrap());
    let kernel = Arc::new(Kernel::new());
    let caller = OperationContext::new("reader", "root", true, None, true);
    kernel
        .mount(
            "/shelf",
            MountOptions::new(&caller, "path-local")
                .with_metastore(store.clone())
                .with_backend(Arc::new(PathLocalBackend::new(&disk, false).unwrap())),
        )
        .unwrap();
    kernel.arm_metadata_sync("/shelf", "root");
    assert_eq!(kernel.try_stat(key, "root").unwrap().unwrap().size, 13);
    assert_eq!(
        KernelSyscall::sys_read(kernel.as_ref(), key, &caller, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"disk revision".as_slice())
    );
    fs::rename(disk.join("ledger"), disk.join("renamed")).unwrap();
    let names = kernel
        .sys_readdir_checked("/shelf", "root", true, Default::default())
        .unwrap();
    assert!(names.iter().any(|(name, _)| name == "/shelf/renamed"));
    assert!(!names.iter().any(|(name, _)| name == key));
    assert!(kernel.try_stat(key, "root").unwrap().is_none());
    assert_eq!(
        kernel
            .read_local_zone_content("root", "/shelf/renamed")
            .unwrap(),
        b"disk revision"
    );
    kernel.release_metastores();
    drop(kernel);
    drop(store);
    let reopened = LocalMetaStore::open(&database).unwrap();
    assert_eq!(reopened.list("/shelf/").unwrap(), vec![row]);
}

struct PrivateRoom;

impl kernel::PermissionProvider for PrivateRoom {
    fn check(
        &self,
        path: &str,
        _: Option<&kernel::vfs_router::RouteResult>,
        _: kernel::Permission,
        _: &OperationContext,
    ) -> Result<(), kernel::kernel::KernelError> {
        if path == "/shelf/private" {
            return Err(kernel::kernel::KernelError::PermissionDenied(path.into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn recursive_clients_follow_mounts_and_require_permission_on_each_disk_directory() {
    let home = tempfile::tempdir().unwrap();
    let outer = home.path().join("outer");
    let inner = home.path().join("inner");
    for path in [
        outer.join("branch"),
        outer.join("private"),
        inner.join("visible"),
    ] {
        fs::create_dir_all(path).unwrap();
    }
    fs::write(outer.join("branch/covered"), b"covered").unwrap();
    fs::write(outer.join("private/hidden"), b"hidden").unwrap();
    fs::write(inner.join("visible/leaf"), b"leaf").unwrap();
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    let kernel = Arc::new(Kernel::new());
    let operator = OperationContext::new("operator", "root", true, None, true);
    for (path, disk) in [("/shelf", outer), ("/shelf/branch", inner)] {
        kernel
            .mount(
                path,
                MountOptions::new(&operator, "path-local")
                    .with_metastore(store.clone())
                    .with_backend(Arc::new(PathLocalBackend::new(&disk, false).unwrap())),
            )
            .unwrap();
        kernel.arm_metadata_sync(path, "root");
    }
    kernel.set_permission_provider(Arc::new(Box::new(PrivateRoom)));
    let reader = OperationContext::new("reader", "root", false, None, false);
    let entries = kernel
        .read_shared_directory(
            "/shelf".into(),
            kernel::kernel::syscall::ReaddirOpts {
                recursive: true,
                limit: None,
            },
            reader,
            |_, _| async { panic!("a standalone mount has no remote sources") },
        )
        .await
        .unwrap();
    let paths: Vec<_> = entries.iter().map(|(path, _)| path.as_str()).collect();
    assert!(paths.contains(&"/shelf/branch/visible/leaf"), "{paths:?}");
    assert!(!paths.contains(&"/shelf/branch/covered"), "{paths:?}");
    assert!(
        paths.iter().all(|p| !p.starts_with("/shelf/private")),
        "{paths:?}"
    );
}
