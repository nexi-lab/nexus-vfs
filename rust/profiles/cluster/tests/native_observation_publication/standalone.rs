//! Ordinary and peer reads of a standalone passthrough mount across a cold reopen.
use super::{
    Kernel, KernelConvenience, LocalMetaStore, MetaStore, MountOptions, OperationContext,
    PathLocalBackend,
};
use kernel::kernel::syscall::KernelSyscall;
use std::{fs, sync::Arc};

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
        if generation == 0 {
            assert!(kernel.write(authored, &caller, b"owned", 0).unwrap().hit);
        }
        kernel.arm_metadata_sync("/shelf", "root");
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
