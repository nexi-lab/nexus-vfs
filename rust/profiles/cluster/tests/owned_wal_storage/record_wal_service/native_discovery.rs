//! Peer reads crossing a remount keep their captured file and storage.
use super::native_store::NativeStore;
use super::{service, Fixture};
use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::ObjectStore;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::syscall::KernelSyscall;
use kernel::meta_store::MetaStore;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[test]
fn unscoped_live_peer_read_registers_the_captured_file() {
    captured_peer_read(false, false);
}

#[test]
fn scoped_live_peer_read_registers_the_captured_file() {
    captured_peer_read(true, false);
}

#[test]
fn unscoped_retired_peer_read_leaves_both_stores_untouched() {
    captured_peer_read(false, true);
}

#[test]
fn scoped_retired_peer_read_leaves_both_stores_untouched() {
    captured_peer_read(true, true);
}

fn captured_peer_read(scoped: bool, replace: bool) {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a_backend = Arc::new(NativeStore::open(&a_dir.path().join("content")));
    let b_backend = Arc::new(NativeStore::open(&b_dir.path().join("content")));
    let a = Fixture::open_with_components(a_dir.path(), |store| store, a_backend.clone()).0;
    let b = Fixture::open_with_components(b_dir.path(), |store| store, b_backend.clone()).0;
    let raw = a_backend
        .write_content(b"untracked original A bytes", "raw", &service(), 0)
        .unwrap();
    let path = format!("/{}", raw.content_id);
    assert!(a.store.get(&path).unwrap().is_none());
    assert!(b.store.get(&path).unwrap().is_none());
    KernelSyscall::sys_write(
        b.kernel.as_ref(),
        "/ordinary",
        &service(),
        b"independent B bytes",
        0,
    )
    .unwrap();
    assert_eq!(
        KernelSyscall::sys_read(b.kernel.as_ref(), "/ordinary", &service(), 0, 0)
            .unwrap()
            .data,
        Some(b"independent B bytes".to_vec())
    );
    let b_image = b.store.get("/ordinary").unwrap().unwrap();
    let b_reads = b_backend.reads.load(Ordering::SeqCst);
    let b_writes = b_backend.writes.load(Ordering::SeqCst);
    let weak = Arc::downgrade(&a.kernel);
    let store = b.store.clone();
    let backend = b_backend.clone();
    *a_backend.after_read.lock().unwrap() = Some(Box::new(move || {
        if !replace {
            return;
        }
        weak.upgrade()
            .unwrap()
            .mount(
                "/",
                MountOptions::new(&service(), "local")
                    .with_backend(backend)
                    .with_metastore(store),
            )
            .unwrap();
    }));
    // Use the actual peer-served duality flag; local reads skip observation.
    let mut peer = service();
    peer.propagates_cross_node = true;
    let bytes = if scoped {
        a.kernel.read_local_zone_content("root", &path).unwrap()
    } else {
        KernelSyscall::sys_read(a.kernel.as_ref(), &path, &peer, 0, 0)
            .unwrap()
            .data
            .unwrap()
    };
    assert_eq!(bytes, b"untracked original A bytes");
    assert!(
        a_backend.after_read.lock().unwrap().is_none(),
        "backend-read replacement cut was not reached"
    );
    assert!(
        b.store.get(&path).unwrap().is_none(),
        "peer read published A observation into replacement store B"
    );
    assert_eq!(b.store.get("/ordinary").unwrap().unwrap(), b_image);
    assert_eq!(b_backend.reads.load(Ordering::SeqCst), b_reads);
    assert_eq!(b_backend.writes.load(Ordering::SeqCst), b_writes);
    if replace {
        assert!(
            a.store.get(&path).unwrap().is_none(),
            "retired A registered a discovered file"
        );
        return;
    }
    let observed = a
        .store
        .get(&path)
        .unwrap()
        .expect("peer read did not observe its captured store A");
    assert_eq!(observed.size, b"untracked original A bytes".len() as u64);
    assert_eq!(
        a_backend
            .read_content(observed.content_id.as_deref().unwrap(), &service())
            .unwrap(),
        b"untracked original A bytes"
    );
}

#[test]
fn remount_during_discovery_keeps_only_the_new_disk_image_after_reopen() {
    replace_disk_under_one_store(true, "/");
}

#[test]
fn remount_after_discovery_keeps_only_the_new_disk_image_after_reopen() {
    replace_disk_under_one_store(false, "/");
}

#[test]
fn an_explicit_volume_subtree_isolates_a_captured_old_disk_reader() {
    replace_disk_under_one_store(true, "/volumes/replacement");
}

#[test]
fn an_explicit_volume_subtree_isolates_an_already_observed_old_disk() {
    replace_disk_under_one_store(false, "/volumes/replacement");
}

fn replace_disk_under_one_store(during_read: bool, new_subtree: &str) {
    let root = tempfile::tempdir().unwrap();
    let old_disk = Arc::new(NativeStore::open(&root.path().join("old")));
    let new_root = root.path().join("new");
    let new_disk = Arc::new(PathLocalBackend::new(&new_root, true).unwrap());
    let old = b"old contents";
    let new = b"current disk with a longer entry";
    old_disk.write_content(old, "entry", &service(), 0).unwrap();
    std::fs::write(new_root.join("entry"), new).unwrap();
    let fixture = Fixture::open_with_components(root.path(), |store| store, old_disk.clone()).0;
    const KEY: &str = "/entry";
    let kernel = Arc::downgrade(&fixture.kernel);
    let store = if new_subtree == "/" {
        Arc::clone(&fixture.store)
    } else {
        Arc::new(fixture._runtime.store("/", new_subtree))
    };
    let replace = move || {
        kernel
            .upgrade()
            .unwrap()
            .mount(
                "/",
                MountOptions::new(&service(), "local")
                    .with_backend(new_disk)
                    .with_metastore(store),
            )
            .unwrap();
    };
    let old_bytes = if during_read {
        *old_disk.after_read.lock().unwrap() = Some(Box::new(replace));
        fixture.kernel.read_local_zone_content("root", KEY).unwrap()
    } else {
        let bytes = fixture.kernel.read_local_zone_content("root", KEY).unwrap();
        replace();
        bytes
    };
    assert_eq!(old_bytes, old);
    assert_eq!(
        fixture.kernel.read_local_zone_content("root", KEY).unwrap(),
        new
    );
    let mounted_size = fixture
        .kernel
        .try_stat(KEY, "root")
        .unwrap()
        .map(|row| row.size);
    drop(fixture);
    let restart = super::Runtime::open(&root.path().join("state"));
    let durable_size = restart
        .store("/", new_subtree)
        .get(KEY)
        .unwrap()
        .map(|row| row.size);
    assert_eq!(
        (mounted_size, durable_size),
        (Some(new.len() as u64), Some(new.len() as u64))
    );
}
