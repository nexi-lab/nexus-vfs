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
fn unscoped_peer_read_serves_external_bytes_without_creating_a_zone_file() {
    captured_peer_read(false, false);
}

#[test]
fn scoped_peer_read_serves_external_bytes_without_creating_a_zone_file() {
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
    let replacement = b"external B bytes at the same path";
    b_backend
        .write_content(replacement, &raw.content_id, &service(), 0)
        .unwrap();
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
    let mut peer = service();
    peer.propagates_cross_node = true;
    let read = || {
        if scoped {
            a.kernel.read_local_zone_content("root", &path).unwrap()
        } else {
            KernelSyscall::sys_read(a.kernel.as_ref(), &path, &peer, 0, 0)
                .unwrap()
                .data
                .unwrap()
        }
    };
    let bytes = read();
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
    let expected: &[u8] = if replace { replacement } else { &bytes };
    assert_eq!(read(), expected);
    assert!(a.store.get(&path).unwrap().is_none());
    assert!(b.store.get(&path).unwrap().is_none());
}

#[test]
fn remount_during_a_read_serves_the_replacement_disk_after_reopen() {
    replace_disk_under_one_store(true, "/");
}

#[test]
fn remount_after_a_read_serves_the_replacement_disk_after_reopen() {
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

#[test]
fn returning_to_a_disk_serves_its_edits_and_snapshots_only_authored_files() {
    use nexus_raft::prelude::{FullStateMachine, RedbStore, StateMachine};
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let root = tempfile::tempdir().unwrap();
    let a = Arc::new(NativeStore::open(&root.path().join("a")));
    let b = Arc::new(NativeStore::open(&root.path().join("b")));
    let original = b"original";
    let returned = b"edited while unmounted";
    let key = "/ledger";
    a.write_content(original, "ledger", &service(), 0).unwrap();
    b.write_content(b"second disk", "ledger", &service(), 0)
        .unwrap();
    let (fixture, store) = Fixture::open_with_components(root.path(), |s| s, a.clone());
    let control = b"authored control";
    KernelSyscall::sys_write(fixture.kernel.as_ref(), "/control", &service(), control, 0).unwrap();
    let kernel = Arc::downgrade(&fixture.kernel);
    let selected = a.clone();
    *a.after_read.lock().unwrap() = Some(Box::new(move || {
        let kernel = kernel.upgrade().unwrap();
        let mount = |backend: Arc<dyn ObjectStore>| {
            kernel
                .mount(
                    "/",
                    MountOptions::new(&service(), "local")
                        .with_backend(backend)
                        .with_metastore(store.clone()),
                )
                .unwrap();
        };
        mount(b);
        assert_eq!(
            KernelSyscall::sys_read(kernel.as_ref(), key, &service(), 0, 0)
                .unwrap()
                .data
                .unwrap(),
            b"second disk"
        );
        selected
            .write_content(returned, "ledger", &service(), 0)
            .unwrap();
        mount(selected);
    }));
    assert_eq!(
        fixture.kernel.read_local_zone_content("root", key).unwrap(),
        original
    );
    let after_old = fixture.store.get(key).unwrap().map(|r| r.size);
    assert_eq!(
        fixture.kernel.read_local_zone_content("root", key).unwrap(),
        returned
    );
    let after_current = fixture.store.get(key).unwrap().map(|r| r.size);
    assert_eq!(
        KernelSyscall::sys_read(fixture.kernel.as_ref(), "/control", &service(), 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(control.as_slice())
    );
    let manager = &fixture._runtime.0;
    let zone = manager.get_zone("root").unwrap();
    let snapshot = manager
        .runtime_handle()
        .block_on(zone.consensus_node().read_linearizable(|sm| sm.snapshot()))
        .unwrap()
        .unwrap();
    let recovered = root.path().join("restored");
    {
        let db = RedbStore::open(&recovered).unwrap();
        FullStateMachine::new(&db)
            .unwrap()
            .restore_snapshot(&snapshot)
            .unwrap();
    }
    let db = RedbStore::open(&recovered).unwrap();
    let state = FullStateMachine::new(&db).unwrap();
    let size = |path| {
        state
            .get_metadata(path)
            .unwrap()
            .map(|raw| FileMetadata::decode(raw.as_slice()).unwrap().size as u64)
    };
    assert_eq!(size("/control"), Some(control.len() as u64));
    assert_eq!((after_old, after_current, size(key)), (None, None, None));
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
    assert_eq!(
        fixture.kernel.try_stat(KEY, "root").unwrap().unwrap().size,
        new.len() as u64
    );
    drop(fixture);

    let edited = b"replacement edited while stopped";
    std::fs::write(new_root.join("entry"), edited).unwrap();
    let restart = super::Runtime::open(&root.path().join("state"));
    let store = Arc::new(restart.store("/", new_subtree));
    assert!(store.get(KEY).unwrap().is_none());
    assert!(restart.store("/", "/").get(KEY).unwrap().is_none());
    let kernel = kernel::kernel::Kernel::new();
    kernel
        .mount(
            "/",
            MountOptions::new(&service(), "local")
                .with_backend(Arc::new(PathLocalBackend::new(&new_root, true).unwrap()))
                .with_metastore(store.clone()),
        )
        .unwrap();
    assert_eq!(
        KernelSyscall::sys_read(&kernel, KEY, &service(), 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(edited.as_slice())
    );
    assert_eq!(kernel.read_local_zone_content("root", KEY).unwrap(), edited);
    assert_eq!(
        kernel.try_stat(KEY, "root").unwrap().unwrap().size,
        edited.len() as u64
    );
    std::fs::remove_file(new_root.join("entry")).unwrap();
    assert!(kernel.try_stat(KEY, "root").unwrap().is_none());
    assert!(kernel.read_local_zone_content("root", KEY).is_err());
    assert!(store.get(KEY).unwrap().is_none());
}
