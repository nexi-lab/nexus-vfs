use super::*;
use crate::abc::object_store::{ObjectStore, StorageError, WriteResult};
use crate::kernel::{Kernel, OperationContext};
use crate::meta_store::{LocalMetaStore, MetaStore};
use crate::vfs_router::MountedStorage;
use std::sync::mpsc;
use std::time::Duration;

const SURFACE: &str = "/shelf";
const PATH: &str = "/shelf/ledger";
const OTHER: &str = "/shelf/other";
const DEADLINE: Duration = Duration::from_secs(20);

#[derive(Default)]
struct Pause(Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>);

impl Pause {
    fn arm(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, waiting) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        *self.0.lock() = Some((entered, resume));
        (waiting, release)
    }

    fn wait(&self) {
        let gate = self.0.lock().take();
        if let Some((entered, resume)) = gate {
            entered.send(()).unwrap();
            resume.recv_timeout(DEADLINE).unwrap();
        }
    }
}

struct Disk {
    directory: std::path::PathBuf,
    after_read: Pause,
}

impl ObjectStore for Disk {
    fn name(&self) -> &str {
        "filesystem"
    }
    fn read_content(&self, key: &str, _: &OperationContext) -> Result<Vec<u8>, StorageError> {
        assert!(matches!(key, "ledger" | "other"));
        let bytes = std::fs::read(self.directory.join(key)).unwrap();
        self.after_read.wait();
        Ok(bytes)
    }
    fn write_content(
        &self,
        _: &[u8],
        _: &str,
        _: &OperationContext,
        _: u64,
    ) -> Result<WriteResult, StorageError> {
        Err(StorageError::NotSupported("write_content"))
    }
}

#[test]
fn same_zone_storage_lookup_does_not_extend_a_retired_peer_source() {
    peer_read_across_change(false, Change::Withdraw);
}

#[test]
fn cross_zone_storage_lookup_does_not_extend_a_retired_peer_source() {
    peer_read_across_change(true, Change::Withdraw);
}

#[test]
fn same_zone_replacement_retires_captured_peer_discovery() {
    peer_read_across_change(false, Change::Rebind);
}

#[test]
fn cross_zone_replacement_retires_captured_peer_discovery() {
    peer_read_across_change(true, Change::Rebind);
}

#[test]
fn retiring_the_target_zone_retires_captured_peer_discovery() {
    peer_read_across_change(true, Change::RetireTarget);
}

enum Change {
    Withdraw,
    Rebind,
    RetireTarget,
}

fn peer_read_across_change(cross_zone: bool, change: Change) {
    let disk_dir = tempfile::tempdir().unwrap();
    let ledger = disk_dir.path().join("ledger");
    let disk = Arc::new(Disk {
        directory: disk_dir.path().into(),
        after_read: Default::default(),
    });
    let state = tempfile::tempdir().unwrap();
    let db = state.path().join("catalog.redb");
    let latest = b"confirmed on the reattached disk";
    {
        let store = Arc::new(LocalMetaStore::open(&db).unwrap());
        let lookup_gate = Arc::new(Pause::default());
        let image = || {
            let store = store.clone();
            let gate = lookup_gate.clone();
            Arc::new(MountDeclarations::for_store(
                Default::default(),
                None,
                Box::new(move |_, _| {
                    gate.wait();
                    Ok(MountedStorage {
                        metadata: store.clone(),
                        publisher: None,
                    })
                }),
            ))
        };
        let parent = image();
        let data = image();
        let zone = if cross_zone { "library" } else { "root" };
        let declaration = AppliedMount::from_row(zone.into(), String::new());
        parent.replace(BTreeMap::from([(SURFACE.into(), declaration.clone())]));
        data.replace(Default::default());
        let site = DriverSite {
            image: parent.clone(),
            zone: zone.into(),
            key: SURFACE.into(),
            surface: SURFACE.into(),
        };
        let ns = Arc::new(MountNamespace::new(
            Default::default(),
            Box::new({
                let data = data.clone();
                let root = parent.clone();
                move |name, _| {
                    Ok(ZoneImage::Ready(if name == "root" {
                        root.clone()
                    } else {
                        data.clone()
                    }))
                }
            }),
        ));
        let kernel = Kernel::new();
        let router = kernel.vfs_router_arc();
        assert!(router.mount_namespace.set(ns.clone()).is_ok());
        let attach = || {
            site.bind_at(
                &ns,
                MountEntry::new(Some(disk.clone())),
                cross_zone.then_some(&data),
                "/",
            )
            .unwrap()
        };
        let mut peer = OperationContext::new("peer", "root", true, None, true);
        peer.propagates_cross_node = true;
        attach();
        std::fs::write(&ledger, b"original").unwrap();
        std::fs::write(disk_dir.path().join("other"), b"other file").unwrap();
        let (lookup_entered, resume_lookup) = lookup_gate.arm();
        let (bytes_captured, resume_read) = disk.after_read.arm();
        std::thread::scope(|threads| {
            let resolving = threads.spawn(|| kernel.read_local_path_content(OTHER, &peer));
            lookup_entered.recv_timeout(DEADLINE).unwrap();
            let reading = threads.spawn(|| kernel.read_local_path_content(PATH, &peer));
            bytes_captured.recv_timeout(DEADLINE).unwrap();
            match change {
                Change::Withdraw => {
                    assert!(parent.update(SURFACE, None));
                    assert!(parent.update(SURFACE, Some(&declaration)));
                }
                Change::RetireTarget => {
                    data.retired();
                    data.replace(Default::default());
                }
                Change::Rebind => {}
            }
            std::fs::write(&ledger, latest).unwrap();
            attach();
            resume_read.send(()).unwrap();
            let original = reading.join().unwrap().unwrap();
            let stale = store.get(PATH).unwrap();
            let current = kernel.read_local_path_content(PATH, &peer);
            resume_lookup.send(()).unwrap();
            let other = resolving.join().unwrap().unwrap();
            assert_eq!(other.as_deref(), Some(b"other file".as_slice()));
            assert_eq!(current.unwrap().as_deref(), Some(latest.as_slice()));
            assert!(store.get(OTHER).unwrap().is_none());
            assert_eq!(original.as_deref(), Some(b"original".as_slice()));
            assert!(
                stale.is_none(),
                "retired source registered its bytes: {stale:?}"
            );
        });
    }
    let stored = LocalMetaStore::open(&db).unwrap();
    assert!(stored.get(OTHER).unwrap().is_none());
    assert!(stored.get(PATH).unwrap().is_none());
}

#[test]
fn a_snapshot_with_an_identical_row_requires_a_new_driver_open() {
    let image = Arc::new(MountDeclarations::default());
    let rows = BTreeMap::from([(
        SURFACE.into(),
        AppliedMount::from_row("root".into(), String::new()),
    )]);
    image.replace(rows.clone());
    let host = MountNamespace::new(Default::default(), Box::new(|_, _| unreachable!()));
    let open = || {
        DriverRegistration::new(
            &host,
            DriverSite {
                image: image.clone(),
                zone: "root".into(),
                key: SURFACE.into(),
                surface: SURFACE.into(),
            },
            None,
        )
    };
    let old = open();
    image.replace(rows);
    let fresh = open();
    assert!(matches!(
        old.bind(MountEntry::new(None), "/"),
        Err(MetaStoreError::Unavailable(_))
    ));
    fresh.bind(MountEntry::new(None), "/").unwrap();
    assert!(image.drivers.opening.lock().is_empty());
}
