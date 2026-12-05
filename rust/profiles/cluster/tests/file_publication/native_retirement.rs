use super::*;
use kernel::abc::object_store::{StorageError, WriteResult};
use kernel::kernel::convenience::MountOptions;
use nexus_raft::blob_fetcher::BlobFetcher;
use nexus_raft::blob_fetcher_handler::KernelBlobFetcher;
use std::sync::{mpsc, Mutex};

struct PausedDisk {
    disk: PathLocalBackend,
    finished: mpsc::Sender<()>,
    resume: Mutex<Option<mpsc::Receiver<()>>>,
}

impl ObjectStore for PausedDisk {
    fn name(&self) -> &str {
        self.disk.name()
    }

    fn read_content(&self, name: &str, ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
        let bytes = self.disk.read_content(name, ctx)?;
        if let Some(resume) = self.resume.lock().unwrap().take() {
            self.finished.send(()).unwrap();
            resume.recv_timeout(DEADLINE).unwrap();
        }
        Ok(bytes)
    }

    fn write_content(
        &self,
        bytes: &[u8],
        name: &str,
        ctx: &OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        self.disk.write_content(bytes, name, ctx, offset)
    }
}

#[test]
fn native_read_crossing_activation_cannot_register_an_unimported_file() {
    let raft = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let manager = start(42, raft.path(), "127.0.0.1:0", None);
    let zone = manager.create_zone("library").unwrap();
    assert!(zone.wait_for_leader(DEADLINE));
    manager
        .mount_subtree("root", "/shared", "library", "/first", false)
        .unwrap();
    let (finished, waiting) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let host = mount_kernel(&manager, "127.0.0.1:0", None);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let parent = host
        .vfs_router_arc()
        .try_route("/shared", "root")
        .unwrap()
        .unwrap();
    let mount = "/shared/shelf";
    host.mount(
        mount,
        MountOptions::new(&ctx, "path-local")
            .with_zone("library")
            .with_metastore(parent.metastore.unwrap())
            .with_backend(Arc::new(PausedDisk {
                disk: PathLocalBackend::new(disk.path(), true).unwrap(),
                finished,
                resume: Mutex::new(Some(resume)),
            })),
    )
    .unwrap();
    let public = "/shared/shelf/ledger";
    let key = "/first/shelf/ledger";
    let physical = disk.path().join("ledger");
    let old = b"private physical file";
    std::fs::write(&physical, old).unwrap();
    let reader = KernelBlobFetcher::new(host.clone());
    let request_runtime = manager.runtime_handle().clone();
    let request = std::thread::spawn(move || request_runtime.block_on(reader.read(public)));
    waiting
        .recv_timeout(DEADLINE)
        .expect("peer reached native disk");
    let runtime = manager.runtime_handle();
    let node = zone.consensus_node();
    let metadata = || {
        runtime
            .block_on(node.read_linearizable(|sm| sm.get_metadata(key)))
            .unwrap()
            .unwrap()
    };
    assert!(metadata().is_none());
    assert!(host.unlink(mount, &ctx, false).unwrap().hit);
    select_empty_zone(&manager, "library");
    release.send(()).unwrap();
    assert_eq!(request.join().unwrap().unwrap(), old);
    assert!(metadata().is_none());
    assert!(host.try_stat(public, "root").unwrap().is_none());
    let reader = KernelBlobFetcher::new(host.clone());
    assert!(runtime.block_on(reader.read(public)).is_err());
    assert!(runtime
        .block_on(reader.read_in_zone("library", key))
        .is_err());
    let next = b"first published version";
    let receipt = host.write(public, &ctx, next, 0).unwrap();
    assert!(receipt.hit && receipt.is_new);
    assert_eq!(
        runtime
            .block_on(reader.read_in_zone("library", key))
            .unwrap(),
        next
    );
    assert_eq!(std::fs::read(physical).unwrap(), old);
    manager.shutdown();
}

#[test]
fn a_captured_publisher_keeps_its_volume_when_the_same_zone_changes_subtrees() {
    use kernel::meta_store::{FileMetadata, DT_REG};

    const TEST_DATA: &str = "NEXUS_TEST_VOLUME_REPLACEMENT_DATABASE";
    let Some(data) = std::env::var_os(TEST_DATA) else {
        let data = tempfile::tempdir().unwrap();
        let thread = std::thread::current();
        for phase in ["publish", "reopen"] {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", thread.name().unwrap(), "--nocapture"])
                .env(TEST_DATA, data.path())
                .env("NEXUS_TEST_VOLUME_REPLACEMENT_PHASE", phase)
                .status()
                .unwrap();
            assert!(
                child.success() && data.path().join(phase).is_file(),
                "{phase}"
            );
        }
        return;
    };
    let data = std::path::PathBuf::from(data);
    let addr = "127.0.0.1:0";
    let file = "/shelf/ledger";
    let next = b"body owned by the current volume";
    let delayed = b"late original revision";
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let check = |host: &Kernel| {
        for (path, bytes) in [(file, next.as_slice()), ("/old/ledger", delayed.as_slice())] {
            assert_eq!(
                host.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
                Some(bytes)
            );
            assert_eq!(
                host.try_stat(path, "root").unwrap().unwrap().size,
                bytes.len() as u64
            );
        }
    };
    if std::env::var("NEXUS_TEST_VOLUME_REPLACEMENT_PHASE").unwrap() == "publish" {
        let manager = start(58, &data, addr, None);
        assert!(manager
            .create_zone("library")
            .unwrap()
            .wait_for_leader(DEADLINE));
        select_empty_zone(&manager, "library");
        for mount in ["/shelf", "/old"] {
            manager
                .mount_subtree("root", mount, "library", "/volumes/a", false)
                .unwrap();
        }
        let host = mount_kernel(&manager, addr, None);
        assert!(
            host.write(file, &ctx, b"confirmed before remount", 0)
                .unwrap()
                .hit
        );
        let previous = host
            .vfs_router_arc()
            .try_route(file, "root")
            .unwrap()
            .unwrap()
            .file_publication
            .unwrap();
        manager.unmount("root", "/shelf").unwrap();
        manager
            .mount_subtree("root", "/shelf", "library", "/volumes/b", false)
            .unwrap();
        assert!(host.try_stat(file, "root").unwrap().is_none());
        let receipt = host.write(file, &ctx, next, 0).unwrap();
        assert!(receipt.hit && receipt.is_new);
        let attrs = FileMetadata {
            path: file.into(),
            entry_type: DT_REG,
            ..Default::default()
        };
        let published = previous.replace(attrs, delayed, 0).unwrap();
        assert_eq!(published.selected.size, delayed.len() as u64);
        check(&host);
        manager.shutdown();
        std::fs::write(data.join("publish"), b"two volumes read").unwrap();
        return;
    }
    let cold = start(58, &data, addr, None);
    for zone in ["root", "library"] {
        assert!(cold.get_zone(zone).unwrap().wait_for_leader(DEADLINE));
    }
    check(&mount_kernel(&cold, addr, None));
    cold.shutdown();
    std::fs::write(data.join("reopen"), b"two volumes reopened").unwrap();
}

#[test]
fn a_cross_zone_disk_attachment_preserves_the_selected_file_publisher() {
    let data = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let addr = "127.0.0.1:0";
    let manager = start(58, data.path(), addr, None);
    assert!(manager
        .create_zone("library")
        .unwrap()
        .wait_for_leader(DEADLINE));
    select_empty_zone(&manager, "library");
    manager
        .mount_subtree("root", "/desk", "library", "/books", false)
        .unwrap();
    manager.mount("root", "/all", "library", false).unwrap();
    let host = mount_kernel(&manager, addr, None);
    let backend = Arc::new(PathLocalBackend::new(disk.path(), true).unwrap());
    let ctx = OperationContext::new("owner", "root", true, None, true);
    std::fs::write(disk.path().join("unpublished"), b"disk only").unwrap();
    host.attach_backend("/desk", &ctx, "library", "path-local", backend)
        .unwrap();

    assert!(!host
        .readdir_paged("/desk", "root", true, 0, None)
        .items
        .iter()
        .any(|(path, _)| path.ends_with("/unpublished")));
    assert!(host
        .try_stat("/desk/unpublished", "root")
        .unwrap()
        .is_none());
    assert!(host
        .read_local_zone_content("library", "/books/unpublished")
        .is_err());
    assert!(
        host.write("/desk/published", &ctx, b"published in Raft", 0)
            .unwrap()
            .hit
    );
    assert_eq!(
        host.read_local_zone_content("library", "/books/published")
            .unwrap(),
        b"published in Raft"
    );
    assert_eq!(
        host.read("/all/books/published", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"published in Raft".as_slice())
    );
    assert!(!disk.path().join("published").exists());
    manager.shutdown();
}
