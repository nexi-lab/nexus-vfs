use super::*;
use kernel::abc::object_store::{StorageError, WriteResult};
use kernel::kernel::convenience::MountOptions;
use nexus_raft::blob_fetcher::BlobFetcher;
use nexus_raft::blob_fetcher_handler::KernelBlobFetcher;
use std::sync::{mpsc, Mutex};

#[path = "native_retirement/inflight_write.rs"]
mod inflight_write;

#[derive(Clone, Copy, PartialEq)]
enum DiskOperation {
    Read,
    Write,
}

struct PausedDisk {
    pause_after: DiskOperation,
    disk: PathLocalBackend,
    finished: mpsc::Sender<()>,
    resume: Mutex<Option<mpsc::Receiver<()>>>,
}

impl PausedDisk {
    fn pause(&self, completed: DiskOperation) {
        if self.pause_after == completed {
            if let Some(resume) = self.resume.lock().unwrap().take() {
                self.finished.send(()).unwrap();
                resume.recv_timeout(DEADLINE).unwrap();
            }
        }
    }
}

impl ObjectStore for PausedDisk {
    fn name(&self) -> &str {
        self.disk.name()
    }

    fn read_content(&self, name: &str, ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
        let bytes = self.disk.read_content(name, ctx)?;
        self.pause(DiskOperation::Read);
        Ok(bytes)
    }

    fn write_content(
        &self,
        bytes: &[u8],
        name: &str,
        ctx: &OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        let result = self.disk.write_content(bytes, name, ctx, offset)?;
        self.pause(DiskOperation::Write);
        Ok(result)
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
                pause_after: DiskOperation::Read,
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

#[derive(Clone, Copy)]
enum VolumePhase {
    Publish,
    Reopen,
}

fn with_volume_restart(exercise: impl FnOnce(&Path, VolumePhase)) {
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
    let phase = std::env::var("NEXUS_TEST_VOLUME_REPLACEMENT_PHASE").unwrap();
    exercise(
        &data,
        match phase.as_str() {
            "publish" => VolumePhase::Publish,
            "reopen" => VolumePhase::Reopen,
            _ => panic!("unexpected volume test phase {phase}"),
        },
    );
    std::fs::write(data.join(phase), b"verified").unwrap();
}

#[test]
fn a_captured_publisher_keeps_its_volume_when_the_same_zone_changes_subtrees() {
    with_volume_restart(check_subtree_replacement);
}

fn check_subtree_replacement(data: &Path, phase: VolumePhase) {
    use kernel::meta_store::{FileMetadata, DT_REG};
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
    if let VolumePhase::Publish = phase {
        let manager = start(58, data, addr, None);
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
        return;
    }
    let cold = start(58, data, addr, None);
    for zone in ["root", "library"] {
        assert!(cold.get_zone(zone).unwrap().wait_for_leader(DEADLINE));
    }
    check(&mount_kernel(&cold, addr, None));
    cold.shutdown();
}

#[test]
fn a_logical_mount_follows_a_recreated_zone_while_its_open_view_keeps_the_original() {
    with_volume_restart(|data, phase| {
        let address = "127.0.0.1:0";
        let zone = "library";
        let path = "/shared/book";
        let second = b"second volume";
        let manager = start(28, data, address, None);
        let parent = manager.get_zone("root").unwrap();
        assert!(parent.wait_for_leader(DEADLINE));
        let ctx = OperationContext::new("reader", "root", true, None, true);
        let declaration_file = data.join("original-declaration");
        let kernel = if let VolumePhase::Publish = phase {
            assert!(manager.create_zone(zone).unwrap().wait_for_leader(DEADLINE));
            select_empty_zone(&manager, zone);
            manager.mount("root", "/shared", zone, true).unwrap();
            let declaration = parent.get_metadata("/shared").unwrap().unwrap();
            std::fs::write(&declaration_file, &declaration).unwrap();
            let kernel = mount_kernel(&manager, address, None);
            assert!(kernel.write(path, &ctx, b"first volume", 0).unwrap().hit);
            let publisher = kernel
                .vfs_router_arc()
                .try_route(path, "root")
                .unwrap()
                .unwrap()
                .file_publication
                .unwrap();
            let original = publisher.read_view().unwrap().unwrap();
            let old_id = original
                .metadata(path)
                .unwrap()
                .unwrap()
                .content_id
                .unwrap();

            assert!(manager.remove_local_replica(zone, false).is_err());
            manager.remove_local_replica(zone, true).unwrap();
            assert!(manager.create_zone(zone).unwrap().wait_for_leader(DEADLINE));
            select_empty_zone(&manager, zone);
            assert!(kernel.try_stat(path, "root").unwrap().is_none());
            let written = kernel.write(path, &ctx, second, 0).unwrap();
            assert!(written.hit && written.is_new);
            assert!(publisher.unlink(path).is_err());
            assert_eq!(
                original
                    .content(path, &old_id, contracts::FileRange::WHOLE)
                    .unwrap(),
                b"first volume"
            );
            kernel
        } else {
            mount_kernel(&manager, address, None)
        };
        assert!(manager.get_zone(zone).unwrap().wait_for_leader(DEADLINE));
        assert_eq!(
            parent.get_metadata("/shared").unwrap().unwrap(),
            std::fs::read(declaration_file).unwrap()
        );
        assert_eq!(
            kernel.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(second.as_slice())
        );
        manager.shutdown();
    });
}

#[test]
fn a_cross_zone_disk_attachment_preserves_the_selected_file_publisher() {
    check_disk_attachment_to_published_volume("/desk");
}

#[test]
fn a_same_zone_disk_attachment_preserves_the_selected_file_publisher() {
    check_disk_attachment_to_published_volume("/all/books");
}

fn check_disk_attachment_to_published_volume(attachment: &str) {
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
    host.attach_backend(attachment, &ctx, "library", "path-local", backend)
        .unwrap();

    let written = host.write("/desk/unpublished", &ctx, b"zone version", 0);
    assert_eq!(
        std::fs::read(disk.path().join("unpublished")).unwrap(),
        b"disk only"
    );
    assert!(written.unwrap().hit);
    assert_eq!(
        host.read("/all/books/unpublished", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"zone version".as_slice())
    );
    std::fs::write(disk.path().join("private"), b"unpublished").unwrap();
    assert!(!host
        .readdir_paged("/desk", "root", true, 0, None)
        .items
        .iter()
        .any(|(path, _)| path.ends_with("/private")));
    assert!(host.try_stat("/desk/private", "root").unwrap().is_none());
    assert!(host
        .read_local_zone_content("library", "/books/private")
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
