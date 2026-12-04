use super::*;
use crate::blob_fetcher::BlobFetcher;
use crate::blob_fetcher_handler::KernelBlobFetcher;
use kernel::abc::object_store::{StorageError, WriteResult};
use kernel::kernel::convenience::MountOptions;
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
