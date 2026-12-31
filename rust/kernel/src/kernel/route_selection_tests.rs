//! A route selection that does not complete is the caller's error. It is not
//! "no mount covers this path", so the node-local default metastore is neither
//! consulted nor changed on its behalf.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;

use super::conditional_content::ConditionalContentError;
use super::*;
use crate::meta_store::{
    FileMetadata, MetaStore, MetaStoreError, MetadataVisibility, VisibilityError,
};
use crate::vfs_router::{
    AppliedMount, MountBinding, MountDeclarations, MountNamespace, MountedStorage, PathLocation,
    ZoneImage,
};
use crate::{Permission, PermissionProvider};

const ROOT: &str = contracts::ROOT_ZONE_ID;
const BEHIND: MetadataVisibility = MetadataVisibility::ReplicaBehind {
    required: 8,
    applied: 7,
};
/// A mailbox below the mount whose zone is behind.
const INBOX: &str = "/agents/inbox";
/// The same kind of path where no mount is declared.
const LOCAL: &str = "/notes/inbox";

/// Root declares `/agents` as a mount of zone `library`, and this node's
/// replica of that zone is behind. Selecting a route at or below `/agents`
/// ends with the receipt; every other path selects as on a single node.
fn declare_mount_of_a_replica_that_is_behind(kernel: &Kernel) {
    declare_mount_of_a_zone_that_refuses(kernel, |zone| {
        MetaStoreError::Visibility(VisibilityError {
            reason: BEHIND,
            message: format!("zone {zone} is catching up"),
        })
    });
}

/// Root declares `/agents` as a mount of zone `library`, and opening that
/// zone on this node ends with `refusal`.
fn declare_mount_of_a_zone_that_refuses(kernel: &Kernel, refusal: fn(&str) -> MetaStoreError) {
    declare_mount_of_a_zone(kernel, move |zone| Err(refusal(zone)));
}

/// Root declares `/agents` as a mount of zone `library`, and `open` says what
/// this node holds of that zone.
fn declare_mount_of_a_zone(
    kernel: &Kernel,
    open: impl Fn(&str) -> Result<ZoneImage, MetaStoreError> + Send + Sync + 'static,
) {
    let root = Arc::new(MountDeclarations::default());
    root.replace(BTreeMap::from([(
        "/agents".to_owned(),
        AppliedMount::from_row("library".into(), "/agents".into()),
    )]));
    let namespace = MountNamespace::new(
        Default::default(),
        Box::new(move |zone, _| {
            if zone == ROOT {
                return Ok(ZoneImage::Ready(root.clone()));
            }
            open(zone)
        }),
    );
    assert!(kernel
        .vfs_router
        .mount_namespace
        .set(Arc::new(namespace))
        .is_ok());
}

/// The mounted zone is open on this node and keeps its rows in the returned
/// store, which is neither the default metastore nor an entry of the mount
/// table.
fn mounted_in_its_own_store() -> (Kernel, Arc<LocalMetaStore>) {
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    (mounted_in(store.clone()), store)
}

/// The mounted zone is open on this node and keeps its rows in `rows`.
fn mounted_in(rows: Arc<dyn MetaStore>) -> Kernel {
    let kernel = Kernel::new();
    let image = Arc::new(MountDeclarations::for_store(
        Default::default(),
        None,
        Box::new(move |_, _| {
            Ok(MountedStorage {
                metadata: rows.clone(),
                publisher: None,
            })
        }),
    ));
    image.replace(BTreeMap::new());
    declare_mount_of_a_zone(&kernel, move |_| Ok(ZoneImage::Ready(image.clone())));
    kernel
}

/// The mounted zone's store, with a count of the rows put and a row read
/// that can be left unanswered.
struct Watched {
    rows: LocalMetaStore,
    puts: AtomicUsize,
    reads_fail: AtomicBool,
}

impl Watched {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            rows: LocalMetaStore::in_memory().unwrap(),
            puts: AtomicUsize::new(0),
            reads_fail: AtomicBool::new(false),
        })
    }

    fn puts(&self) -> usize {
        self.puts.load(Ordering::SeqCst)
    }
}

impl MetaStore for Watched {
    fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
        if self.reads_fail.load(Ordering::SeqCst) {
            return Err(MetaStoreError::Unavailable(
                "the row read was not answered".into(),
            ));
        }
        self.rows.get(path)
    }

    fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.rows.put(path, metadata)
    }

    fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.rows.delete(path)
    }

    fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
        self.rows.list(prefix)
    }

    fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.rows.exists(path)
    }
}

/// Another member serves the mounted zone's volume.
fn served_by_another_member() -> Kernel {
    let kernel = Kernel::new();
    declare_mount_of_a_zone(&kernel, |_| {
        Ok(ZoneImage::Remote(MountBinding {
            parent_id: [1; 16],
            generation: 1,
            target_id: [2; 16],
        }))
    });
    kernel
}

/// The operation stopped at the selection and kept its receipt.
#[track_caller]
fn refused<T>(result: Result<T, KernelError>) -> String {
    match result {
        Err(KernelError::MetadataVisibility(receipt)) => {
            assert_eq!(receipt.reason, BEHIND);
            receipt.message
        }
        Err(error) => panic!("expected the selection's visibility receipt, got {error:?}"),
        Ok(_) => panic!("the operation continued after a failed route selection"),
    }
}

fn behind() -> Kernel {
    let kernel = Kernel::new();
    declare_mount_of_a_replica_that_is_behind(&kernel);
    kernel
}

/// With no default metastore wired, an operation that falls back to it fails
/// with "no metastore wired". The receipt from this kernel therefore shows
/// that the operation stopped at the selection.
fn behind_without_default_store() -> Kernel {
    let kernel = behind();
    kernel.release_metastores();
    kernel
}

fn default_store(kernel: &Kernel) -> Arc<LocalMetaStore> {
    kernel.metastore.read().clone().expect("boot metastore")
}

fn default_row(kernel: &Kernel, path: &str) -> Option<FileMetadata> {
    default_store(kernel).get(path).unwrap()
}

fn stream_row(kernel: &Kernel, path: &str) -> FileMetadata {
    kernel.build_metadata(path, ROOT, DT_STREAM, 4096, None, 0, 1, None, None, None)
}

fn caller() -> OperationContext {
    OperationContext::new("alice", ROOT, false, None, false)
}

/// A node-local stream with one message and its inode in the default
/// metastore, at a spelling that the applied declarations then give to the
/// mounted zone.
fn behind_with_a_local_stream() -> Kernel {
    let kernel = Kernel::new();
    kernel.create_stream(INBOX, 4096).unwrap();
    let first = kernel
        .stream_manager
        .write_frame(INBOX, b"old", None, |_| Err("expected memory"));
    assert_eq!(first.unwrap().offset, 0);
    declare_mount_of_a_replica_that_is_behind(&kernel);
    kernel
}

#[test]
fn the_fixture_fails_selection_only_below_the_declared_mount() {
    let kernel = behind();
    for path in ["/agents", INBOX] {
        assert!(matches!(
            kernel.vfs_router.try_route(path, ROOT),
            Err(MetaStoreError::Visibility(error)) if error.reason == BEHIND
        ));
    }
    assert!(kernel.vfs_router.try_route(LOCAL, ROOT).unwrap().is_none());
}

#[test]
fn creating_a_stream_reports_the_receipt_and_creates_nothing() {
    let kernel = behind();
    refused(kernel.create_stream(INBOX, 4096));
    refused(kernel.setattr_stream(INBOX, 4096, "memory", &caller()));
    assert!(!kernel.stream_manager.has(INBOX));
    assert!(default_row(&kernel, INBOX).is_none());

    let kernel = behind_without_default_store();
    refused(kernel.create_stream(INBOX, 4096));
    refused(kernel.setattr_stream(INBOX, 4096, "memory", &caller()));
    assert!(!kernel.stream_manager.has(INBOX));
}

#[test]
fn opening_a_stream_does_not_answer_from_a_default_store_inode() {
    let kernel = behind();
    default_store(&kernel)
        .put(INBOX, stream_row(&kernel, INBOX))
        .unwrap();
    refused(kernel.setattr_stream(INBOX, 4096, "memory", &caller()));
    assert!(!kernel.stream_manager.has(INBOX));
}

/// A pipe or stream exists with its inode. One whose inode is refused is not
/// left registered, so the creation can be asked again.
#[test]
fn a_refused_inode_leaves_no_pipe_or_stream_registered() {
    let kernel = Kernel::new();
    kernel.release_metastores();
    for _ in 0..2 {
        match kernel.create_pipe(LOCAL, 64) {
            Err(KernelError::IOError(message)) => assert!(message.contains("metastore wired")),
            other => panic!("expected the refused inode, got {other:?}"),
        }
        assert!(!kernel.has_pipe(LOCAL));
        match kernel.setattr_pipe(LOCAL, 64, "memory", None, None, ROOT) {
            Err(KernelError::IOError(message)) => assert!(message.contains("metastore wired")),
            other => panic!("expected the refused inode, got {other:?}"),
        }
        assert!(!kernel.has_pipe(LOCAL));
        match kernel.create_stream(LOCAL, 4096) {
            Err(KernelError::IOError(message)) => assert!(message.contains("metastore wired")),
            other => panic!("expected the refused inode, got {other:?}"),
        }
        assert!(!kernel.stream_manager.has(LOCAL));
        match kernel.setattr_stream(LOCAL, 4096, "memory", &caller()) {
            Err(KernelError::IOError(message)) => assert!(message.contains("metastore wired")),
            other => panic!("expected the refused inode, got {other:?}"),
        }
        assert!(!kernel.stream_manager.has(LOCAL));
    }
}

/// The inode goes first, so a pipe whose inode cannot be deleted is still the
/// pipe it was.
#[test]
fn a_refused_destroy_leaves_the_pipe_registered() {
    let kernel = Kernel::new();
    kernel.create_pipe(LOCAL, 64).unwrap();
    kernel.release_metastores();
    assert!(kernel.destroy_pipe(LOCAL).is_err());
    assert!(kernel.has_pipe(LOCAL));
}

/// A pipe's buffer lives in this process and its inode outlives it.
#[test]
fn destroying_a_pipe_that_kept_only_its_inode_removes_the_inode() {
    let kernel = Kernel::new();
    kernel.create_pipe(LOCAL, 64).unwrap();
    kernel.pipe_manager.destroy(LOCAL).unwrap();
    kernel.destroy_pipe(LOCAL).unwrap();
    assert!(default_row(&kernel, LOCAL).is_none());
    assert!(matches!(
        kernel.destroy_pipe(LOCAL),
        Err(KernelError::PipeNotFound(_))
    ));

    // The same through the syscall, which deletes in the store it read from.
    let (kernel, mounted) = mounted_in_its_own_store();
    let pipe = "/agents/pipe";
    kernel.create_pipe(pipe, 64).unwrap();
    kernel.pipe_manager.destroy(pipe).unwrap();
    let request = UnlinkRequest {
        path: pipe.to_owned(),
        recursive: false,
    };
    let unlinked = kernel.sys_unlink(&[request], &caller()).pop().unwrap();
    let unlinked = unlinked.unwrap();
    assert!(unlinked.hit);
    assert_eq!(unlinked.entry_type, DT_PIPE);
    assert!(mounted.get(pipe).unwrap().is_none());
}

/// The inode is the pipe and its buffer lives in this process. A pipe found
/// without a buffer gets one, and its inode is not written again.
#[test]
fn reopening_a_pipe_gives_it_a_buffer_and_leaves_its_inode() {
    let store = Watched::new();
    let kernel = mounted_in(store.clone());
    let pipe = "/agents/pipe";
    let open = || kernel.setattr_pipe(pipe, 64, "memory", None, None, ROOT);
    assert!(open().unwrap().created);
    assert_eq!(store.puts(), 1);

    kernel.pipe_manager.destroy(pipe).unwrap();
    assert!(!open().unwrap().created);
    assert!(kernel.has_pipe(pipe));
    assert_eq!(store.puts(), 1);
}

/// A link is created through one selection, and a lookup that was not
/// answered is not "no link here": read that way, the call would point an
/// existing link somewhere else.
#[test]
fn a_link_is_not_created_over_a_lookup_that_failed() {
    let store = Watched::new();
    let kernel = mounted_in(store.clone());
    let link = "/agents/link";
    assert!(
        kernel
            .setattr_create_link(link, &caller(), "/agents/first")
            .unwrap()
            .created
    );
    assert_eq!(store.puts(), 1);
    assert!(default_row(&kernel, link).is_none());

    store.reads_fail.store(true, Ordering::SeqCst);
    match kernel.setattr_create_link(link, &caller(), "/agents/second") {
        Err(KernelError::WouldBlock(message)) => {
            assert!(
                message.contains("the row read was not answered"),
                "{message}"
            );
        }
        Err(other) => panic!("expected the failed lookup, got {other:?}"),
        Ok(_) => panic!("the link was created over a failed lookup"),
    }
    assert_eq!(store.puts(), 1);
    assert_eq!(
        store.rows.get(link).unwrap().unwrap().link_target,
        Some("/agents/first".to_owned())
    );
}

/// A creation that is taken back hands its shared memory to nobody, so it
/// gives the file back.
#[cfg(unix)]
#[test]
fn a_taken_back_shared_memory_pipe_leaves_nothing_registered_and_no_file() {
    let (backend, file, data, space) =
        crate::shm_pipe::SharedMemoryPipeBackend::create_native(64).unwrap();
    drop(backend);
    Kernel::release_shared_memory(&file, &[data, space]);
    assert!(!std::path::Path::new(&file).exists());

    let kernel = Kernel::new();
    kernel.release_metastores();
    assert!(kernel
        .setattr_pipe(LOCAL, 64, "shared_memory", None, None, ROOT)
        .is_err());
    assert!(!kernel.has_pipe(LOCAL));
}

/// The selection names the store. A row below a mount is kept in the store of
/// the route that was selected, whatever the mount table or the default
/// metastore hold under the same spelling.
#[test]
fn rows_below_a_mount_are_kept_in_the_store_of_the_selected_route() {
    let (kernel, mounted) = mounted_in_its_own_store();
    let row = |path: &str| mounted.get(path).unwrap();

    let fresh = "/agents/fresh";
    kernel.setattr_create_dir(fresh, &caller()).unwrap();
    assert_eq!(row(fresh).unwrap().entry_type, DT_DIR);
    assert_eq!(
        kernel.metastore_get(fresh).unwrap().unwrap().entry_type,
        DT_DIR
    );
    kernel
        .metastore_set_file_metadata(fresh, "owner", "alice".into())
        .unwrap();
    assert_eq!(
        kernel.metastore_get_file_metadata(fresh, "owner").unwrap(),
        Some("alice".into())
    );
    // One request may name paths below different mounts.
    default_store(&kernel)
        .put(LOCAL, stream_row(&kernel, LOCAL))
        .unwrap();
    kernel
        .metastore_set_file_metadata(LOCAL, "owner", "bob".into())
        .unwrap();
    assert_eq!(
        kernel
            .metastore_get_file_metadata_bulk(&[fresh.into(), LOCAL.into()], "owner")
            .unwrap(),
        [
            (fresh.to_owned(), Some("alice".to_owned())),
            (LOCAL.to_owned(), Some("bob".to_owned())),
        ]
    );

    kernel.create_pipe("/agents/pipe", 64).unwrap();
    assert_eq!(row("/agents/pipe").unwrap().entry_type, DT_PIPE);
    kernel.destroy_pipe("/agents/pipe").unwrap();
    assert!(row("/agents/pipe").is_none());

    assert!(
        kernel
            .setattr_create_dir("/agents/dir", &caller())
            .unwrap()
            .created
    );
    assert_eq!(row("/agents/dir").unwrap().entry_type, DT_DIR);
    assert!(
        !kernel
            .setattr_create_dir("/agents/dir", &caller())
            .unwrap()
            .created
    );

    kernel.create_stream(INBOX, 4096).unwrap();
    assert_eq!(row(INBOX).unwrap().entry_type, DT_STREAM);
    kernel.destroy_stream(INBOX).unwrap();
    assert!(row(INBOX).is_none());

    for path in [fresh, "/agents/pipe", "/agents/dir", INBOX] {
        assert!(default_row(&kernel, path).is_none(), "{path}");
    }
}

#[test]
fn destroying_a_stream_reports_the_receipt_and_deletes_nothing() {
    let kernel = behind_with_a_local_stream();
    refused(kernel.destroy_stream_in_zone(INBOX, ROOT));
    refused(kernel.destroy_stream(INBOX));
    assert_eq!(default_row(&kernel, INBOX).unwrap().entry_type, DT_STREAM);
    assert!(kernel.stream_manager.has(INBOX));

    let kernel = behind_without_default_store();
    refused(kernel.destroy_stream_in_zone(INBOX, ROOT));
}

#[test]
fn stream_io_does_not_reach_a_node_local_stream_of_the_same_spelling() {
    let kernel = behind_with_a_local_stream();
    let tail = kernel.stream_manager.tail(INBOX).unwrap();

    refused(kernel.stream_write_nowait(INBOX, b"new", &caller()));
    assert_eq!(kernel.stream_manager.tail(INBOX), Some(tail));

    refused(kernel.stream_read_at(INBOX, 0));
    refused(kernel.stream_read_batch(INBOX, 0, 8));
    refused(kernel.stream_collect_all(INBOX));
    refused(kernel.stream_tail(INBOX));

    refused(kernel.close_stream(INBOX));
    let sink = Arc::new(kernel).stream_sink(caller());
    assert!(sink.close(INBOX).unwrap_err().contains("catching up"));
    assert!(sink.append(INBOX, b"new").is_err());
}

/// `WouldBlock` from the gated stream read is a wait that ended with no frame:
/// the transport answers it as an idle stream and the reader polls again at
/// once. A stream whose route was not selected is not idle.
#[test]
fn a_stream_read_does_not_report_an_unselected_route_as_an_expired_wait() {
    let kernel = Kernel::new();
    declare_mount_of_a_zone_that_refuses(&kernel, |zone| {
        MetaStoreError::Unavailable(format!("zone {zone} is opening"))
    });
    assert!(matches!(
        kernel.vfs_router.try_route(INBOX, ROOT),
        Err(MetaStoreError::Unavailable(_))
    ));
    for timeout_ms in [0, 50] {
        match kernel.sys_stream_read_at(INBOX, 0, timeout_ms, &caller()) {
            Err(KernelError::IOError(message)) => {
                assert!(message.contains("is opening"), "{message}");
            }
            other => panic!("expected the selection's failure, got {other:?}"),
        }
    }

    refused(behind().sys_stream_read_at(INBOX, 0, 50, &caller()));
}

#[test]
fn a_failed_close_leaves_the_node_local_stream_open() {
    let kernel = behind_with_a_local_stream();
    refused(kernel.close_stream(INBOX));
    kernel
        .stream_manager
        .write_frame(INBOX, b"still open", None, |_| Err("expected memory"))
        .unwrap();
}

#[test]
fn metastore_proxies_report_the_receipt_and_leave_the_default_store_alone() {
    let kernel = behind();
    default_store(&kernel)
        .put(INBOX, stream_row(&kernel, INBOX))
        .unwrap();
    let seeded = default_row(&kernel, INBOX);
    assert!(seeded.is_some());

    refused(kernel.metastore_get(INBOX));
    refused(kernel.metastore_set_file_metadata(INBOX, "owner", "alice".into()));
    refused(kernel.metastore_get_file_metadata(INBOX, "owner"));
    refused(kernel.metastore_get_file_metadata_bulk(&[LOCAL.into(), INBOX.into()], "owner"));
    refused(kernel.destroy_pipe(INBOX));
    assert_eq!(default_row(&kernel, INBOX), seeded);
    assert_eq!(
        default_store(&kernel)
            .get_file_metadata(INBOX, "owner")
            .unwrap(),
        None
    );

    refused(kernel.create_pipe("/agents/pipe", 64));
    refused(kernel.setattr_create_dir("/agents/dir", &caller()));
    for path in ["/agents/pipe", "/agents/dir"] {
        assert!(default_row(&kernel, path).is_none(), "{path}");
    }

    let kernel = behind_without_default_store();
    refused(kernel.metastore_get(INBOX));
    refused(kernel.destroy_pipe(INBOX));
    refused(kernel.setattr_create_dir("/agents/dir", &caller()));
}

#[test]
fn directory_link_lookup_preserves_the_ancestor_visibility_receipt() {
    let kernel = behind_without_default_store();
    let message = refused(kernel.directory_link_target("/agents/shelf/edition", ROOT));
    assert!(message.contains("route ancestor /agents:"), "{message}");
}

#[test]
fn the_permission_provider_is_not_asked_about_an_unselected_route() {
    struct Counting(Arc<AtomicUsize>);
    impl PermissionProvider for Counting {
        fn check(
            &self,
            _path: &str,
            _route: Option<&crate::vfs_router::RouteResult>,
            _permission: Permission,
            _ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let kernel = behind();
    let asked = Arc::new(AtomicUsize::new(0));
    kernel.set_permission_provider(Arc::new(
        Box::new(Counting(asked.clone())) as Box<dyn PermissionProvider>
    ));
    for permission in [Permission::Read, Permission::Write] {
        refused(kernel.check_permission(INBOX, permission, &caller()));
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    kernel
        .check_permission(LOCAL, Permission::Read, &caller())
        .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A mount that another member serves has an owner the parent's mount row
/// names. A read of the mount point is decided by that zone's policy, so a
/// listing of the parent can name the mount. Below the mount point the owner
/// is the mounted zone's to name, and every other operation needs the route
/// this node does not hold: there the selection's outcome is the answer.
#[test]
fn a_read_of_a_mount_point_another_member_serves_is_decided_by_its_owning_zone() {
    #[derive(Default)]
    struct Published {
        routed: AtomicUsize,
        owners: parking_lot::Mutex<Vec<String>>,
    }
    struct Policy(Arc<Published>, bool);
    impl PermissionProvider for Policy {
        fn check(
            &self,
            _path: &str,
            _route: Option<&crate::vfs_router::RouteResult>,
            _permission: Permission,
            _ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            self.0.routed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn check_published_read(
            &self,
            path: &str,
            owner_zone: &str,
            _ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            self.0.owners.lock().push(owner_zone.to_owned());
            if self.1 {
                Ok(())
            } else {
                Err(KernelError::PermissionDenied(path.to_owned()))
            }
        }
    }

    let kernel = served_by_another_member();
    let mount_point = "/agents";
    for (path, owner) in [(mount_point, Some("library")), (INBOX, None)] {
        assert!(matches!(
            kernel.vfs_router.locate_path(path, ROOT),
            Ok(PathLocation::Remote(mount))
                if mount.target_zone == "library" && mount.owner_at_mount_point() == owner
        ));
    }
    let asked = Arc::new(Published::default());
    for allows in [true, false] {
        kernel.set_permission_provider(Arc::new(
            Box::new(Policy(asked.clone(), allows)) as Box<dyn PermissionProvider>
        ));
        let read = kernel.check_metadata_permission(mount_point, Permission::Read, &caller());
        if allows {
            read.unwrap();
        } else {
            assert!(matches!(read, Err(KernelError::PermissionDenied(_))));
        }
        for (path, permission) in [
            (mount_point, Permission::Write),
            (INBOX, Permission::Read),
            (INBOX, Permission::Write),
        ] {
            match kernel.check_permission(path, permission, &caller()) {
                Err(KernelError::WouldBlock(message)) => {
                    assert!(
                        message.contains("selects remote volume 'library'"),
                        "{message}"
                    );
                }
                other => panic!("expected the selection's outcome, got {other:?}"),
            }
        }
    }
    assert_eq!(*asked.owners.lock(), ["library", "library"]);
    assert_eq!(asked.routed.load(Ordering::SeqCst), 0);
}

#[test]
fn a_peer_content_read_is_refused_instead_of_passed_to_another_source() {
    let kernel = behind();
    let error = kernel
        .read_local_path_content(INBOX, &caller())
        .unwrap_err();
    assert!(error.contains("catching up"), "{error}");
    assert_eq!(
        kernel.read_local_path_content(LOCAL, &caller()).unwrap(),
        None
    );
}

#[test]
fn file_operations_report_the_receipt_instead_of_a_missing_path() {
    let kernel = behind();
    let ctx = caller();
    refused(kernel.mkdir("/agents/dir", &ctx, false, false));
    refused(kernel.rmdir("/agents/dir", &ctx, false));
    refused(kernel.set_file_mode("/agents/file", &ctx, 0o644));
    refused(kernel.sys_copy("/agents/file", "/notes/copy", &ctx));
    // The mount point has no ancestor to resolve, so this is the content route.
    match kernel.read_versioned_content("/agents", &ctx) {
        Err(ConditionalContentError::Failed(error)) => {
            refused::<()>(Err(error));
        }
        other => panic!("expected the receipt, got {other:?}"),
    }
}

#[test]
fn answers_without_an_error_channel_do_not_name_another_store() {
    let kernel = behind_with_a_local_stream();
    // The inode and the registered stream of the same spelling are node-local.
    assert!(default_row(&kernel, INBOX).is_some());
    assert!(kernel.stream_manager.has(INBOX));

    assert!(!kernel.has_stream(INBOX));
    assert!(!kernel.access(INBOX, ROOT));
    assert_eq!(kernel.lookup_content_id(INBOX, ROOT), None);
    assert_eq!(kernel.stream_parked_readers(INBOX, ROOT), 0);
    // Only a completed selection can say that no mount covers a path.
    assert!(kernel.is_mounted(INBOX, ROOT));
    assert!(!kernel.is_mounted(LOCAL, ROOT));
}

#[test]
fn a_path_no_mount_covers_keeps_using_the_default_store() {
    let kernel = behind();
    kernel.create_stream(LOCAL, 4096).unwrap();
    assert!(kernel.has_stream(LOCAL));
    assert_eq!(default_row(&kernel, LOCAL).unwrap().entry_type, DT_STREAM);
    assert_eq!(
        kernel.metastore_get(LOCAL).unwrap().unwrap().entry_type,
        DT_STREAM
    );
    kernel
        .stream_write_nowait(LOCAL, b"hello", &caller())
        .unwrap();
    assert_eq!(kernel.stream_collect_all(LOCAL).unwrap(), b"hello");
    kernel.destroy_stream(LOCAL).unwrap();
    assert!(default_row(&kernel, LOCAL).is_none());
    assert!(!kernel.has_stream(LOCAL));
}
