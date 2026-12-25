//! A route selection that does not complete is the caller's error. It is not
//! "no mount covers this path", so the node-local default metastore is neither
//! consulted nor changed on its behalf.

use std::collections::BTreeMap;

use super::conditional_content::ConditionalContentError;
use super::*;
use crate::meta_store::{FileMetadata, MetaStoreError, MetadataVisibility, VisibilityError};
use crate::vfs_router::{AppliedMount, MountDeclarations, MountNamespace, ZoneImage};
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
            Err(refusal(zone))
        }),
    );
    assert!(kernel
        .vfs_router
        .mount_namespace
        .set(Arc::new(namespace))
        .is_ok());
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
    kernel.stream_manager.write_nowait(INBOX, b"old").unwrap();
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
    refused(kernel.setattr_stream(INBOX, 4096, "memory", ROOT));
    assert!(!kernel.stream_manager.has(INBOX));
    assert!(default_row(&kernel, INBOX).is_none());

    let kernel = behind_without_default_store();
    refused(kernel.create_stream(INBOX, 4096));
    refused(kernel.setattr_stream(INBOX, 4096, "memory", ROOT));
    assert!(!kernel.stream_manager.has(INBOX));
}

#[test]
fn opening_a_stream_does_not_answer_from_a_default_store_inode() {
    let kernel = behind();
    default_store(&kernel)
        .put(INBOX, stream_row(&kernel, INBOX))
        .unwrap();
    refused(kernel.setattr_stream(INBOX, 4096, "memory", ROOT));
    assert!(!kernel.stream_manager.has(INBOX));
}

#[test]
fn writing_a_stream_inode_reports_the_receipt_and_writes_nothing() {
    let kernel = behind();
    refused(kernel.write_stream_inode_at(INBOX, ROOT, 4096));
    assert!(default_row(&kernel, INBOX).is_none());

    let kernel = behind_without_default_store();
    refused(kernel.write_stream_inode_at(INBOX, ROOT, 4096));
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
        .write_nowait(INBOX, b"still open")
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
    refused(kernel.metastore_delete(INBOX));
    refused(kernel.metastore_set_file_metadata(INBOX, "owner", "alice".into()));
    refused(kernel.metastore_get_file_metadata(INBOX, "owner"));
    assert_eq!(default_row(&kernel, INBOX), seeded);
    assert_eq!(
        default_store(&kernel)
            .get_file_metadata(INBOX, "owner")
            .unwrap(),
        None
    );

    let fresh = "/agents/fresh";
    refused(kernel.metastore_put(fresh, stream_row(&kernel, fresh)));
    refused(kernel.create_pipe("/agents/pipe", 64));
    refused(kernel.setattr_create_dir("/agents/dir", ROOT));
    for path in [fresh, "/agents/pipe", "/agents/dir"] {
        assert!(default_row(&kernel, path).is_none(), "{path}");
    }

    let kernel = behind_without_default_store();
    refused(kernel.metastore_get(INBOX));
    refused(kernel.metastore_delete(INBOX));
    refused(kernel.metastore_put(INBOX, stream_row(&kernel, INBOX)));
    refused(kernel.setattr_create_dir("/agents/dir", ROOT));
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
