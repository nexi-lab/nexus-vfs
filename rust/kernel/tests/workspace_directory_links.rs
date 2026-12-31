//! Managed workspace aliases must address their descendants, with the
//! original and target permission checks intact. Real kernel/backend calls.

use std::sync::Arc;

use kernel::kernel::conditional_content::ConditionalContentError::Failed;
use kernel::kernel::convenience::KernelConvenience;
use kernel::kernel::syscall::KernelSyscall;
use kernel::kernel::{Kernel, KernelError, OperationContext};
use kernel::{Permission, PermissionProvider};

mod common;

fn link(kernel: &Kernel, ctx: &OperationContext, path: &str, target: &str) {
    KernelSyscall::sys_setattr(
        kernel,
        path,
        ctx,
        6,
        "",
        None,
        None,
        None,
        "memory",
        "root",
        false,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(target),
        None,
        None,
    )
    .expect("register workspace link");
}

fn boot() -> (Kernel, OperationContext) {
    let kernel = Kernel::new();
    common::mount_mem_root(&kernel);
    let ctx = OperationContext::new("alice", "root", false, Some("alice"), false);
    link(
        &kernel,
        &ctx,
        "/proc/p1/workspace/repo",
        "/agents/alice/workspaces/s1",
    );
    (kernel, ctx)
}

#[test]
fn a_new_relative_file_round_trips_through_a_workspace_directory_link() {
    let (kernel, ctx) = boot();
    let alias = "/proc/p1/workspace/repo/nested/proof.txt";
    let target = "/agents/alice/workspaces/s1/nested/proof.txt";
    let written = KernelSyscall::sys_write(&kernel, alias, &ctx, b"actual bytes", 0).unwrap();
    assert!(written.hit);
    for path in [alias, target] {
        let read = KernelSyscall::sys_read(&kernel, path, &ctx, 0, 0).unwrap();
        assert_eq!(read.data.as_deref(), Some(b"actual bytes".as_slice()));
    }
    assert!(KernelSyscall::sys_stat(&kernel, target, "root").is_some());
    assert_eq!(
        KernelSyscall::sys_stat(&kernel, "/proc/p1/workspace/repo", "root")
            .unwrap()
            .entry_type,
        6
    );
}

struct DenyPath(&'static str);

impl PermissionProvider for DenyPath {
    fn check(
        &self,
        path: &str,
        _route: Option<&kernel::vfs_router::RouteResult>,
        _permission: Permission,
        _ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        if path.starts_with(self.0) {
            Err(KernelError::PermissionDenied(path.to_string()))
        } else {
            Ok(())
        }
    }
}

#[test]
fn both_the_workspace_alias_and_the_target_must_be_authorized() {
    for denied in ["/proc/p1/workspace", "/agents/alice/workspaces"] {
        let (kernel, ctx) = boot();
        KernelSyscall::sys_write(
            &kernel,
            "/agents/alice/workspaces/s1/proof",
            &ctx,
            b"private",
            0,
        )
        .unwrap();
        kernel.set_permission_provider(Arc::new(Box::new(DenyPath(denied))));
        let alias = "/proc/p1/workspace/repo/proof";
        assert!(matches!(
            KernelSyscall::sys_read(&kernel, alias, &ctx, 0, 0),
            Err(KernelError::PermissionDenied(_))
        ));
        assert!(matches!(
            KernelSyscall::sys_write(&kernel, alias, &ctx, b"overwrite", 0),
            Err(KernelError::PermissionDenied(_))
        ));
        assert!(matches!(
            kernel.inspect_target(alias, Permission::Read, &ctx),
            Err(KernelError::PermissionDenied(_))
        ));
    }
}

#[test]
fn directory_aliases_do_not_allow_an_extra_link_hop_or_parent_escape() {
    let (kernel, ctx) = boot();
    link(
        &kernel,
        &ctx,
        "/agents/alice/workspaces/s1/again",
        "/secrets",
    );
    link(&kernel, &ctx, "/escape", "/agents/../secrets");
    for path in ["/proc/p1/workspace/repo/again/key", "/escape/key"] {
        assert!(KernelSyscall::sys_write(&kernel, path, &ctx, b"no", 0).is_err());
        assert!(KernelSyscall::sys_read(&kernel, path, &ctx, 0, 0).is_err());
        assert!(kernel.inspect_target(path, Permission::Read, &ctx).is_err());
    }
}

#[test]
fn a_root_proc_alias_preserves_the_non_root_sessions_zone() {
    let kernel = Kernel::new();
    kernel.vfs_router_arc().add_mount(
        "/agents",
        "edge",
        Some(Arc::new(common::MemBackend::default())),
        false,
    );
    let ctx = OperationContext::new("alice", "edge", false, Some("alice"), false);
    link(
        &kernel,
        &ctx,
        "/proc/p1/workspace/repo",
        "/agents/alice/workspaces/s1",
    );
    let alias = "/proc/p1/workspace/repo/proof.txt";
    let target = "/agents/alice/workspaces/s1/proof.txt";
    assert!(
        KernelSyscall::sys_write(&kernel, alias, &ctx, b"edge bytes", 0)
            .unwrap()
            .hit
    );
    assert_eq!(
        KernelSyscall::sys_read(&kernel, alias, &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"edge bytes".as_slice())
    );
    assert_eq!(
        KernelSyscall::sys_stat(&kernel, target, "edge")
            .unwrap()
            .zone_id
            .as_deref(),
        Some("edge")
    );
    assert_eq!(
        kernel
            .inspect_target(alias, Permission::Read, &ctx)
            .unwrap()
            .path,
        target
    );
}

#[test]
fn target_metadata_follows_leaf_and_directory_links_without_reading_a_frame() {
    let (kernel, ctx) = boot();
    let target = "/agents/alice/workspaces/s1/transcript";
    kernel.create_stream(target, 4096).unwrap();
    KernelSyscall::sys_write(&kernel, target, &ctx, b"first frame", 0).unwrap();
    link(&kernel, &ctx, "/transcript-alias", target);
    for path in ["/transcript-alias", "/proc/p1/workspace/repo/transcript"] {
        let metadata = kernel.inspect_target(path, Permission::Read, &ctx).unwrap();
        assert_eq!(metadata.entry_type, Some(kernel::meta_store::DT_STREAM));
        assert_eq!(metadata.path, target);
        let first = KernelSyscall::sys_read(&kernel, path, &ctx, 0, 0).unwrap();
        assert_eq!(first.data.as_deref(), Some(b"first frame".as_slice()));
    }
    assert_eq!(
        kernel
            .sys_stat("/transcript-alias", "root")
            .unwrap()
            .entry_type,
        6
    );
    let missing = kernel
        .inspect_target("/proc/p1/workspace/repo/missing", Permission::Write, &ctx)
        .unwrap();
    assert_eq!(missing.path, "/agents/alice/workspaces/s1/missing");
    assert_eq!(missing.entry_type, None);
}

struct WriteOnly;

impl PermissionProvider for WriteOnly {
    fn check(
        &self,
        _path: &str,
        _route: Option<&kernel::vfs_router::RouteResult>,
        permission: Permission,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        assert_eq!(ctx.agent_id.as_deref(), Some("alice"));
        if matches!(permission, Permission::Write) {
            Ok(())
        } else {
            Err(KernelError::PermissionDenied("write only".into()))
        }
    }
}

#[test]
fn append_classification_uses_write_permission_and_preserves_identity() {
    let (kernel, ctx) = boot();
    let target = "/agents/alice/workspaces/s1/transcript";
    kernel.create_stream(target, 4096).unwrap();
    kernel.set_permission_provider(Arc::new(Box::new(WriteOnly)));
    let alias = "/proc/p1/workspace/repo/transcript";
    assert_eq!(
        kernel
            .inspect_target(alias, Permission::Write, &ctx)
            .unwrap()
            .entry_type,
        Some(kernel::meta_store::DT_STREAM)
    );
    assert!(matches!(
        kernel.inspect_target(alias, Permission::Read, &ctx),
        Err(KernelError::PermissionDenied(_))
    ));
}

#[test]
fn target_metadata_does_not_consume_pipe_contents() {
    let (kernel, ctx) = boot();
    kernel.create_pipe("/queued-message", 4096).unwrap();
    KernelSyscall::sys_write(&kernel, "/queued-message", &ctx, b"pending", 0).unwrap();
    link(&kernel, &ctx, "/inbox-alias", "/queued-message");
    assert_eq!(
        kernel
            .inspect_target("/inbox-alias", Permission::Read, &ctx)
            .unwrap()
            .entry_type,
        Some(kernel::meta_store::DT_PIPE)
    );
    let received = KernelSyscall::sys_read(&kernel, "/inbox-alias", &ctx, 0, 0).unwrap();
    assert_eq!(received.data.as_deref(), Some(b"pending".as_slice()));
}

#[test]
fn a_batch_write_cannot_materialize_an_alias_descendant_as_a_different_file() {
    let (kernel, ctx) = boot();
    let reqs = [
        kernel::kernel::WriteRequest {
            path: "/proc/p1/workspace/repo/proof".into(),
            content: b"batch bytes".to_vec(),
            offset: 0,
        },
        kernel::kernel::WriteRequest {
            path: "/direct".into(),
            content: b"direct bytes".to_vec(),
            offset: 0,
        },
    ];
    assert!(kernel
        .sys_write(&reqs, &ctx)
        .iter()
        .all(|result| result.as_ref().is_ok_and(|written| written.hit)));
    assert_eq!(
        KernelSyscall::sys_read(&kernel, "/agents/alice/workspaces/s1/proof", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"batch bytes".as_slice())
    );
}

#[test]
fn a_batch_range_through_a_directory_link_uses_the_target_and_its_budget() {
    use kernel::kernel::ReadRequest;
    let (kernel, ctx) = boot();
    for (path, contents) in [
        ("/old/file", b"x".as_slice()),
        ("/actual/file", b"target bytes".as_slice()),
    ] {
        assert!(
            KernelSyscall::sys_write(&kernel, path, &ctx, contents, 0)
                .unwrap()
                .hit
        );
    }
    link(&kernel, &ctx, "/old", "/actual");
    let reads = ["/old/file", "/actual/file"].map(|path| ReadRequest {
        path: path.into(),
        offset: 1,
        len: Some(2),
        timeout_ms: 0,
    });
    for row in kernel.sys_read(&reads, &ctx) {
        assert_eq!(row.unwrap().data.as_deref(), Some(b"ar".as_slice()));
    }
    kernel.set_read_batch_max_aggregate_bytes(64);
    let rows = kernel.sys_read(&reads, &ctx);
    assert!(
        matches!(&rows[0], Err(KernelError::IOError(message)) if message.contains("pre-bound"))
    );
    assert_eq!(
        rows[1].as_ref().unwrap().data.as_deref(),
        Some(b"ar".as_slice())
    );
}

#[test]
fn a_read_checks_directory_links_in_the_selected_volume_instance() {
    use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, DT_LINK};
    use kernel::vfs_router::{
        AppliedMount, MountDeclarations, MountNamespace, MountedStorage, ZoneImage, ZoneLookup,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let kernel = Arc::new(Kernel::new());
    common::mount_mem_root(&kernel);
    let ctx = OperationContext::new("alice", "root", false, Some("alice"), false);
    let path = "/shelf/deep/nested/alias";
    let root = Arc::new(MountDeclarations::default());
    root.replace(BTreeMap::from(["/shelf", "/alias/shelf"].map(|slot| {
        (
            slot.into(),
            AppliedMount::from_row("library".into(), "/editions".into()),
        )
    })));
    link(&kernel, &ctx, "/alias", "/elsewhere");
    KernelSyscall::sys_write(
        kernel.as_ref(),
        "/elsewhere/shelf/page",
        &ctx,
        b"outer link",
        0,
    )
    .unwrap();
    let images = ["/first", "/second"].map(|target| {
        KernelSyscall::sys_write(
            kernel.as_ref(),
            &format!("{target}/page"),
            &ctx,
            target.as_bytes(),
            0,
        )
        .unwrap();
        let stream = format!("{target}/events");
        kernel.create_stream(&stream, 4096).unwrap();
        kernel
            .stream_write_nowait(&stream, target.as_bytes(), &ctx)
            .unwrap();
        let metadata = Arc::new(LocalMetaStore::in_memory().unwrap());
        metadata
            .put(
                "/shelf/deep/check",
                FileMetadata {
                    path: "/shelf/deep/check".into(),
                    entry_type: if target == "/first" {
                        kernel::meta_store::DT_DIR
                    } else {
                        kernel::meta_store::DT_STREAM
                    },
                    ..Default::default()
                },
            )
            .unwrap();
        metadata
            .put(
                path,
                FileMetadata {
                    path: path.into(),
                    entry_type: DT_LINK,
                    link_target: Some(target.into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let image = Arc::new(MountDeclarations::for_store(
            Default::default(),
            None,
            Box::new(move |surface, subtree| {
                assert!(matches!(surface, "/shelf" | "/alias/shelf"));
                assert_eq!(subtree, "/editions");
                Ok(MountedStorage {
                    metadata: metadata.clone(),
                    publisher: None,
                })
            }),
        ));
        image.replace(BTreeMap::new());
        image
    });
    let selections = Arc::new(AtomicUsize::new(0));
    let count = selections.clone();
    let namespace = MountNamespace::new(
        Default::default(),
        Box::new(move |name, lookup| match (name, lookup) {
            ("root", ZoneLookup::Open) => Ok(ZoneImage::Ready(root.clone())),
            ("library", ZoneLookup::Through(_)) => {
                let next = count.fetch_add(1, Ordering::SeqCst);
                Ok(ZoneImage::Ready(images[next.min(1)].clone()))
            }
            _ => panic!("unexpected zone lookup for {name}"),
        }),
    );
    assert!(kernel
        .vfs_router_arc()
        .mount_namespace
        .set(Arc::new(namespace))
        .is_ok());
    let read = || KernelSyscall::sys_read(kernel.as_ref(), &format!("{path}/page"), &ctx, 0, 0);
    assert_eq!(read().unwrap().data.as_deref(), Some(b"/first".as_slice()));
    assert_eq!(selections.load(Ordering::SeqCst), 1);
    assert_eq!(read().unwrap().data.as_deref(), Some(b"/second".as_slice()));
    assert_eq!(selections.load(Ordering::SeqCst), 2);
    // A fresh namespace lookup here would see the second installation's
    // stream and could treat the first installation's directory as a log.
    let classified = "/shelf/deep/check";
    selections.store(0, Ordering::SeqCst);
    assert!(matches!(
        kernel.stream_append_offset(classified, &ctx, b"probe"),
        Err(KernelError::NotCommitted(reason)) if reason.contains("consumer requires a stream")
    ));
    assert_eq!(selections.load(Ordering::SeqCst), 1);
    assert_eq!(
        kernel
            .inspect_target(classified, Permission::Read, &ctx)
            .unwrap()
            .entry_type,
        Some(kernel::meta_store::DT_STREAM)
    );
    assert_eq!(selections.load(Ordering::SeqCst), 2);

    // The same lookup can select different installation instances on
    // successive calls. Inspection and stream reads must each select once.
    // The second volume has a stream inode. Arming its watch must reuse
    // the selection made by stat, even though it must also read the tail.
    selections.store(1, Ordering::SeqCst);
    let watch =
        kernel.watch_with_recheck(classified, 0, || Some(selections.load(Ordering::SeqCst)));
    assert_eq!(watch.break_value(), Some(2));
    assert_eq!(kernel.armed_watch_count(), 0);

    let stream_alias = format!("{path}/events");
    selections.store(0, Ordering::SeqCst);
    for (index, target) in ["/first", "/second"].into_iter().enumerate() {
        let observed = kernel
            .inspect_target(&stream_alias, Permission::Read, &ctx)
            .unwrap();
        assert_eq!(observed.path, format!("{target}/events"));
        assert_eq!(observed.entry_type, Some(kernel::meta_store::DT_STREAM));
        assert_eq!(selections.load(Ordering::SeqCst), index + 1);
    }
    selections.store(0, Ordering::SeqCst);
    for (index, target) in ["/first", "/second"].into_iter().enumerate() {
        let (frame, _) = kernel
            .sys_stream_read_at(&stream_alias, 0, 0, &ctx)
            .unwrap()
            .unwrap();
        assert_eq!(frame, target.as_bytes());
        assert_eq!(selections.load(Ordering::SeqCst), index + 1);
    }

    let requests = [0, 1].map(|offset| kernel::kernel::ReadRequest {
        path: format!("{path}/page"),
        offset,
        len: Some(2),
        timeout_ms: 0,
    });
    let batch = kernel.prepare_shared_batch_reads(&requests, &ctx);
    for (read, expected) in batch.into_iter().zip([b"/s", b"se"]) {
        let kernel::kernel::PreparedRead::Ready(row) = read.unwrap() else {
            panic!("the link target is on the root volume")
        };
        assert_eq!(row.data.as_deref(), Some(expected.as_slice()));
    }
    assert_eq!(selections.load(Ordering::SeqCst), 4);
    kernel.set_permission_provider(Arc::new(Box::new(DenyPath("/second"))));
    assert!(matches!(read(), Err(KernelError::PermissionDenied(_))));
    assert_eq!(selections.load(Ordering::SeqCst), 5);
    let outer = KernelSyscall::sys_read(kernel.as_ref(), "/alias/shelf/page", &ctx, 0, 0).unwrap();
    assert_eq!(outer.data.as_deref(), Some(b"outer link".as_slice()));

    // The next two selections resolve the same alias to different streams.
    // Authorizing the first and resolving again would use the denied second
    // installation in a single write. Each hop must authorize its own target.
    selections.store(0, Ordering::SeqCst);
    let syscalls: &dyn KernelSyscall = kernel.as_ref();
    let write = || syscalls.sys_write(&stream_alias, &ctx, b"-one", 0);
    write().unwrap();
    assert_eq!(selections.load(Ordering::SeqCst), 1);
    assert!(matches!(write(), Err(KernelError::PermissionDenied(_))));
    assert_eq!(selections.load(Ordering::SeqCst), 2);
    let contents = |path| kernel.stream_collect_all(path).unwrap();
    assert_eq!(contents("/first/events"), b"/first-one");
    assert_eq!(contents("/second/events"), b"/second");

    // A keyed write takes the identical route. The first target is a
    // memory stream, so it must refuse durable append without falling back.
    selections.store(0, Ordering::SeqCst);
    let service: &dyn KernelConvenience = kernel.as_ref();
    let keyed = || service.write_stream_once(&stream_alias, &ctx, b"-keyed", b"request");
    assert!(matches!(keyed(), Err(Failed(KernelError::NotCommitted(_)))));
    assert_eq!(selections.load(Ordering::SeqCst), 1);
    assert!(matches!(
        keyed(),
        Err(Failed(KernelError::PermissionDenied(_)))
    ));
    assert_eq!(selections.load(Ordering::SeqCst), 2);
    assert_eq!(contents("/first/events"), b"/first-one");
    assert_eq!(contents("/second/events"), b"/second");
}
