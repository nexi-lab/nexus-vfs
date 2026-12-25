use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use kernel::kernel::syscall::KernelSyscall;
use kernel::kernel::vfs_proto::{
    inspect_target_request::Access,
    nexus_vfs_service_client::NexusVfsServiceClient,
    nexus_vfs_service_server::{NexusVfsService, NexusVfsServiceServer},
    BatchStatRequest, InspectTargetRequest, ReaddirRequest, StatRequest,
};
use kernel::kernel::{KernelError, OperationContext};
use kernel::{Permission, PermissionProvider};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Code, Request, Status};

use crate::auth::{AuthCredentials, AuthProvider};
use crate::grpc::{tests::kernel_with_mem_backend, VfsServiceImpl};

struct AgentAuth;
impl AuthProvider for AgentAuth {
    fn resolve(&self, _: &AuthCredentials<'_>) -> Result<OperationContext, Status> {
        let mut ctx = OperationContext::new("owner", "root", false, Some("agent-a"), false);
        ctx.subject_type = "agent".into();
        ctx.subject_id = Some("agent-a".into());
        Ok(ctx)
    }
}

struct Grants(Arc<Mutex<HashSet<String>>>);
impl PermissionProvider for Grants {
    fn check(
        &self,
        path: &str,
        _: Option<&kernel::vfs_router::RouteResult>,
        permission: Permission,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        assert_eq!(ctx.subject_type, "agent");
        assert_eq!(ctx.subject_id.as_deref(), Some("agent-a"));
        if matches!(permission, Permission::Read) && self.0.lock().unwrap().contains(path) {
            Ok(())
        } else {
            Err(KernelError::PermissionDenied(format!("denied: {path}")))
        }
    }
}

pub(crate) fn fixture() -> (VfsServiceImpl, Arc<Mutex<HashSet<String>>>) {
    let kernel = Arc::new(kernel_with_mem_backend());
    let ctx = OperationContext::new("setup", "root", true, None, true);
    for path in [
        "/docs/a-hidden.txt",
        "/docs/b-own.txt",
        "/docs/nested/c-own.txt",
    ] {
        KernelSyscall::sys_write(&*kernel, path, &ctx, b"secret", 0).unwrap();
    }
    let grants = Arc::new(Mutex::new(HashSet::new()));
    kernel.set_permission_provider(Arc::new(Box::new(Grants(Arc::clone(&grants)))));
    let mut service = VfsServiceImpl::for_test(kernel);
    service.auth = Arc::new(AgentAuth);
    (service, grants)
}

#[tokio::test]
async fn file_grant_does_not_allow_directory_walk_or_peer_flag_bypass() {
    let (service, grants) = fixture();
    grants.lock().unwrap().insert("/docs/b-own.txt".into());
    for from_peer in [false, true] {
        let response = service
            .readdir(Request::new(ReaddirRequest {
                path: "/docs".into(),
                recursive: true,
                from_peer,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(response.is_error);
        assert!(response.entries.is_empty());
    }
}

#[tokio::test]
async fn directory_results_filter_children_before_limit_and_observe_revocation() {
    let (service, grants) = fixture();
    grants.lock().unwrap().extend([
        "/docs".into(),
        "/docs/b-own.txt".into(),
        "/docs/nested/c-own.txt".into(),
    ]);
    let request = || {
        Request::new(ReaddirRequest {
            path: "/docs".into(),
            recursive: true,
            limit: 1,
            ..Default::default()
        })
    };
    let response = service.readdir(request()).await.unwrap().into_inner();
    assert!(!response.is_error);
    assert_eq!(response.entries.len(), 1);
    assert_eq!(response.entries[0].name, "/docs/b-own.txt");
    grants.lock().unwrap().remove("/docs/b-own.txt");
    let response = service.readdir(request()).await.unwrap().into_inner();
    assert!(!response.is_error);
    assert_eq!(response.entries.len(), 1);
    assert_eq!(response.entries[0].name, "/docs/nested/c-own.txt");
    grants.lock().unwrap().remove("/docs");
    let response = service.readdir(request()).await.unwrap().into_inner();
    assert!(response.is_error && response.entries.is_empty());
}

#[tokio::test]
async fn stat_and_batch_stat_require_current_file_grants() {
    let (service, grants) = fixture();
    grants.lock().unwrap().insert("/docs/b-own.txt".into());
    for (path, allowed) in [("/docs/b-own.txt", true), ("/docs/a-hidden.txt", false)] {
        let response = service
            .stat(Request::new(StatRequest {
                path: path.into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.found, allowed);
        assert_eq!(response.is_error, !allowed);
        if !allowed {
            assert!(response.content_id.is_empty() && response.path.is_empty());
        }
    }
    let batch = |paths: &[&str]| {
        Request::new(BatchStatRequest {
            paths: paths.iter().map(|path| (*path).into()).collect(),
            ..Default::default()
        })
    };
    let response = service
        .batch_stat(batch(&["/docs/b-own.txt"]))
        .await
        .unwrap()
        .into_inner();
    assert!(response.results[0].found);
    let error = service
        .batch_stat(batch(&["/docs/b-own.txt", "/docs/a-hidden.txt"]))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::PermissionDenied);
    grants.lock().unwrap().clear();
    let error = service
        .batch_stat(batch(&["/docs/b-own.txt"]))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::PermissionDenied);
    // Synthetic primitives cannot bypass the installed gate by dropping identity.
    let response = service
        .stat(Request::new(StatRequest {
            path: "/__sys__/auth/keys".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert!(response.is_error && !response.found);
}

/// A local observation can miss even when the authority has a file.
#[derive(Default)]
struct DelayedMetadata {
    ready: std::sync::atomic::AtomicBool,
    barriers: std::sync::atomic::AtomicUsize,
    shared_consumer_reads: std::sync::atomic::AtomicUsize,
}

impl kernel::meta_store::MetaStore for DelayedMetadata {
    fn get(
        &self,
        path: &str,
    ) -> Result<Option<kernel::meta_store::FileMetadata>, kernel::meta_store::MetaStoreError> {
        let refused_on_recheck = path == "/shared/consumer"
            && self
                .shared_consumer_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                == 1;
        if path == "/shared/blocked" || refused_on_recheck {
            use kernel::meta_store::{MetaStoreError, MetadataVisibility, VisibilityError};
            return Err(MetaStoreError::Visibility(VisibilityError {
                reason: MetadataVisibility::ReplicaBehind {
                    required: u64::MAX,
                    applied: 9,
                },
                message: "local read is behind".into(),
            }));
        }
        if matches!(path, "/shared/lead" | "/shared/consumer") {
            return Ok(Some(kernel::meta_store::FileMetadata {
                path: path.into(),
                size: 6,
                content_id: Some("native".into()),
                ..Default::default()
            }));
        }
        Ok(
            (path == "/shared/hot").then(|| kernel::meta_store::FileMetadata {
                path: path.into(),
                size: 8,
                ..Default::default()
            }),
        )
    }
    fn resolve_stat_misses(
        &self,
        paths: &[&str],
    ) -> Result<Vec<kernel::meta_store::StatLookup>, kernel::meta_store::MetaStoreError> {
        use kernel::meta_store::{FileMetadata, MetaStoreError, StatLookup};
        use std::sync::atomic::Ordering;
        self.barriers.fetch_add(1, Ordering::SeqCst);
        if !self.ready.load(Ordering::SeqCst) {
            return Err(MetaStoreError::Unavailable("waiting for apply".into()));
        }
        Ok(paths
            .iter()
            .map(|&p| match p {
                "/shared/cold" => StatLookup::Entry(Box::new(FileMetadata {
                    path: p.into(),
                    size: 41,
                    ..Default::default()
                })),
                _ => StatLookup::Missing,
            })
            .collect())
    }
    fn exists(&self, path: &str) -> Result<bool, kernel::meta_store::MetaStoreError> {
        Ok(self.get(path)?.is_some())
    }
    fn list(
        &self,
        _: &str,
    ) -> Result<Vec<kernel::meta_store::FileMetadata>, kernel::meta_store::MetaStoreError> {
        Ok(Vec::new())
    }
    fn put(
        &self,
        path: &str,
        _: kernel::meta_store::FileMetadata,
    ) -> Result<(), kernel::meta_store::MetaStoreError> {
        use kernel::meta_store::{MetaStoreError, MetadataVisibility, VisibilityError};
        assert_eq!(path, "/shared/new-dir");
        Err(MetaStoreError::Visibility(VisibilityError {
            reason: MetadataVisibility::CommittedNotVisible {
                committed: Some(u64::MAX),
                applied: 9,
            },
            message: "write committed at the authority".into(),
        }))
    }
    fn delete(&self, path: &str) -> Result<bool, kernel::meta_store::MetaStoreError> {
        assert_eq!(path, "/shared/cold");
        Ok(false)
    }
}

#[tokio::test]
async fn unlink_requires_a_confirmed_namespace_outcome_before_removing_native_bytes() {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::vfs_proto::DeleteRequest;
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    for name in ["blocked", "unobserved", "cold", "lead"] {
        std::fs::write(dir.path().join(name), name).unwrap();
    }
    let store = Arc::new(DelayedMetadata::default());
    let kernel = Arc::new(kernel::kernel::Kernel::new());
    let ctx = OperationContext::new("owner", "root", true, None, true);
    kernel
        .mount(
            "/shared",
            MountOptions::new(&ctx, "path_local")
                .with_backend(Arc::new(PathLocalBackend::new(dir.path(), false).unwrap()))
                .with_metastore(store.clone()),
        )
        .unwrap();
    kernel.set_vfs_lock_timeout(0);
    let locks = kernel.lock_manager_arc();
    let (mut client, stop, server) = serve(VfsServiceImpl::for_test(kernel)).await;
    let request = |name: &str| DeleteRequest {
        path: format!("/shared/{name}"),
        ..Default::default()
    };

    let blocked = client
        .delete(request("blocked"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        std::fs::read(dir.path().join("blocked")).ok().as_deref(),
        Some(b"blocked".as_slice())
    );
    assert!(blocked.is_error);
    let err: serde_json::Value = serde_json::from_slice(&blocked.error_payload).unwrap();
    assert_eq!(err["data"]["reason"], "ReplicaBehind");
    assert_eq!(store.barriers.load(Ordering::SeqCst), 0);

    let unconfirmed = client
        .delete(request("unobserved"))
        .await
        .unwrap()
        .into_inner();
    assert!(unconfirmed.is_error);
    assert_eq!(
        std::fs::read(dir.path().join("unobserved")).unwrap(),
        b"unobserved"
    );
    assert_eq!(store.barriers.load(Ordering::SeqCst), 1);
    store.ready.store(true, Ordering::SeqCst);

    let held = locks.blocking_acquire("/shared/lead", kernel::lock_manager::LockMode::Write, 0);
    assert_ne!(held, 0);
    let busy = client.delete(request("lead")).await.unwrap().into_inner();
    locks.do_release(held);
    assert!(busy.is_error);
    assert_eq!(std::fs::read(dir.path().join("lead")).unwrap(), b"lead");

    #[cfg(unix)]
    {
        let invalid = client
            .delete(request("unobserved/child"))
            .await
            .unwrap()
            .into_inner();
        assert!(invalid.is_error);
        assert!(dir.path().join("unobserved").is_file());
    }

    let raced = client.delete(request("cold")).await.unwrap().into_inner();
    assert!(!raced.is_error);
    assert_eq!(raced.success, Some(false));
    assert_eq!(std::fs::read(dir.path().join("cold")).unwrap(), b"cold");
    let removed = client
        .delete(request("unobserved"))
        .await
        .unwrap()
        .into_inner();
    assert!(!removed.is_error && removed.success == Some(true));
    assert!(!dir.path().join("unobserved").exists());
    let absent = client
        .delete(request("unobserved"))
        .await
        .unwrap()
        .into_inner();
    assert!(!absent.is_error && absent.success == Some(false));
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn file_reads_preserve_the_metadata_refusal_with_local_bytes_present() {
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::vfs_proto::{BatchReadItemRequest, BatchReadRequest, ReadRequest};
    use serde_json::{json, Value};

    let kernel = Arc::new(kernel_with_mem_backend());
    let ctx = OperationContext::new("setup", "root", true, None, true);
    let backend = kernel
        .vfs_router_arc()
        .try_route("/", "root")
        .unwrap()
        .unwrap()
        .backend
        .unwrap();
    for (key, bytes) in [
        ("blocked", b"old bytes".as_slice()),
        ("native", b"native".as_slice()),
    ] {
        backend.write_content(bytes, key, &ctx, 0).unwrap();
    }
    let store = Arc::new(DelayedMetadata::default());
    kernel
        .mount(
            "/shared",
            MountOptions::new(&ctx, "memory")
                .with_backend(backend)
                .with_metastore(store.clone()),
        )
        .unwrap();
    let mut service = VfsServiceImpl::for_test(kernel);
    service.auth = Arc::new(AgentAuth);
    let (mut client, stop, server) = serve(service).await;
    let refused = client
        .read(ReadRequest {
            path: "/shared/blocked".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(refused.is_error && refused.content.is_empty());
    let batch = |paths: &[&str]| BatchReadRequest {
        items: paths
            .iter()
            .map(|path| BatchReadItemRequest {
                path: (*path).into(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let rows = client
        .batch_read(batch(&[
            "/shared/blocked",
            "/shared/native",
            "/shared/lead",
            "/shared/consumer",
        ]))
        .await
        .unwrap()
        .into_inner()
        .results;
    assert!(rows[0].is_error && rows[0].content.is_empty());
    assert!(rows[3].is_error && rows[3].content.is_empty());
    store
        .shared_consumer_reads
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let reversed = client
        .batch_read(batch(&["/shared/consumer", "/shared/lead"]))
        .await
        .unwrap()
        .into_inner()
        .results;
    assert!(reversed[0].is_error && reversed[0].content.is_empty());
    assert!(!reversed[1].is_error);
    assert_eq!(reversed[1].content, b"native");
    for payload in [
        &refused.error_payload,
        &rows[0].error_payload,
        &rows[3].error_payload,
        &reversed[0].error_payload,
    ] {
        let error: Value = serde_json::from_slice(payload).unwrap();
        assert_eq!(
            error["data"],
            json!({"reason": "ReplicaBehind", "required_index": u64::MAX.to_string(), "applied_index": "9"})
        );
    }
    assert!(!rows[1].is_error);
    assert_eq!(rows[1].content, b"native");
    assert!(!rows[2].is_error);
    assert_eq!(rows[2].content, b"native");
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn ordinary_file_read_honors_offsets_over_tcp() {
    use kernel::kernel::vfs_proto::ReadRequest;

    let (service, grants) = fixture();
    let path = "/docs/b-own.txt";
    grants.lock().unwrap().insert(path.into());
    let (mut client, stop, server) = serve(service).await;
    for (offset, expected) in [
        (0, &b"secret"[..]),
        (1, b"ecret"),
        (6, b""),
        (u64::MAX, b""),
    ] {
        let read = client
            .read(ReadRequest {
                path: path.into(),
                offset,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!read.is_error);
        assert_eq!(read.content, expected, "offset={offset}");
        assert_eq!(read.size, expected.len() as i64);
    }
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn file_writes_over_tcp_return_the_refused_revision_lookup() {
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::vfs_proto::{BatchWriteItemRequest, BatchWriteRequest, WriteRequest};
    use serde_json::{json, Value};
    use std::sync::atomic::Ordering;

    let kernel = Arc::new(kernel_with_mem_backend());
    let backend = kernel
        .vfs_router_arc()
        .try_route("/", "root")
        .unwrap()
        .unwrap()
        .backend
        .unwrap();
    let ctx = OperationContext::new("setup", "root", true, None, true);
    let store = Arc::new(DelayedMetadata::default());
    kernel
        .mount(
            "/shared",
            MountOptions::new(&ctx, "memory")
                .with_backend(backend)
                .with_metastore(store.clone()),
        )
        .unwrap();
    let mut service = VfsServiceImpl::for_test(kernel);
    service.auth = Arc::new(AgentAuth);
    let (mut client, stop, server) = serve(service).await;
    let path = "/shared/consumer";
    let single = client
        .write(WriteRequest {
            path: path.into(),
            content: b"new".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(single.is_error && single.size == 0);
    store.shared_consumer_reads.store(0, Ordering::Relaxed);
    let batch = client
        .batch_write(BatchWriteRequest {
            items: [path, "/sibling"]
                .map(|p| BatchWriteItemRequest {
                    path: p.into(),
                    content: b"new".to_vec(),
                })
                .to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(batch.results.len(), 2);
    assert!(batch.results[0].is_error && batch.results[0].size == 0);
    assert!(!batch.results[1].is_error && batch.results[1].size == 3);
    for payload in [&single.error_payload, &batch.results[0].error_payload] {
        let error: Value = serde_json::from_slice(payload).unwrap();
        assert_eq!(
            error["data"],
            json!({"reason":"ReplicaBehind","required_index":u64::MAX.to_string(),"applied_index":"9"})
        );
    }
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn stat_over_tcp_distinguishes_lag_and_absence_and_groups_batch_barriers() {
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use std::sync::atomic::Ordering;
    let kernel = Arc::new(kernel_with_mem_backend());
    let store = Arc::new(DelayedMetadata::default());
    let ctx = OperationContext::new("setup", "root", true, None, true);
    kernel
        .mount(
            "/shared",
            MountOptions::new(&ctx, "memory").with_metastore(store.clone()),
        )
        .unwrap();
    let grants = Arc::new(Mutex::new(HashSet::new()));
    kernel.set_permission_provider(Arc::new(Box::new(Grants(Arc::clone(&grants)))));
    let mut service = VfsServiceImpl::for_test(kernel);
    service.auth = Arc::new(AgentAuth);
    let paths = [
        "/shared/hot",
        "/shared/cold",
        "/shared/missing",
        "/shared/cold",
    ];
    grants
        .lock()
        .unwrap()
        .extend(paths.iter().map(|p| p.to_string()));
    let (mut client, stop, server) = serve(service).await;
    let stat = |path: &str| {
        Request::new(StatRequest {
            path: path.into(),
            ..Default::default()
        })
    };
    let batch = || BatchStatRequest {
        paths: paths.iter().map(|p| p.to_string()).collect(),
        ..Default::default()
    };
    assert_eq!(
        client.stat(stat(paths[0])).await.unwrap().into_inner().size,
        8
    );
    assert_eq!(store.barriers.load(Ordering::SeqCst), 0);
    let mut peer = stat(paths[1]);
    peer.metadata_mut()
        .insert(crate::grpc::PEER_STAT, "1".parse().unwrap());
    assert_eq!(
        client.stat(peer).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(store.barriers.load(Ordering::SeqCst), 0);
    assert_eq!(
        client.stat(stat(paths[1])).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(
        client.batch_stat(batch()).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(store.barriers.load(Ordering::SeqCst), 2);
    store.ready.store(true, Ordering::SeqCst);
    let rows = client
        .batch_stat(batch())
        .await
        .unwrap()
        .into_inner()
        .results;
    assert_eq!(
        rows.iter().map(|r| (r.found, r.size)).collect::<Vec<_>>(),
        [(true, 8), (true, 41), (false, 0), (true, 41)]
    );
    assert_eq!(store.barriers.load(Ordering::SeqCst), 3);
    let missing = client.stat(stat(paths[2])).await.unwrap().into_inner();
    assert!(!missing.found && !missing.is_error);
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn metadata_visibility_survives_mailbox_setup_rpc_boundaries() {
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::vfs_proto::MkdirRequest;
    use serde_json::{json, Value};
    let kernel = Arc::new(kernel_with_mem_backend());
    let ctx = OperationContext::new("setup", "root", true, None, true);
    kernel
        .mount(
            "/shared",
            MountOptions::new(&ctx, "memory").with_metastore(Arc::new(DelayedMetadata::default())),
        )
        .unwrap();
    let mut service = VfsServiceImpl::for_test(kernel);
    service.auth = Arc::new(AgentAuth);
    let (mut client, stop, server) = serve(service).await;
    let read =
        json!({"reason":"ReplicaBehind","required_index":u64::MAX.to_string(),"applied_index":"9"});
    let inspect = client
        .inspect_target(InspectTargetRequest {
            path: "/shared/blocked/transcript".into(),
            access: Access::Read as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(inspect.is_error);
    let err: Value = serde_json::from_slice(&inspect.error_payload).unwrap();
    assert_eq!(err["code"], -32603);
    assert_eq!(err["data"], read);
    let stat = client
        .stat(StatRequest {
            path: "/shared/blocked".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let batch = client
        .batch_stat(BatchStatRequest {
            paths: vec!["/shared/blocked".into()],
            ..Default::default()
        })
        .await
        .unwrap_err();
    for status in [stat, batch] {
        assert_eq!(status.code(), Code::Unavailable);
        let trailer = status
            .metadata()
            .get_bin("nexus-visibility-bin")
            .unwrap()
            .to_bytes()
            .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&trailer).unwrap(), read);
    }
    let refused = client
        .mkdir(MkdirRequest {
            path: "/shared/blocked".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(refused.is_error && !refused.hit);
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.error_payload).unwrap()["data"],
        read
    );
    let mkdir = client
        .mkdir(MkdirRequest {
            path: "/shared/new-dir".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(mkdir.is_error && !mkdir.hit);
    let err: Value = serde_json::from_slice(&mkdir.error_payload).unwrap();
    assert_eq!(
        err["data"],
        json!({"reason":"CommittedNotVisible","committed_index":u64::MAX.to_string(),"applied_index":"9"})
    );
    stop.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn inspect_target_over_tcp_preserves_lstat_and_rechecks_target_grants() {
    let (service, grants) = fixture();
    let ctx = OperationContext::new("setup", "root", true, None, true);
    service
        .kernel
        .sys_setattr(
            "/alias",
            &ctx,
            i32::from(kernel::meta_store::DT_LINK),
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
            Some("/docs"),
            None,
            None,
        )
        .unwrap();
    let alias = "/alias/b-own.txt";
    let target = "/docs/b-own.txt";
    grants
        .lock()
        .unwrap()
        .extend(["/alias".into(), alias.into()]);
    let (mut client, stop, server) = serve(service).await;
    let request = |path: &str| InspectTargetRequest {
        path: path.into(),
        access: Access::Read as i32,
        ..Default::default()
    };
    let lstat = client
        .stat(StatRequest {
            path: "/alias".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!lstat.is_error && lstat.found);
    assert_eq!(lstat.entry_type, i32::from(kernel::meta_store::DT_LINK));
    assert_eq!(lstat.link_target, "/docs");
    let denied = client
        .inspect_target(request(alias))
        .await
        .unwrap()
        .into_inner();
    assert!(denied.is_error && denied.entry_type.is_none() && denied.path.is_empty());
    grants.lock().unwrap().insert(target.into());
    let found = client
        .inspect_target(request(alias))
        .await
        .unwrap()
        .into_inner();
    assert!(!found.is_error);
    assert_eq!(
        found.entry_type,
        Some(i32::from(kernel::meta_store::DT_REG))
    );
    assert_eq!(found.path, target);
    grants.lock().unwrap().remove(target);
    let revoked = client
        .inspect_target(request(alias))
        .await
        .unwrap()
        .into_inner();
    assert!(revoked.is_error && revoked.entry_type.is_none() && revoked.path.is_empty());
    grants
        .lock()
        .unwrap()
        .extend(["/alias/new".into(), "/docs/new".into()]);
    let missing = client
        .inspect_target(request("/alias/new"))
        .await
        .unwrap()
        .into_inner();
    assert!(!missing.is_error);
    assert_eq!(missing.path, "/docs/new");
    assert_eq!(missing.entry_type, None);
    drop(client);
    stop.send(()).unwrap();
    server.await.unwrap();
}

pub(crate) async fn serve(
    service: VfsServiceImpl,
) -> (
    NexusVfsServiceClient<tonic::transport::Channel>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(NexusVfsServiceServer::new(service))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    (
        NexusVfsServiceClient::connect(endpoint).await.unwrap(),
        stop,
        server,
    )
}

struct WriteOnly;
impl PermissionProvider for WriteOnly {
    fn check(
        &self,
        _: &str,
        _: Option<&kernel::vfs_router::RouteResult>,
        permission: Permission,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        assert_eq!(ctx.subject_id.as_deref(), Some("agent-a"));
        if matches!(permission, Permission::Write) {
            Ok(())
        } else {
            Err(KernelError::PermissionDenied("write only".into()))
        }
    }
}

#[tokio::test]
async fn inspect_write_target_over_tcp_does_not_require_content_read_permission() {
    let kernel = Arc::new(kernel_with_mem_backend());
    kernel.create_stream("/inbox", 4096).unwrap();
    kernel.set_permission_provider(Arc::new(Box::new(WriteOnly)));
    let mut service = VfsServiceImpl::for_test(kernel);
    service.auth = Arc::new(AgentAuth);
    let (mut client, stop, server) = serve(service).await;
    let request = |access| InspectTargetRequest {
        path: "/inbox".into(),
        access,
        ..Default::default()
    };
    let target = client
        .inspect_target(request(Access::Write as i32))
        .await
        .unwrap()
        .into_inner();
    assert!(!target.is_error);
    assert_eq!(target.path, "/inbox");
    assert_eq!(
        target.entry_type,
        Some(i32::from(kernel::meta_store::DT_STREAM))
    );
    assert_eq!(
        client
            .inspect_target(request(Access::Read as i32))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    for invalid in [Access::Unspecified as i32, 255] {
        assert_eq!(
            client
                .inspect_target(request(invalid))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }
    drop(client);
    stop.send(()).unwrap();
    server.await.unwrap();
}
