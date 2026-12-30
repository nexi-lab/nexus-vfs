//! `ensure_conversation` must build the real inodes, not merely plausible paths.
//!
//! The unit tests beside the policy are pure string work: they prove the paths
//! COMPOSE, and by construction cannot see what `sys_setattr` actually created.
//! That gap is not hypothetical — this provisioner was first written with
//! `DT_LINK = 3`, which is DT_PIPE's discriminant. It compiled, every path test
//! stayed green, and the chat-list index would have been a pipe: the syscall
//! dispatches on the integer, so there is no compile error and no runtime error
//! to notice. The ENTRY TYPES are therefore the assertion here, not the paths.

use a2a::{
    agent_conversation_link_path, conversation_id, conversation_reader_path,
    conversation_transcript_path, ensure_conversation, is_conversation_transcript_path,
    CONVERSATIONS_BASE,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use kernel::core::dispatch::FileEvent;
use kernel::kernel::syscall::{KernelSyscall, ReaddirOpts};
use kernel::kernel::{
    Kernel, KernelError, OperationContext, StatResult, SysCopyResult, SysReadResult,
    SysRenameResult, SysSetAttrResult, SysUnlinkResult, SysWriteResult,
};

/// Entry-type discriminants, mirroring `kernel::abc::meta_store`.
///
/// Spelled out here rather than imported so the test states the expected wire
/// value independently of the constant the code under test uses — importing the
/// same const would make a wrong value agree with itself.
const DT_DIR: u8 = 1;
const DT_STREAM: u8 = 4;
const DT_REG: u8 = 0;
// 6, not 3. The header above is about the run where this was 3 — DT_PIPE's
// discriminant — and every path test stayed green while the index was a pipe.
const DT_LINK: u8 = 6;

#[test]
fn node_controller_uses_the_session_log_without_creating_peer_indexes() {
    use a2a::session::{SessionEndpoint, SessionPayload, SessionSide};
    use a2a::session_io::SessionMailbox;

    let k = Arc::new(Kernel::new());
    k.vfs_router_arc().add_mount("/", "root", None, false);
    k.bring_up_services(vec![a2a::service_decl(true)]).unwrap();
    let agent = receiver_ctx(Some("worker"));
    let mut node = OperationContext::new("node/7", "root", true, None, true);
    node.subject_type = "node".into();
    node.subject_id = Some(node.user_id.clone());
    let endpoint = |id: &str| SessionEndpoint::new("worker".into(), id.into(), "one".into());
    let open = |ctx, id: &str, side| SessionMailbox::open(k.clone(), ctx, endpoint(id), side);
    for id in ["node/", "node/07", "node/+7", "node/../7", "node/7/other"] {
        assert!(open(agent.clone(), id, SessionSide::Agent).is_err());
    }
    assert!(ensure_conversation(&*k, &agent, "worker", "node/7").is_err());
    let mut invalid = node.clone();
    invalid.is_system = false;
    assert!(open(invalid, "node/7", SessionSide::Controller).is_err());
    let impostor = receiver_ctx(Some("node/7"));
    assert!(open(impostor, "node/7", SessionSide::Controller).is_err());
    assert!(k.sys_stat(&endpoint("node/7").transcript, "root").is_none());

    let host = open(agent, "node/7", SessionSide::Agent).unwrap();
    let admin = open(node, "node/7", SessionSide::Controller).unwrap();
    let rpc = SessionPayload::Rpc {
        message: serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
    };
    admin.send(rpc.clone()).unwrap();
    assert_eq!(host.receive(0).unwrap(), Some(rpc));
    assert!(k.sys_stat("/agents/node", "root").is_none());
    assert!(k.sys_stat("/agents/worker/conversations", "root").is_none());
}

#[test]
fn new_session_attachment_recovers_retained_log_and_ignores_old_generation() {
    use a2a::session::{SessionCodec, SessionEndpoint, SessionPayload, SessionSide};
    use a2a::session_io::SessionMailbox;
    use serde_json::json;

    let kernel = Arc::new(CountingKernel::new());
    kernel
        .inner
        .vfs_router_arc()
        .add_mount("/", "root", None, false);
    let endpoint = SessionEndpoint::new("worker".into(), "operator".into(), "new".into());
    let agent_ctx = OperationContext::new("worker", "root", false, Some("worker"), false);
    let controller_ctx = OperationContext::new("operator", "root", false, Some("operator"), false);
    let mailbox = SessionMailbox::open(
        Arc::clone(&kernel),
        agent_ctx,
        endpoint.clone(),
        SessionSide::Agent,
    )
    .unwrap();
    let old_endpoint = SessionEndpoint::new("worker".into(), "operator".into(), "old".into());
    let mut old = SessionCodec::new(old_endpoint, SessionSide::Controller).unwrap();
    let mut current = SessionCodec::new(endpoint.clone(), SessionSide::Controller).unwrap();
    let old_message = SessionPayload::Rpc {
        message: json!({"jsonrpc":"2.0","id":1,"method":"session/prompt"}),
    };
    let initialize = SessionPayload::Rpc {
        message: json!({"jsonrpc":"2.0","id":0,"method":"initialize"}),
    };
    for bytes in [
        old.encode(old_message).unwrap(),
        current.encode(initialize.clone()).unwrap(),
    ] {
        kernel
            .sys_write(&endpoint.transcript, &controller_ctx, &bytes, 0)
            .unwrap();
    }
    kernel.read_floor.store(512, Ordering::Relaxed);
    assert_eq!(
        mailbox.receive(0).unwrap(),
        None,
        "recover the server retention floor"
    );
    assert_eq!(
        mailbox.receive(0).unwrap(),
        None,
        "ignore traffic from the old attachment"
    );
    assert_eq!(mailbox.receive(0).unwrap(), Some(initialize));
    kernel.read_floor.store(4096, Ordering::Relaxed);
    assert!(
        mailbox.receive(0).unwrap_err().contains("trimmed"),
        "an active reader must report lost traffic"
    );
}

#[test]
fn retained_log_recovery_does_not_hide_a_missing_current_generation_frame() {
    use a2a::session::{SessionCodec, SessionEndpoint, SessionPayload, SessionSide};
    use a2a::session_io::SessionMailbox;
    use serde_json::json;

    let kernel = Arc::new(CountingKernel::new());
    kernel
        .inner
        .vfs_router_arc()
        .add_mount("/", "root", None, false);
    let endpoint = SessionEndpoint::new("worker".into(), "operator".into(), "new".into());
    let agent_ctx = OperationContext::new("worker", "root", false, Some("worker"), false);
    let controller_ctx = OperationContext::new("operator", "root", false, Some("operator"), false);
    let mailbox = SessionMailbox::open(
        Arc::clone(&kernel),
        agent_ctx,
        endpoint.clone(),
        SessionSide::Agent,
    )
    .unwrap();
    let mut codec = SessionCodec::new(endpoint.clone(), SessionSide::Controller).unwrap();
    let message = SessionPayload::Rpc {
        message: json!({"jsonrpc":"2.0","id":1,"method":"session/prompt"}),
    };
    codec.encode(message.clone()).unwrap();
    kernel
        .sys_write(
            &endpoint.transcript,
            &controller_ctx,
            &codec.encode(message).unwrap(),
            0,
        )
        .unwrap();
    kernel.read_floor.store(512, Ordering::Relaxed);
    assert_eq!(mailbox.receive(0).unwrap(), None);
    assert!(mailbox.receive(0).unwrap_err().contains("sequence gap"));
}

/// The identity provisioning runs as. `ensure_conversation` writes the
/// chat-list entry, and a write carries a caller — the entry types alone no
/// longer tell the whole story now that one of them holds bytes.
fn provisioning_ctx() -> OperationContext {
    OperationContext::new("test-owner", contracts::ROOT_ZONE_ID, false, None, true)
}

fn stat(kernel: &Kernel, path: &str) -> StatResult {
    kernel
        .sys_stat(path, contracts::ROOT_ZONE_ID)
        .unwrap_or_else(|| panic!("{path} must exist after ensure_conversation"))
}

/// A real kernel that counts the `sys_setattr` calls made through it.
///
/// Provisioning is idempotent at every step, so "the second call still returns
/// Ok" is true whether or not the early return exists — the only thing that
/// distinguishes them is how many syscalls the second call MAKES. Counting is
/// the direct observation; everything else is a proxy.
struct CountingKernel {
    inner: Kernel,
    setattrs: AtomicUsize,
    stat_unavailable: bool,
    interrupted_path: Option<String>,
    read_floor: AtomicUsize,
}

impl CountingKernel {
    fn new() -> Self {
        Self {
            inner: Kernel::new(),
            stat_unavailable: false,
            interrupted_path: None,
            setattrs: AtomicUsize::new(0),
            read_floor: AtomicUsize::new(0),
        }
    }

    fn setattrs(&self) -> usize {
        self.setattrs.load(Ordering::Relaxed)
    }

    fn reset(&self) {
        self.setattrs.store(0, Ordering::Relaxed);
    }
}

#[test]
fn first_send_and_index_wake_use_the_callers_namespace() {
    use kernel::kernel::convenience::KernelConvenience;
    use kernel::meta_store::LocalMetaStore;
    use kernel::vfs_router::canonicalize_mount_path;

    // Same two agents, same visible paths, different mounted stores. The root
    // transcript must not suppress provisioning or absorb either lab index.
    let k = Kernel::new();
    let router = k.vfs_router_arc();
    let root = provisioning_ctx();
    let lab = OperationContext::new("test-owner", "lab", false, None, true);
    for ctx in [&root, &lab] {
        router.add_mount("/", &ctx.zone_id, None, false);
        router.install_metastore(
            &canonicalize_mount_path("/", &ctx.zone_id),
            Arc::new(LocalMetaStore::in_memory().unwrap()),
        );
    }
    let cid = conversation_id("win-ai", "mac-ai");
    let path = conversation_transcript_path(&cid);
    let directory = "/agents/win-ai/conversations";
    ensure_conversation(&k, &root, "win-ai", "mac-ai").unwrap();
    assert!(k.try_stat(&path, &lab.zone_id).unwrap().is_none());
    let root_wake = k
        .watch_directory_with_recheck(directory, &root, 0, || {
            let lab_wake = k
                .watch_directory_with_recheck(directory, &lab, 0, || {
                    ensure_conversation(&k, &lab, "mac-ai", "win-ai").unwrap();
                    None::<()>
                })
                .unwrap();
            assert_eq!(lab_wake.continue_value(), Some(true));
            None::<()>
        })
        .unwrap();
    assert_eq!(root_wake.continue_value(), Some(false));

    let target = format!("{CONVERSATIONS_BASE}/{cid}");
    for ctx in [&root, &lab] {
        let lookup = |name: &str| k.try_stat(name, &ctx.zone_id).unwrap().unwrap();
        assert_eq!(lookup(&path).entry_type, DT_STREAM);
        assert_eq!(lookup(directory).entry_type, DT_DIR);
        for (actor, peer) in [("win-ai", "mac-ai"), ("mac-ai", "win-ai")] {
            let index = lookup(&agent_conversation_link_path(actor, peer));
            assert_eq!(index.entry_type, DT_LINK);
            assert_eq!(index.link_target.as_deref(), Some(target.as_str()));
        }
        assert!(
            KernelConvenience::write(&k, &path, ctx, ctx.zone_id.as_bytes(), 0)
                .unwrap()
                .hit
        );
    }
    for ctx in [&lab, &root] {
        let frame = KernelConvenience::read(&k, &path, ctx, 0, 0).unwrap();
        assert_eq!(frame.data.as_deref(), Some(ctx.zone_id.as_bytes()));
    }
}

fn plant_inode(
    k: &Kernel,
    ctx: &OperationContext,
    path: &str,
    kind: u8,
    target: Option<&str>,
) -> Result<SysSetAttrResult, KernelError> {
    k.sys_setattr(
        path,
        ctx,
        i32::from(kind),
        "",
        None,
        None,
        None,
        "",
        &ctx.zone_id,
        false,
        if kind == DT_STREAM {
            a2a::MAILBOX_STREAM_CAPACITY
        } else {
            0
        },
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        target,
        None,
        None,
    )
}

#[test]
fn metadata_creation_keeps_the_authorized_store_across_a_remount() {
    use kernel::meta_store::{LocalMetaStore, MetaStore};
    use kernel::vfs_router::{canonicalize_mount_path, RouteResult, VFSRouter};
    use kernel::{Permission, PermissionProvider};

    // The permission callback is the boundary between routing and mutation.
    // Replace the mount there so the test needs neither timing nor sleeps.
    struct Remount {
        router: Arc<VFSRouter>,
        original: Arc<dyn MetaStore>,
        replacement: Arc<dyn MetaStore>,
    }

    impl PermissionProvider for Remount {
        fn check(
            &self,
            _path: &str,
            route: Option<&RouteResult>,
            permission: Permission,
            ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            assert!(matches!(permission, Permission::Write));
            let selected = route.unwrap().metastore.as_ref().unwrap();
            assert!(Arc::ptr_eq(selected, &self.original));
            self.router.install_metastore(
                &canonicalize_mount_path("/", &ctx.zone_id),
                self.replacement.clone(),
            );
            Ok(())
        }
    }

    let ctx = OperationContext::new("owner", "lab", false, Some("win-ai"), false);
    for (kind, target) in [(DT_DIR, None), (DT_LINK, Some("/other")), (DT_STREAM, None)] {
        let k = Kernel::new();
        let router = k.vfs_router_arc();
        let original: Arc<dyn MetaStore> = Arc::new(LocalMetaStore::in_memory().unwrap());
        let replacement: Arc<dyn MetaStore> = Arc::new(LocalMetaStore::in_memory().unwrap());
        router.add_mount("/", &ctx.zone_id, None, false);
        let key = canonicalize_mount_path("/", &ctx.zone_id);
        router.install_metastore(&key, original.clone());
        k.set_permission_provider(Arc::new(Box::new(Remount {
            router: router.clone(),
            original: original.clone(),
            replacement: replacement.clone(),
        })));
        let path = "/entry";
        assert!(plant_inode(&k, &ctx, path, kind, target).unwrap().created);
        let current = router.try_route(path, &ctx.zone_id).unwrap().unwrap();
        assert!(Arc::ptr_eq(
            current.metastore.as_ref().unwrap(),
            &replacement
        ));
        assert_eq!(original.get(path).unwrap().unwrap().entry_type, kind);
        assert!(replacement.get(path).unwrap().is_none());
    }
}

#[test]
fn malformed_participants_and_non_stream_sentinels_do_not_provision() {
    let k = CountingKernel::new();
    let ctx = provisioning_ctx();
    for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
        assert!(ensure_conversation(&k, &ctx, "win-ai", bad).is_err());
        assert!(ensure_conversation(&k, &ctx, bad, "mac-ai").is_err());
    }
    let path = conversation_transcript_path(&conversation_id("win-ai", "mac-ai"));
    plant_inode(&k.inner, &ctx, &path, DT_REG, None).unwrap();
    assert!(ensure_conversation(&k, &ctx, "win-ai", "mac-ai").is_err());
    assert_eq!(k.setattrs(), 0);
    assert_eq!(stat(&k.inner, &path).entry_type, DT_REG);
    assert!(plant_inode(&k.inner, &ctx, &path, DT_LINK, Some("/another")).is_err());
    assert_eq!(stat(&k.inner, &path).entry_type, DT_REG);
}

#[test]
fn wrong_index_cannot_publish_a_completion_sentinel() {
    let alias = agent_conversation_link_path("win-ai", "mac-ai");
    let path = conversation_transcript_path(&conversation_id("win-ai", "mac-ai"));
    for (kind, target) in [(DT_LINK, Some("/another")), (DT_DIR, None)] {
        let k = Kernel::new();
        plant_inode(&k, &provisioning_ctx(), &alias, kind, target).unwrap();
        assert!(ensure_conversation(&k, &provisioning_ctx(), "win-ai", "mac-ai").is_err());
        assert!(k
            .try_stat(&path, contracts::ROOT_ZONE_ID)
            .unwrap()
            .is_none());
        let original = stat(&k, &alias);
        assert_eq!(original.entry_type, kind);
        assert_eq!(original.link_target.as_deref(), target);
    }
}

#[test]
fn either_side_can_finish_an_interrupted_second_index() {
    let first = agent_conversation_link_path("win-ai", "mac-ai");
    let second = agent_conversation_link_path("mac-ai", "win-ai");
    let cid = conversation_id("win-ai", "mac-ai");
    let transcript = conversation_transcript_path(&cid);
    let root = a2a::conversation_root_path(&cid);
    let ctx = provisioning_ctx();
    let mut k = CountingKernel {
        interrupted_path: Some(second.clone()),
        ..CountingKernel::new()
    };

    assert!(ensure_conversation(&k, &ctx, "win-ai", "mac-ai").is_err());
    assert_eq!(stat(&k.inner, &first).entry_type, DT_LINK);
    for path in [&second, &transcript] {
        assert!(k.try_stat(path, &ctx.zone_id).unwrap().is_none());
    }

    k.interrupted_path = None;
    ensure_conversation(&k, &ctx, "mac-ai", "win-ai").unwrap();
    for path in [&first, &second] {
        let link = stat(&k.inner, path);
        assert_eq!(link.entry_type, DT_LINK);
        assert_eq!(link.link_target.as_deref(), Some(root.as_str()));
    }
    assert_eq!(stat(&k.inner, &transcript).entry_type, DT_STREAM);
    k.reset();
    ensure_conversation(&k, &ctx, "win-ai", "mac-ai").unwrap();
    assert_eq!(k.setattrs(), 0);
}

#[test]
fn unavailable_transcript_observation_precedes_any_provisioning() {
    let kernel = CountingKernel {
        stat_unavailable: true,
        ..CountingKernel::new()
    };
    assert!(ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai").is_err());
    assert_eq!(kernel.setattrs.load(Ordering::Relaxed), 0);
}

#[allow(clippy::too_many_arguments)]
impl KernelSyscall for CountingKernel {
    fn sys_setattr(
        &self,
        path: &str,
        ctx: &OperationContext,
        entry_type: i32,
        backend_name: &str,
        backend: Option<Arc<dyn kernel::abc::object_store::ObjectStore>>,
        metastore: Option<Arc<dyn kernel::meta_store::MetaStore>>,
        raft_backend: Option<Box<dyn std::any::Any + Send + Sync>>,
        io_profile: &str,
        zone_id: &str,
        is_external: bool,
        capacity: usize,
        read_fd: Option<i32>,
        write_fd: Option<i32>,
        mime_type: Option<&str>,
        modified_at_ms: Option<i64>,
        content_id: Option<&str>,
        size: Option<u64>,
        version: Option<u32>,
        created_at_ms: Option<i64>,
        link_target: Option<&str>,
        source: Option<&str>,
        remote_metastore: Option<Arc<dyn kernel::meta_store::MetaStore>>,
    ) -> Result<SysSetAttrResult, KernelError> {
        self.setattrs.fetch_add(1, Ordering::Relaxed);
        if self.interrupted_path.as_deref() == Some(path) {
            return Err(KernelError::WouldBlock("index interrupted".into()));
        }
        self.inner.sys_setattr(
            path,
            ctx,
            entry_type,
            backend_name,
            backend,
            metastore,
            raft_backend,
            io_profile,
            zone_id,
            is_external,
            capacity,
            read_fd,
            write_fd,
            mime_type,
            modified_at_ms,
            content_id,
            size,
            version,
            created_at_ms,
            link_target,
            source,
            remote_metastore,
        )
    }

    // Everything else forwards untouched — only the write-shaped call is counted.
    fn sys_read(
        &self,
        path: &str,
        ctx: &OperationContext,
        timeout_ms: u64,
        offset: u64,
    ) -> Result<SysReadResult, KernelError> {
        // Model the WAL retention floor while keeping real kernel frame I/O.
        let floor = self.read_floor.load(Ordering::Relaxed);
        if offset < floor as u64 {
            return Err(KernelError::StreamTruncated(floor, offset as usize));
        }
        let mut result =
            KernelSyscall::sys_read(&self.inner, path, ctx, timeout_ms, offset - floor as u64)?;
        result.stream_next_offset = result.stream_next_offset.map(|next| next + floor);
        Ok(result)
    }
    fn sys_write<'a>(
        &self,
        path: &str,
        ctx: &OperationContext,
        content: &[u8],
        mode: impl Into<kernel::kernel::syscall::WriteMode<'a>>,
    ) -> Result<SysWriteResult, KernelError> {
        KernelSyscall::sys_write(&self.inner, path, ctx, content, mode)
    }
    fn sys_unlink(
        &self,
        path: &str,
        ctx: &OperationContext,
        recursive: bool,
    ) -> Result<SysUnlinkResult, KernelError> {
        KernelSyscall::sys_unlink(&self.inner, path, ctx, recursive)
    }
    fn try_stat(&self, path: &str, zone_id: &str) -> Result<Option<StatResult>, KernelError> {
        if self.stat_unavailable {
            return Err(KernelError::WouldBlock("replica is behind".into()));
        }
        self.inner.try_stat(path, zone_id)
    }
    fn sys_stat(&self, path: &str, zone_id: &str) -> Option<StatResult> {
        KernelSyscall::sys_stat(&self.inner, path, zone_id)
    }
    fn sys_rename(
        &self,
        old_path: &str,
        new_path: &str,
        ctx: &OperationContext,
    ) -> Result<SysRenameResult, KernelError> {
        KernelSyscall::sys_rename(&self.inner, old_path, new_path, ctx)
    }
    fn sys_copy(
        &self,
        src_path: &str,
        dst_path: &str,
        ctx: &OperationContext,
    ) -> Result<SysCopyResult, KernelError> {
        KernelSyscall::sys_copy(&self.inner, src_path, dst_path, ctx)
    }
    fn sys_lock(
        &self,
        path: &str,
        lock_id: &str,
        max_holders: u32,
        ttl_secs: u64,
        holder_info: &str,
    ) -> Result<Option<String>, KernelError> {
        KernelSyscall::sys_lock(
            &self.inner,
            path,
            lock_id,
            max_holders,
            ttl_secs,
            holder_info,
        )
    }
    fn sys_unlock(&self, path: &str, lock_id: &str, force: bool) -> Result<bool, KernelError> {
        KernelSyscall::sys_unlock(&self.inner, path, lock_id, force)
    }
    fn sys_readdir(
        &self,
        parent_path: &str,
        zone_id: &str,
        is_admin: bool,
        opts: ReaddirOpts,
    ) -> Vec<(String, u8)> {
        KernelSyscall::sys_readdir(&self.inner, parent_path, zone_id, is_admin, opts)
    }
    fn sys_watch(&self, pattern: &str, timeout_ms: u64) -> Option<FileEvent> {
        KernelSyscall::sys_watch(&self.inner, pattern, timeout_ms)
    }
}

fn receiver_ctx(name: Option<&str>) -> OperationContext {
    let mut ctx = OperationContext::new("owner", "root", false, name, false);
    ctx.subject_type = "agent".into();
    ctx.subject_id = ctx.agent_id.clone();
    ctx
}

#[test]
fn receiver_reconciles_contacts_before_sleep_and_after_timeout() {
    let kernel = Kernel::new();
    kernel.vfs_router_arc().add_mount("/", "root", None, false);
    let ctx = receiver_ctx(Some("a"));
    let receiver = a2a::Receiver::claim(&kernel, &ctx, 60).unwrap().unwrap();
    assert!(receiver.peers(&[], 0).unwrap().is_empty());
    ensure_conversation(&kernel, &provisioning_ctx(), "b", "c").unwrap();
    assert!(receiver.peers(&[], 0).unwrap().is_empty());
    ensure_conversation(&kernel, &provisioning_ctx(), "b", "a").unwrap();
    let first = receiver.peers(&[], 1).unwrap();
    assert_eq!(first, ["b"]);
    assert_eq!(receiver.peers(&first, 1).unwrap(), first);
    ensure_conversation(&kernel, &provisioning_ctx(), "a", "c").unwrap();
    assert_eq!(receiver.peers(&first, 1).unwrap(), ["b", "c"]);
    assert!(receiver.release().unwrap());
}

#[test]
fn one_actor_seat_spans_all_contacts_and_excludes_legacy_receivers() {
    let kernel = Kernel::new();
    kernel.vfs_router_arc().add_mount("/", "root", None, false);
    let a = receiver_ctx(Some("a"));
    let b = receiver_ctx(Some("b"));
    let legacy = "/agents/a/receiver.lock";
    let claim = |ctx| a2a::Receiver::claim(&kernel, ctx, 60).unwrap();
    for name in [
        None,
        Some(""),
        Some(".."),
        Some("a/b"),
        Some("b\\a"),
        Some("b\0x"),
    ] {
        assert!(a2a::Receiver::claim(&kernel, &receiver_ctx(name), 60).is_err());
    }
    let old = kernel.sys_lock(legacy, "", 1, 60, "v1").unwrap().unwrap();
    assert!(claim(&a).is_none());
    assert!(kernel.sys_unlock(legacy, &old, false).unwrap());
    let workspace = "/agents/a/workspace/build";
    let unrelated = kernel
        .sys_lock(workspace, "", 1, 60, "build")
        .unwrap()
        .unwrap();
    // Using the whole actor directory would conflict with this unrelated
    // holder. Keep the common advisory seat usable in both directions.
    assert!(kernel
        .sys_lock("/agents/a", "", 1, 60, "parent")
        .unwrap()
        .is_none());
    let receiver = claim(&a).unwrap();
    assert!(kernel.sys_unlock(workspace, &unrelated, false).unwrap());
    let concurrent = kernel
        .sys_lock(workspace, "", 1, 60, "build")
        .unwrap()
        .unwrap();
    assert!(kernel.sys_unlock(workspace, &concurrent, false).unwrap());
    assert!(receiver.renew(60).unwrap());
    assert!(claim(&a).is_none());
    assert!(kernel.sys_lock(legacy, "", 1, 60, "v1").unwrap().is_none());
    let other = claim(&b).unwrap();
    for peer in ["b", "c"] {
        ensure_conversation(&kernel, &provisioning_ctx(), "a", peer).unwrap();
        assert_eq!(
            stat(&kernel, &agent_conversation_link_path("a", peer)).entry_type,
            DT_LINK
        );
    }
    assert!(kernel.try_stat(legacy, "root").unwrap().is_none());
    assert!(receiver.next("../b", 0).is_err());
    assert!(receiver.next("a", 0).is_err());
    assert!(receiver.release().unwrap());
    assert!(claim(&a).unwrap().release().unwrap());
    assert!(other.release().unwrap());
}

/// Each direction has a distinct lock name even though both indexes name
/// the same conversation root.
#[test]
fn receiver_lock_keys_do_not_follow_index_links() {
    let k = Kernel::new();
    ensure_conversation(&k, &provisioning_ctx(), "win-ai", "mac-ai").unwrap();
    let a = agent_conversation_link_path("win-ai", "mac-ai");
    let b = agent_conversation_link_path("mac-ai", "win-ai");
    let root = stat(&k, &a).link_target.unwrap();
    assert_eq!(stat(&k, &b).link_target.as_ref(), Some(&root));
    let acquire = |path| k.sys_lock(path, "", 1, 60, "receiver").unwrap();
    let first = acquire(&a).unwrap();
    assert!(acquire(&a).is_none());
    let reverse = acquire(&b).unwrap();
    let shared = acquire(&root).unwrap();
    for (path, token) in [(&a, first), (&b, reverse), (&root, shared)] {
        assert!(k.sys_unlock(path, &token, false).unwrap());
    }
}

/// A rolling rename of the receiver lease would permit two owners. A directory
/// lease also excludes child leases held by unrelated users of the index.
#[test]
fn directory_lease_contends_with_children_but_not_the_legacy_receiver_key() {
    let k = Kernel::new();
    let dir = "/agents/win-ai/conversations";
    let legacy = "/agents/win-ai/receiver.lock";
    let a = agent_conversation_link_path("win-ai", "mac-ai");
    let b = agent_conversation_link_path("mac-ai", "win-ai");
    let lock = |path, owner| k.sys_lock(path, "", 1, 60, owner).unwrap();
    let old = lock(legacy, "old").unwrap();
    let new = lock(dir, "new").unwrap();
    assert!(lock(dir, "second").is_none());
    assert!(lock(&a, "child").is_none());
    let reverse = lock(&b, "peer").unwrap();
    ensure_conversation(&k, &provisioning_ctx(), "win-ai", "mac-ai").unwrap();
    assert_eq!(stat(&k, &a).entry_type, DT_LINK);
    assert!(k.sys_unlock(dir, &new, false).unwrap());
    let child = lock(&a, "child").unwrap();
    assert!(lock(dir, "new").is_none());
    assert!(k.sys_unlock(&a, &child, false).unwrap());
    assert!(k.sys_unlock(&b, &reverse, false).unwrap());
    assert!(k.sys_unlock(legacy, &old, false).unwrap());
}

#[test]
fn discover_the_index_then_watch_the_canonical_transcript() {
    use kernel::kernel::convenience::KernelConvenience;
    use std::ops::ControlFlow;

    let k = Kernel::new();
    k.vfs_router_arc().add_mount("/", "root", None, false);
    let ctx = provisioning_ctx();
    let index = agent_conversation_link_path("win-ai", "mac-ai");
    let cid = conversation_id("win-ai", "mac-ai");
    let path = conversation_transcript_path(&cid);
    let scan = || k.try_stat(&index, "root").unwrap();

    let discovery = k.watch_with_recheck("/agents/win-ai/conversations/*", 0, || {
        assert!(scan().is_none());
        ensure_conversation(&k, &ctx, "mac-ai", "win-ai").unwrap();
        None::<()>
    });
    assert!(matches!(discovery, ControlFlow::Continue(Some(event)) if event.path() == index));
    let root = k
        .watch_with_recheck("/agents/win-ai/conversations/*", 0, scan)
        .break_value()
        .unwrap()
        .link_target
        .unwrap();
    assert_eq!(root, format!("{CONVERSATIONS_BASE}/{cid}"));

    let wake = k.watch_with_recheck(&path, 0, || {
        KernelConvenience::write(&k, &path, &ctx, b"message", 0).unwrap();
        None::<()>
    });
    assert!(matches!(wake, ControlFlow::Continue(Some(event)) if event.path() == path));
    let frame = KernelConvenience::read(&k, &path, &ctx, 0, 0).unwrap();
    assert_eq!(frame.data.unwrap(), b"message");
}

#[test]
fn tier_two_write_appends_and_wakes_a_blocking_transcript_read() {
    use kernel::kernel::convenience::KernelConvenience;
    use std::time::{Duration, Instant};

    let k = Kernel::new();
    k.vfs_router_arc().add_mount("/", "root", None, false);
    let ctx = provisioning_ctx();
    ensure_conversation(&k, &ctx, "win-ai", "mac-ai").unwrap();
    let path = conversation_transcript_path(&conversation_id("win-ai", "mac-ai"));
    assert_eq!(stat(&k, &path).entry_type, DT_STREAM);
    let first = std::thread::scope(|scope| {
        let reader = scope.spawn(|| KernelConvenience::read(&k, &path, &ctx, 5000, 0).unwrap());
        let deadline = Instant::now() + Duration::from_secs(3);
        while k.stream_parked_readers(&path, "root") == 0 {
            assert!(Instant::now() < deadline, "reader did not park");
            std::thread::yield_now();
        }
        assert!(
            KernelConvenience::write(&k, &path, &ctx, b"first", 0)
                .unwrap()
                .hit
        );
        reader.join().unwrap()
    });
    assert_eq!(first.data.unwrap(), b"first");
    let next = first.stream_next_offset.unwrap();
    assert!(
        KernelConvenience::write(&k, &path, &ctx, b"second", 0)
            .unwrap()
            .hit
    );
    let second = KernelConvenience::read(&k, &path, &ctx, 0, u64::try_from(next).unwrap()).unwrap();
    assert_eq!(second.data.unwrap(), b"second");
    assert!(second.stream_next_offset.unwrap() > next);
    let replay = KernelConvenience::read(&k, &path, &ctx, 0, 0).unwrap();
    assert_eq!(replay.data.unwrap(), b"first");
}

/// Each index is a DT_LINK to the same conversation root. Check both the
/// stored type and the raw target so a non-link at the right name fails.
#[test]
fn chat_list_entry_names_the_shared_conversation() {
    let kernel = Kernel::new();
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai")
        .expect("provision conversation");

    let cid = conversation_id("win-ai", "mac-ai");
    let expected_target = format!("{CONVERSATIONS_BASE}/{cid}");

    // Each side's entry is named after the OTHER participant — that is what
    // makes the directory listable into peers rather than into hashes.
    for (name, peer) in [("win-ai", "mac-ai"), ("mac-ai", "win-ai")] {
        let alias = agent_conversation_link_path(name, peer);
        assert_eq!(
            alias,
            format!("/agents/{name}/conversations/{peer}"),
            "the chat-list leaf must be the peer's name, not the cid"
        );
        let meta = stat(&kernel, &alias);
        assert_eq!(
            meta.entry_type, DT_LINK,
            "{alias} must be a DT_LINK (got entry_type={}) — the index POINTS into the \
             flat conversation store rather than copying it",
            meta.entry_type
        );
        // The target IS asserted now, and that is the point of the type change: it
        // lives in metadata, which a bare kernel keeps. The previous shape wrote it as
        // CONTENT, and this very test could not assert it, because a kernel with no
        // content store does not give the bytes back. A pointer whose destination is
        // unreadable exactly where the index is readable was the defect.
        assert_eq!(
            meta.link_target.as_deref(),
            Some(expected_target.as_str()),
            "{alias} must point at the flat conversation root"
        );
    }
}

/// Both participants are indexed — a conversation is not owned by whoever
/// provisioned it, so indexing only the caller would leave the peer unable to
/// find it by listing its own chat list.
#[test]
fn both_participants_are_indexed_whichever_side_provisions() {
    // Provision from each side in turn; the peer's index must appear either way.
    for (caller, peer) in [("win-ai", "mac-ai"), ("mac-ai", "win-ai")] {
        let kernel = Kernel::new();
        ensure_conversation(&kernel, &provisioning_ctx(), caller, peer)
            .expect("provision conversation");
        // Each participant's entry is named after the OTHER one, so the pair is
        // walked in both directions rather than reusing a single name.
        for (owner, other) in [(caller, peer), (peer, caller)] {
            let alias = agent_conversation_link_path(owner, other);
            assert_eq!(
                stat(&kernel, &alias).entry_type,
                DT_LINK,
                "provisioning from {caller} must still index {owner}'s conversation with {other}"
            );
        }
    }
}

/// The transcript is a DT_STREAM, and the gate recognises it as an A2A mailbox.
///
/// The second half is the integration invariant: what we PROVISION must be what
/// the fail-closed predicate ADMITS, or the `from`-guarantee silently skips the
/// very logs this creates.
#[test]
fn transcript_is_a_stream_the_gate_recognises() {
    let kernel = Kernel::new();
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai")
        .expect("provision conversation");

    let cid = conversation_id("win-ai", "mac-ai");
    let transcript = conversation_transcript_path(&cid);

    assert_eq!(
        stat(&kernel, &transcript).entry_type,
        DT_STREAM,
        "{transcript} must be a DT_STREAM — an append-only log, not a plain file"
    );
    assert!(
        is_conversation_transcript_path(&transcript),
        "the path we provision must be admitted by the fail-closed gate: {transcript}"
    );
}

/// Every parent directory is materialised, so the chat list can be listed.
///
/// `setattr_create_link` validates its target and puts the row; it does NOT
/// create parents. Without the explicit dirent layer the DT_LINK lands under a
/// directory nothing can `readdir` — and being listable is the entire point of
/// the index, so a missing parent is a silent loss of the feature rather than
/// an error.
#[test]
fn the_directory_layer_is_materialised() {
    let kernel = Kernel::new();
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai")
        .expect("provision conversation");

    let cid = conversation_id("win-ai", "mac-ai");
    for dir in [
        CONVERSATIONS_BASE.to_string(),
        format!("{CONVERSATIONS_BASE}/{cid}"),
        "/agents".to_string(),
        "/agents/win-ai".to_string(),
        "/agents/win-ai/conversations".to_string(),
        "/agents/mac-ai/conversations".to_string(),
    ] {
        assert_eq!(
            stat(&kernel, &dir).entry_type,
            DT_DIR,
            "{dir} must be a directory so its children are listable"
        );
    }
}

/// Provisioning twice is a no-op, and the two participants derive the SAME
/// conversation from opposite argument orders.
///
/// Both halves matter for a send that races: each side calls this with itself
/// first, so an order-sensitive id would create two conversations and each peer
/// would write into a log the other never reads.
#[test]
fn provisioning_is_idempotent_and_order_free() {
    let kernel = Kernel::new();
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai").expect("first provision");
    ensure_conversation(&kernel, &provisioning_ctx(), "mac-ai", "win-ai")
        .expect("reversed order must be a no-op");
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai")
        .expect("repeat must be a no-op");

    let cid = conversation_id("win-ai", "mac-ai");
    assert_eq!(
        cid,
        conversation_id("mac-ai", "win-ai"),
        "the pair is unordered — both sides must land on one conversation"
    );
    assert_eq!(
        stat(&kernel, &conversation_transcript_path(&cid)).entry_type,
        DT_STREAM,
        "the transcript must survive re-provisioning unchanged"
    );
}

/// An existing conversation must SHORT-CIRCUIT, not re-walk the tree.
///
/// A sender calls this on every send, and each step inside is individually
/// idempotent — so "it still returns Ok" holds with or without the early
/// return and proves nothing about it. What the early return actually changes
/// IS observable: once the transcript exists, the function stops looking at
/// anything else. Deleting a chat-list link and watching it stay deleted is
/// exactly that difference, and it is the only cheap way to assert the hot
/// path does not pay eleven `sys_setattr` round trips per message.
///
/// It also pins the trade-off honestly rather than leaving it in a comment.
/// The early return is sound against an INTERRUPTED create — the transcript is
/// written last, so its presence implies the directories and both links — but
/// it does NOT repair a structure damaged afterwards. Nothing deletes these
/// entries in practice; if something ever starts to, this test is where that
/// assumption is written down and will fail.
#[test]
fn an_existing_conversation_short_circuits_instead_of_rewalking() {
    let kernel = CountingKernel::new();

    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai").expect("first provision");
    let building = kernel.setattrs();
    assert!(
        building > 1,
        "the first call must actually build the structure, got {building} setattr(s)"
    );

    kernel.reset();
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai")
        .expect("second provision");

    assert_eq!(
        kernel.setattrs(),
        0,
        "a conversation that already exists must cost ZERO setattr — one sys_stat \
         and out. A sender calls this on every send, so without the early return \
         each message re-walks the whole structure ({building} syscalls) to \
         re-establish what the first send already built."
    );
}

/// The reader register is NOT created here — its absence is what means
/// "start at offset 0" for a brand-new participant.
///
/// Pinned because the opposite is the tempting mistake: seeding an empty
/// register looks tidier, but a register carries the holder and lease of
/// whoever is actually consuming, and only that process can fill those in. A
/// pre-seeded empty one is indistinguishable from a live consumer that has read
/// nothing, which is exactly the ambiguity the register exists to remove.
#[test]
fn the_reader_register_is_left_to_the_consumer() {
    let kernel = Kernel::new();
    ensure_conversation(&kernel, &provisioning_ctx(), "win-ai", "mac-ai")
        .expect("provision conversation");

    let cid = conversation_id("win-ai", "mac-ai");
    let reader = conversation_reader_path(&cid, "win-ai");
    assert!(
        kernel.sys_stat(&reader, contracts::ROOT_ZONE_ID).is_none(),
        "{reader} must not be pre-created — absence is what reads as offset 0"
    );
}

/// A cluster provisioned before the wire could carry a link target holds DT_REG
/// chat-list entries, and an entry type is immutable — so the new provisioner must
/// treat one as already indexed rather than fail, and the shared reader must still
/// resolve it. Failing here would strand every conversation such a cluster already has.
#[test]
fn a_legacy_entry_without_content_survives_reprovisioning() {
    let kernel = Kernel::new();
    let ctx = provisioning_ctx();

    // A legacy node could leave this entry behind even when its content write missed.
    let cid = conversation_id("win-ai", "mac-ai");
    let target = format!("{CONVERSATIONS_BASE}/{cid}");
    let alias = agent_conversation_link_path("win-ai", "mac-ai");
    kernel
        .sys_setattr(
            &alias,
            &ctx,
            DT_REG as i32,
            "",
            None,
            None,
            None,
            "",
            kernel::ROOT_ZONE_ID,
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
            None,
            None,
            None,
        )
        .expect("plant a legacy plain entry");
    assert!(
        KernelSyscall::sys_write(&kernel, &alias, &ctx, target.as_bytes(), 0).is_err(),
        "a kernel without content storage must report a failed body write"
    );

    // Provisioning again must NOT fail on it — re-typing is impossible, so the only
    // alternative to tolerance is a permanent error on a conversation that works.
    ensure_conversation(&kernel, &ctx, "win-ai", "mac-ai")
        .expect("a pre-existing plain entry must not break provisioning");
    assert_eq!(
        stat(&kernel, &alias).entry_type,
        DT_REG,
        "the legacy entry keeps its type — an entry type cannot be changed"
    );

    // And here is the defect the type change removes, shown rather than argued: on a
    // kernel with NO content store the legacy body is gone, so the entry names a
    // conversation whose location cannot be recovered. The pointer exists and its
    // destination does not.
    assert_eq!(
        a2a::conversation_root_of(&kernel, &ctx, &alias),
        None,
        "a legacy plain entry cannot resolve where bytes are dropped — that is why the          index moved into metadata"
    );

    // The new shape, same kernel, same absence of a content store: it resolves.
    let fresh = agent_conversation_link_path("win-ai", "other-ai");
    ensure_conversation(&kernel, &ctx, "win-ai", "other-ai").expect("provision a second pair");
    let fresh_cid = conversation_id("win-ai", "other-ai");
    assert_eq!(
        a2a::conversation_root_of(&kernel, &ctx, &fresh).as_deref(),
        Some(format!("{CONVERSATIONS_BASE}/{fresh_cid}").as_str()),
        "a DT_LINK resolves from metadata, which survives where content does not"
    );
}
