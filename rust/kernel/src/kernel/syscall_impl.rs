//! Tier 1 syscall IMPLEMENTATIONS — see `syscall.rs` for contracts,
//! `convenience.rs` for Tier 2.
//!
//! File I/O syscalls: `sys_read`, `sys_write`, `sys_stat`,
//! `sys_unlink`, `sys_rename`, `sys_copy`.
//!
//! Also hosts the optimized inherent bodies for the Tier 2 `access`,
//! `mkdir`, and `rmdir` overrides — reached by Rust callers via
//! `KernelConvenience`. `rmdir` is additionally invoked in-kernel by
//! the `sys_unlink` DT_DIR branch.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::dispatch::{
    DeleteHookCtx, FileEventType, HookContext, HookIdentity, Permission, RenameHookCtx,
    WriteHookCtx,
};
use crate::lock_manager::{LockManager, LockMode};
use crate::meta_store::{FileMetadata, DT_DIR, DT_MOUNT, DT_PIPE, DT_REG, DT_STREAM};

use super::{
    pre_image, validate_path_fast, Kernel, KernelError, OperationContext, SysCopyResult,
    SysMkdirResult, SysReadResult, SysRenameResult, SysRmdirResult, SysUnlinkResult,
    SysWriteResult,
};

fn read_metadata(
    store: Option<&dyn crate::meta_store::MetaStore>,
    path: &str,
) -> Result<Option<FileMetadata>, KernelError> {
    let Some(store) = store else {
        return Ok(None);
    };
    store
        .get(path)
        .map_err(|error| KernelError::from_metastore(&error, error.to_string()))
}

use super::file_mount::{file_publisher, open_read_view, BatchFileViews};
use super::peer_content::remote_content_origin;
use super::readdir::DirectoryScan;
use crate::abc::object_store::FileReadView;
use crate::core::vfs_router::{PathLocation, RemoteMountPath, RouteResult};

struct ReadMount {
    // A declared route owns its entire visible suffix. Standalone cross-zone
    // routing can enter another zone through a more specific host mount.
    declared_namespace: bool,
    route: RouteResult,
    view: Option<Arc<dyn FileReadView>>,
}

impl ReadMount {
    fn ancestor_route(&self) -> Option<&RouteResult> {
        self.declared_namespace.then_some(&self.route)
    }

    fn metadata(&self, path: &str) -> Result<Option<FileMetadata>, KernelError> {
        match &self.view {
            Some(view) => view
                .metadata(path)
                .map_err(|error| KernelError::from_metastore(&error, error.to_string())),
            None => read_metadata(self.route.metastore.as_deref(), path),
        }
    }
}

fn materialize_reference_directory(
    route: &crate::vfs_router::RouteResult,
    parents: bool,
    exist_ok: bool,
) -> Result<(), KernelError> {
    use crate::abc::object_store::StorageError;
    let Some(backend) = route.namespace_backend() else {
        return Ok(());
    };
    if backend.resolve_physical_path(&route.backend_path).is_none() {
        return Ok(());
    }
    match backend.mkdir(&route.backend_path, parents, exist_ok) {
        Ok(()) => Ok(()),
        Err(StorageError::IOError(error))
            if exist_ok
                && error.kind() == std::io::ErrorKind::AlreadyExists
                && backend
                    .stat(&route.backend_path)
                    .is_ok_and(|metadata| metadata.is_dir) =>
        {
            Ok(())
        }
        Err(error) => Err(KernelError::IOError(format!(
            "create reference directory: {error:?}"
        ))),
    }
}

/// Per-request resolved state produced by Phase A of `sys_read` (batch path).
/// Kept file-private; callers only see the final `Vec<Result<…>>`.
/// `entry` is `None` when the metastore has no record yet; Phase B
/// falls back to `sys_read_single` which retries the backend directly.
struct ResolvedRead {
    mount: ReadMount,
    entry: Option<FileMetadata>,
}

#[derive(Eq, Hash, PartialEq)]
struct ReadGroup<'a> {
    mount: String,
    content_id: &'a str,
    path: Option<&'a str>,
    range: contracts::FileRange,
    store: usize,
    backend: usize,
}

impl ResolvedRead {
    fn group_key<'a>(
        &self,
        req: &'a crate::kernel::ReadRequest,
        content_id: &'a str,
    ) -> ReadGroup<'a> {
        let published = self.mount.view.is_some();
        // A publication can bind the same imported handle to different bodies by path.
        // A native object name is also relative to its serving path and writer.
        ReadGroup {
            mount: self.mount.route.mount_point.clone(),
            content_id,
            path: (published || !self.mount.route.is_cas).then_some(req.path.as_str()),
            range: if published {
                req.range()
            } else {
                contracts::FileRange::WHOLE
            },
            store: self
                .mount
                .route
                .metastore
                .as_ref()
                .map_or(0, |s| Arc::as_ptr(s).cast::<()>() as usize),
            backend: self
                .mount
                .route
                .backend
                .as_ref()
                .map_or(0, |b| Arc::as_ptr(b).cast::<()>() as usize),
        }
    }
}

/// Build a per-consumer `SysReadResult` from the lead request's shared result.
///
/// The window is relative to the bytes loaded by the shared read.
///
/// `consumer_meta` is the consumer path's own `FileMetadata` snapshot.
/// We use it for the per-path `content_id`, `gen`, and `entry_type` so
/// CAS-deduplicated or metadata-only-copied paths sharing a content hash
/// still receive their *own* generation/content_id rather than the
/// lead's. The shared payload is the only thing borrowed from the lead.
fn clone_read_result(
    shared: &Result<SysReadResult, KernelError>,
    window: contracts::FileRange,
    consumer_meta: Option<&FileMetadata>,
) -> Result<SysReadResult, KernelError> {
    match shared {
        Err(e) => Err(e.clone()),
        Ok(src) => {
            let data = src
                .data
                .as_ref()
                .map(|bytes| read_window(bytes, window).to_vec());
            // Per-consumer metadata when available; fall back to lead's
            // values only when the consumer's metadata is missing (cold
            // PAS-mount path read).
            let (content_id, gen, entry_type) = match consumer_meta {
                Some(m) => (
                    m.content_id.clone(),
                    m.gen,
                    if m.entry_type == 0 {
                        src.entry_type
                    } else {
                        m.entry_type
                    },
                ),
                None => (src.content_id.clone(), src.gen, src.entry_type),
            };
            Ok(SysReadResult {
                data,
                post_hook_needed: src.post_hook_needed,
                content_id,
                gen,
                entry_type,
                stream_next_offset: src.stream_next_offset,
            })
        }
    }
}

fn read_window(bytes: &[u8], range: contracts::FileRange) -> &[u8] {
    let span = range.within(bytes.len() as u64);
    &bytes[span.start as usize..span.end as usize]
}

fn take_read_window(bytes: Vec<u8>, range: contracts::FileRange) -> Vec<u8> {
    let window = read_window(&bytes, range);
    if window.len() == bytes.len() {
        bytes
    } else {
        window.to_vec()
    }
}

mod shared_read;
pub use shared_read::{MountedFileRead, PreparedRead};

enum ReadSource {
    Native(String, crate::abc::meta_store::NativeReadSources),
    Mounted(RemoteMountPath, ReadCursor),
}
type SelectSource<'a, T> = &'a dyn Fn(&str, ReadSource) -> Result<T, KernelError>;

enum ReadLocation<T> {
    Local(Result<RouteResult, KernelError>),
    Selected(T),
}

#[derive(Clone, Copy, PartialEq)]
enum ReadMode {
    Single,
    Batch,
    Device(std::num::NonZeroU64),
}

#[derive(Clone, Copy)]
struct ReadCursor {
    hops: u8,
    timeout_ms: u64,
    range: contracts::FileRange,
    mode: ReadMode,
}

impl ReadCursor {
    fn follow(self, path: &str, kernel: &Kernel) -> Result<Self, KernelError> {
        if self.mode == ReadMode::Batch && kernel.read_batch_max_aggregate_bytes() < usize::MAX {
            return Err(KernelError::IOError(
                "sys_read cannot pre-bound a batch link target".into(),
            ));
        }
        let hops = self.hops.checked_sub(1).ok_or_else(|| {
            KernelError::PermissionDenied(format!("DT_LINK chain rejected (ELOOP) at {path}"))
        })?;
        Ok(Self { hops, ..self })
    }
}

fn device_path_error(path: &str) -> KernelError {
    KernelError::InvalidPath(format!(
        "{path} does not resolve to a registered native file"
    ))
}

fn finish_read_range(
    result: SysReadResult,
    range: contracts::FileRange,
) -> Result<SysReadResult, KernelError> {
    if matches!(result.entry_type, DT_PIPE | DT_STREAM) {
        return Ok(result);
    }
    let mut result = result;
    result.data = result.data.map(|bytes| take_read_window(bytes, range));
    Ok(result)
}

impl Kernel {
    /// Unified sys_read — accepts single or batch requests.
    ///
    /// Returns one `Result` per input request, preserving input order.
    /// `reqs.len() == 1` → fast path via `sys_read_single()`.
    /// `reqs.len() > 1` → Phase A (per-item auth + hooks) → Phase B (coalesce + rayon).
    pub fn sys_read(
        &self,
        reqs: &[crate::kernel::ReadRequest],
        ctx: &OperationContext,
    ) -> Vec<Result<SysReadResult, KernelError>> {
        if reqs.is_empty() {
            return Vec::new();
        }
        if reqs.len() == 1 {
            let req = &reqs[0];
            return vec![self.read_one(&req.path, ctx, req.timeout_ms, req.range())];
        }
        self.sys_read_batch_impl(reqs, ctx, None, ReadMode::Batch)
    }

    pub(super) fn read_one(
        &self,
        path: &str,
        ctx: &OperationContext,
        timeout_ms: u64,
        range: contracts::FileRange,
    ) -> Result<SysReadResult, KernelError> {
        self.read_path(
            path,
            ctx,
            ReadCursor {
                hops: 1,
                timeout_ms,
                range,
                mode: ReadMode::Single,
            },
            None,
        )
    }

    /// Full single-read with auth + hooks + DT_LINK follow.
    pub(crate) fn sys_read_single(
        &self,
        path: &str,
        ctx: &OperationContext,
        max_link_hops: u8,
        timeout_ms: u64,
        offset: u64,
    ) -> Result<SysReadResult, KernelError> {
        self.read_path(
            path,
            ctx,
            ReadCursor {
                hops: max_link_hops,
                timeout_ms,
                range: contracts::FileRange {
                    offset,
                    length: None,
                },
                mode: ReadMode::Single,
            },
            None,
        )
    }

    fn read_path<T: From<SysReadResult>>(
        &self,
        path: &str,
        ctx: &OperationContext,
        cursor: ReadCursor,
        native: Option<SelectSource<'_, T>>,
    ) -> Result<T, KernelError> {
        let not_found = || KernelError::FileNotFound(path.to_string());

        // 1. Validate
        validate_path_fast(path)?;

        // 1b. Trie-resolved virtual paths (§11 trie resolution)
        if self.trie.lookup(path).is_some() {
            return Err(not_found());
        }

        let declared_namespace = self.vfs_router.mount_namespace.get().is_some();
        let route = match self.admit_read_location(path, ctx, cursor, native)? {
            ReadLocation::Local(route) => route,
            ReadLocation::Selected(result) => return Ok(result),
        };
        let ancestor_route = route.as_ref().ok().filter(|_| declared_namespace);
        if let Some(target) =
            self.routed_directory_link_target(path, &ctx.zone_id, ancestor_route)?
        {
            return self.read_path(&target, ctx, cursor.follow(path, self)?, native);
        }

        let route = route?;
        self.check_unscoped_content_io(path, &route)?;
        let view = open_read_view(&route)?;
        self.sys_read_from_route(
            path,
            ctx,
            cursor,
            &ReadMount {
                route,
                view,
                declared_namespace,
            },
            native,
        )
    }

    /// Admit a visible spelling once and capture the selected mount or its remote continuation.
    fn admit_read_location<T: From<SysReadResult>>(
        &self,
        path: &str,
        ctx: &OperationContext,
        cursor: ReadCursor,
        select: Option<SelectSource<'_, T>>,
    ) -> Result<ReadLocation<T>, KernelError> {
        let location = self.locate_file_path(path, &ctx.zone_id);
        let location = location.map(|location| match location {
            PathLocation::Local(route) => {
                PathLocation::Local(route.map(|r| self.capture_metastore_route(r)))
            }
            remote => remote,
        });
        let location = match (location, select) {
            (Ok(PathLocation::Remote(mount)), Some(select)) => {
                Self::validate_metadata_access(path, ctx)?;
                return Ok(ReadLocation::Selected(select(
                    path,
                    ReadSource::Mounted(mount, cursor),
                )?));
            }
            (location, _) => location,
        };
        // A selection that names no route on this node is the answer: the
        // gate and the read hooks act on the route a read is served from.
        let route = match location? {
            PathLocation::Local(route) => route,
            PathLocation::Remote(_) => {
                return Err(KernelError::WouldBlock(
                    "read requires the published volume".into(),
                ))
            }
        };
        self.check_permission_with_route(path, route.as_ref(), Permission::Read, ctx)?;
        self.dispatch_read_hook(path, ctx)?;
        Ok(ReadLocation::Local(
            route.ok_or_else(|| KernelError::FileNotFound(path.into())),
        ))
    }

    /// Phase B fan-out read — routing + metastore + backend, no auth/hooks.
    ///
    /// Auth was already done in Phase A. DT_LINK targets force re-auth
    /// through the target path.
    fn sys_read_content_only(
        &self,
        path: &str,
        ctx: &OperationContext,
        mount: &ReadMount,
        range: contracts::FileRange,
    ) -> Result<SysReadResult, KernelError> {
        let not_found = || KernelError::FileNotFound(path.to_string());

        validate_path_fast(path)?;

        if self.trie.lookup(path).is_some() {
            return Err(not_found());
        }

        let cursor = ReadCursor {
            hops: 1,
            timeout_ms: 5000,
            range,
            mode: ReadMode::Batch,
        };
        // Directory aliases re-enter the gated target. Otherwise keep the
        // exact metadata/backend pair authorized in Phase A through I/O.
        if let Some(target) =
            self.routed_directory_link_target(path, &ctx.zone_id, mount.ancestor_route())?
        {
            return self.read_path(&target, ctx, cursor.follow(path, self)?, None);
        }
        self.sys_read_from_route(path, ctx, cursor, mount, None)
    }

    /// Gated DT_STREAM offset read (blocking when `timeout_ms > 0`).
    ///
    /// The §13 gate + delegation to the pure `ipc` mechanism, so the external
    /// stream-read RPC funnels through the kernel gate the same way `sys_read`
    /// does — `Kernel::stream_read_at` stays authz-free mechanism. A
    /// non-blocking miss is `Ok(None)` (eof/empty), and `WouldBlock` is a
    /// blocking wait that ended with no frame. A stream whose address did not
    /// resolve is neither, and is an error of another kind.
    pub fn sys_stream_read_at(
        &self,
        path: &str,
        offset: usize,
        timeout_ms: u64,
        ctx: &OperationContext,
    ) -> Result<Option<(Vec<u8>, usize)>, KernelError> {
        let address = self
            .resolve_stream_address(path, ctx, |path, route, ctx| {
                self.check_captured_permission(path, route, Permission::Read, ctx)
            })
            // From this syscall `WouldBlock` says the wait below ended with no
            // frame, and a reader polls again. An address that did not resolve
            // is a failure of the read, so it does not leave under that name.
            .map_err(|error| match error {
                KernelError::WouldBlock(message) => KernelError::IOError(message),
                error => error,
            })?;
        self.read_stream_at_key(&address.key(), offset, timeout_ms)
    }

    pub(super) fn read_stream_at_key(
        &self,
        key: &str,
        offset: usize,
        timeout_ms: u64,
    ) -> Result<Option<(Vec<u8>, usize)>, KernelError> {
        if timeout_ms == 0 {
            self.stream_manager
                .read_at(key, offset)
                .map_err(super::stream_mgr_err)
        } else {
            self.stream_manager
                .read_at_blocking(key, offset, timeout_ms)
                .map(Some)
                .map_err(super::stream_mgr_err)
        }
    }

    /// Gated whole-stream drain — the §13 gate + delegation to the pure `ipc`
    /// `stream_collect_all`. Same layering as `sys_stream_read_at`: the
    /// external RPC goes through the kernel gate, `ipc` stays pure mechanism.
    pub fn sys_stream_collect_all(
        &self,
        path: &str,
        ctx: &OperationContext,
    ) -> Result<Vec<u8>, KernelError> {
        let address = self.resolve_stream_address(path, ctx, |path, route, ctx| {
            self.check_captured_permission(path, route, Permission::Read, ctx)
        })?;
        self.stream_manager
            .collect_all_payloads(&address.key())
            .map_err(super::stream_mgr_err)
    }

    /// Read using one captured metadata/backend pair, including policy checks.
    fn sys_read_from_route<T: From<SysReadResult>>(
        &self,
        path: &str,
        ctx: &OperationContext,
        cursor: ReadCursor,
        mount: &ReadMount,
        native: Option<SelectSource<'_, T>>,
    ) -> Result<T, KernelError> {
        use crate::abc::meta_store::{SharedStatLookup, StatLookup};

        let route = &mount.route;
        self.check_unscoped_content_io(path, route)?;
        let mut entry = mount.metadata(path)?;
        if entry.is_none() && mount.view.is_none() {
            if let (Some(select), Some(store)) = (native, route.metastore.as_deref()) {
                let lookup = store
                    .resolve_shared_stat_misses(&[path])
                    .map_err(|err| KernelError::from_metastore(&err, err.to_string()))?;
                match super::stat::one_lookup(lookup)? {
                    SharedStatLookup::Native(sources) => {
                        self.check_metadata_permission_at(
                            path,
                            Some(route),
                            Permission::Read,
                            ctx,
                        )?;
                        return select(path, ReadSource::Native(route.zone_id.clone(), sources));
                    }
                    SharedStatLookup::Namespace(StatLookup::Entry(row)) => entry = Some(*row),
                    SharedStatLookup::Namespace(StatLookup::Directory) => {
                        return Err(KernelError::InvalidPath(format!(
                            "cannot read directory {path}"
                        )));
                    }
                    SharedStatLookup::Namespace(StatLookup::Missing) => {}
                }
            }
        }
        if let Some(target) = entry
            .as_ref()
            .map(|row| Self::dt_link_target(path, row))
            .transpose()?
            .flatten()
        {
            return self.read_path(target, ctx, cursor.follow(path, self)?, native);
        }
        if matches!(cursor.mode, ReadMode::Device(_)) {
            return Err(device_path_error(path));
        }
        if cursor.mode == ReadMode::Batch
            && entry
                .as_ref()
                .is_some_and(|row| matches!(row.entry_type, DT_PIPE | DT_STREAM))
        {
            return Err(KernelError::IOError(format!(
                "batch read does not support pipes/streams: {path}"
            )));
        }
        self.read_file_contents(path, ctx, cursor, mount, entry, |row| {
            let address = super::StreamAddress::from_route(path, &ctx.zone_id, Some(route));
            self.try_remote_fetch(path, &address, row)
        })
        .map(T::from)
    }

    fn read_file_contents(
        &self,
        path: &str,
        ctx: &OperationContext,
        cursor: ReadCursor,
        mount: &ReadMount,
        entry: Option<FileMetadata>,
        read_origin: impl FnOnce(&FileMetadata) -> Result<SysReadResult, KernelError>,
    ) -> Result<SysReadResult, KernelError> {
        let read_origin = |row: &FileMetadata| {
            read_origin(row).and_then(|read| finish_read_range(read, cursor.range))
        };
        let timeout_ms = cursor.timeout_ms;
        let offset = cursor.range.offset;
        let route = &mount.route;
        let not_found = || KernelError::FileNotFound(path.to_string());
        let entry = match entry {
            Some(meta) => meta,
            None => {
                // A CAS file's content address comes from its metadata. The
                // path alone supplies no object identity, even when it looks
                // like a known hash. Path-addressed backends can discover a
                // file directly in their own namespace.
                if route.is_cas || mount.view.is_some() {
                    return Err(not_found());
                }
                if let Some(data) = super::native_lookup::optional(
                    route.namespace_backend(),
                    path,
                    route
                        .namespace_backend()
                        .map(|b| b.read_content(&route.backend_path, ctx)),
                )? {
                    return Ok(SysReadResult {
                        data: Some(take_read_window(data, cursor.range)),
                        post_hook_needed: self.read_hook_count.load(Ordering::Relaxed) > 0,
                        content_id: None,
                        gen: 0,
                        entry_type: DT_REG,
                        stream_next_offset: None,
                    });
                }
                return Err(not_found());
            }
        };

        // DT_PIPE — Rust IPC registry: nowait pop, then optional blocking wait.
        if entry.entry_type == DT_PIPE {
            match self.pipe_read_nowait(path) {
                Ok(Some(data)) => {
                    return Ok(SysReadResult::ipc(DT_PIPE, Some(data), None));
                }
                Ok(None) => {
                    if timeout_ms == 0 {
                        return Ok(SysReadResult::ipc(DT_PIPE, None, None));
                    }
                    match self.pipe_read_blocking(path, timeout_ms) {
                        Ok(data) => {
                            return Ok(SysReadResult::ipc(DT_PIPE, Some(data), None));
                        }
                        Err(KernelError::WouldBlock(_)) => {
                            return Ok(SysReadResult::ipc(DT_PIPE, None, None));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        }

        // DT_STREAM — Rust IPC registry: offset-based read with optional blocking.
        if entry.entry_type == DT_STREAM {
            let address = super::StreamAddress::from_route(path, &ctx.zone_id, Some(route));
            let mut target_ctx = ctx.clone();
            target_ctx.zone_id = address.zone.clone();
            self.check_permission_with_route(
                &address.path,
                Some(route),
                Permission::Read,
                &target_ctx,
            )?;
            let key = address.key();
            match self
                .stream_manager
                .read_at(&key, offset as usize)
                .map_err(super::stream_mgr_err)
            {
                Ok(Some((data, next_offset))) => {
                    return Ok(SysReadResult::ipc(DT_STREAM, Some(data), Some(next_offset)));
                }
                Ok(None) => {
                    if timeout_ms == 0 {
                        return Ok(SysReadResult::ipc(DT_STREAM, None, None));
                    }
                    match self
                        .stream_manager
                        .read_at_blocking(&key, offset as usize, timeout_ms)
                        .map_err(super::stream_mgr_err)
                    {
                        Ok((data, next_offset)) => {
                            return Ok(SysReadResult::ipc(
                                DT_STREAM,
                                Some(data),
                                Some(next_offset),
                            ));
                        }
                        Err(KernelError::WouldBlock(_)) => {
                            return Ok(SysReadResult::ipc(DT_STREAM, None, None));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        }

        if mount.view.is_none() && self.needs_recorded_byte_host(route, &entry) {
            return read_origin(&entry);
        }

        // A metadata-only discovery has no locally addressable object.
        let content_id_opt = entry.content_id.as_deref().filter(|id| !id.is_empty());
        // The same virtual path can select a different disk after a mount change.
        if entry.entry_type == DT_REG && mount.view.is_none() {
            if let Some(data) = self.fdt.pread(path, || {
                route
                    .backend
                    .as_ref()?
                    .resolve_physical_path(content_id_opt?)
            }) {
                return Ok(SysReadResult {
                    data: Some(take_read_window(data, cursor.range)),
                    post_hook_needed: self.read_hook_count.load(Ordering::Relaxed) > 0,
                    content_id: entry.content_id.clone(),
                    gen: entry.gen,
                    entry_type: DT_REG,
                    stream_next_offset: None,
                });
            }
        }

        // 4. VFS lock (blocking acquire — wrapper releases GIL before calling this)
        let lock_handle =
            self.lock_manager
                .blocking_acquire(path, LockMode::Read, self.vfs_lock_timeout_ms());
        if lock_handle == 0 {
            return Err(KernelError::IOError(format!(
                "vfs read lock timeout: {path}"
            )));
        }

        // 5. Backend read (Rust-native ObjectStore) — only when we have
        //    an addressing key for it.  Empty content_id (observe-
        //    materialised entry, or any future metadata-only record)
        //    short-circuits to `None` so the path immediately falls
        //    through to `try_remote_fetch`.
        //
        // Federation-cache substitution under the uniform local-first
        // sys_write contract (PR #98): when this mount is a federation-
        // peer-mount placeholder (no local backend, target_zone_id set)
        // and `last_writer_address == self`, serve from the kernel-
        // global federation cache (addressed by canonical path).  This
        // is the writer-side fast path; remote readers route to us via
        // `try_remote_fetch` (last_writer-aware peer dispatch) further
        // down and end up here on this voter through the gRPC
        // sys_read handler.
        let federation_cache_substitution_read = route.backend.is_none()
            && route.target_zone_id.is_some()
            && entry
                .last_writer_address
                .as_deref()
                .zip(self.self_address.read().as_deref())
                .is_some_and(|(writer, me)| writer == me);
        let content = if let Some(view) = &mount.view {
            content_id_opt.map(|id| view.content(path, id, cursor.range))
        } else if federation_cache_substitution_read {
            self.federation_cache_arc()
                .map(|b| b.read_content(path, ctx))
        } else {
            match content_id_opt {
                Some(cid) => route.backend.as_ref().map(|b| b.read_content(cid, ctx)),
                None => None,
            }
        };

        // 6. Release VFS lock (always, even on miss)
        self.lock_manager.do_release(lock_handle);

        // 7. Return result
        let source = if mount.view.is_none() {
            route.namespace_backend()
        } else {
            None
        };
        match super::native_lookup::optional(source, path, content)? {
            Some(data) => Ok(SysReadResult {
                data: Some(if mount.view.is_some() {
                    data
                } else {
                    take_read_window(data, cursor.range)
                }),
                post_hook_needed: self.read_hook_count.load(Ordering::Relaxed) > 0,
                content_id: entry.content_id.clone(),
                gen: entry.gen,
                entry_type: DT_REG,
                stream_next_offset: None,
            }),
            None => read_origin(&entry),
        }
    }

    /// Fetch a missing file through its owning zone and canonical backing path.
    /// The peer resolves that path against its own zone metadata and content
    /// store. The caller's visible spelling remains the event and error path.
    /// Bytes are returned directly; reads leave the local content store alone.
    fn try_remote_fetch(
        &self,
        path: &str,
        address: &super::StreamAddress,
        entry: &FileMetadata,
    ) -> Result<SysReadResult, KernelError> {
        let origin =
            remote_content_origin(&address.zone, entry, self.self_address.read().as_deref())
                .ok_or_else(|| KernelError::FileNotFound(path.to_string()))?;

        // Retain the owning zone from the authorized route. Its backing path
        // is independent of either node's visible mount spelling.
        let fetch_key = &address.path;
        let client = self.peer_client_arc();
        let data = client
            .fetch_in_zone(origin, &address.zone, fetch_key)
            .map_err(|e| {
                // Surface cross-node fetch failures — otherwise the error string
                // is lost at the C-ABI boundary (only an errno reaches the FUSE
                // plugin, which maps any non-not-found error to an opaque
                // "Invalid request code"), making a broken read path silent.
                tracing::warn!(
                    target: "kernel::observe",
                    path = %path,
                    origin = %origin,
                    fetch_key = %fetch_key,
                    "cross-node fetch failed: {e}",
                );
                KernelError::IOError(e)
            })?;

        // Broadcast a `RemoteFetch` event to any registered
        // `MutationObserver` filtering that bit.  Kernel names only the
        // opaque `origin` — substrate semantics (Tailscale direct vs
        // relay, S3 bucket, IPFS multihash, …) belong to consumer
        // services (e.g. `services::transport_observer`).  Fire-and-
        // forget off the sys_read hot path via the observer thread pool.
        {
            let mut event =
                crate::dispatch::FileEvent::new(crate::dispatch::FileEventType::RemoteFetch, path);
            event.remote_addr = Some(origin.to_string());
            event.size = Some(data.len() as u64);
            event.content_id = entry.content_id.clone();
            // DEBUG diagnostic hook: logs the registered-observer count at
            // dispatch time so a "silent observer" can be pinned to
            // registration (count=0) vs the consumer's own classification. The
            // operator-facing signal is the consumer's own WARN (e.g.
            // `transport_observer` on a relay path), so this stays at DEBUG —
            // free in production, available under `kernel::observe=debug`.
            tracing::debug!(
                target: "kernel::observe",
                path = %path,
                origin = %origin,
                bytes = data.len(),
                observers = self.observer_count(),
                "remote-fetch delivered — dispatching RemoteFetch to observers",
            );
            self.dispatch_observers(&event);
        }
        Ok(SysReadResult {
            data: Some(data),
            post_hook_needed: self.read_hook_count.load(Ordering::Relaxed) > 0,
            content_id: entry.content_id.clone(),
            gen: entry.gen,
            entry_type: DT_REG,
            stream_next_offset: None,
        })
    }

    // Federation-peer dispatch is encapsulated on `RouteResult` —
    // syscall sites reach the SSOT peer through `route.supplement_*`
    // / `via_federation_*` behavior methods (in `core/vfs_router.rs`),
    // never directly through the coordinator.  The iteration loop +
    // PR #94 silent-miss observability lives in
    // `nexus_raft::distributed_coordinator::RaftDistributedCoordinator`
    // — per `docs/KERNEL-ARCHITECTURE.html` §3, the kernel-side wiring
    // for §3.B Control-Plane HAL surfaces belongs in the federation-
    // family submodule (`core/vfs_router.rs` + `federation/`), not in
    // syscall-implementation files like syscall_impl.rs.
}

struct WriteCommitInput<'a> {
    path: &'a str,
    ctx: &'a OperationContext,
    content: &'a [u8],
    offset: u64,
    route: &'a crate::vfs_router::RouteResult,
}

impl Kernel {
    // ── sys_write ──────────────────────────────────────────────────────

    /// Unified sys_write — accepts single or batch requests.
    ///
    /// Returns one `Result` per input request, preserving input order.
    /// `reqs.len() == 1` → fast path via `sys_write_single()`.
    /// `reqs.len() > 1` → batch write with sorted VFS lock acquisition.
    pub fn sys_write(
        &self,
        reqs: &[crate::kernel::WriteRequest],
        ctx: &OperationContext,
    ) -> Vec<Result<SysWriteResult, KernelError>> {
        if reqs.is_empty() {
            return Vec::new();
        }
        if reqs.len() == 1 {
            let req = &reqs[0];
            return vec![self.sys_write_with_link_depth(
                &req.path,
                ctx,
                &req.content,
                req.offset,
                1,
            )];
        }
        self.sys_write_batch_impl(reqs, ctx)
    }

    pub(crate) fn sys_write_with_link_depth<'a>(
        &self,
        path: &str,
        ctx: &OperationContext,
        content: &[u8],
        mode: impl Into<super::syscall::WriteMode<'a>>,
        max_link_hops: u8,
    ) -> Result<SysWriteResult, KernelError> {
        use super::syscall::WriteMode;
        let mode = mode.into();
        let miss = || {
            Ok(SysWriteResult {
                hit: false,
                content_id: None,
                post_hook_needed: false,
                version: 0,
                gen: 0,
                size: 0,
                is_new: false,
                old_content_id: None,
                old_size: None,
                old_version: None,
                old_modified_at_ms: None,
            })
        };

        // 1. Validate
        validate_path_fast(path)?;

        // 1b. Trie-resolved virtual paths (§11 trie resolution)
        if self.trie.lookup(path).is_some() {
            return miss();
        }

        // 1c. Permission gate (§13) + native INTERCEPT PRE hooks (§11) — via
        // the shared write seam, so every write path (file / stream / pipe)
        // enforces the SAME gate + mutating hooks (e.g. the A2A `from` stamp),
        // not just this one. SSOT: `apply_mutating_write_hooks` runs
        // `check_permission(Write)` first, then the hooks.
        let replacement = self.apply_mutating_write_hooks(path, ctx, content)?;
        let effective_content: &[u8] = replacement.as_deref().unwrap_or(content);

        if let Some(target) = self.directory_link_target(path, &ctx.zone_id)? {
            if max_link_hops == 0 {
                return Err(KernelError::PermissionDenied(format!(
                    "DT_LINK chain rejected (ELOOP) at {path}"
                )));
            }
            return self.sys_write_with_link_depth(
                &target,
                ctx,
                effective_content,
                mode,
                max_link_hops - 1,
            );
        }

        // 2. Route (check write access)
        let route = match self.select_route(path, &ctx.zone_id)? {
            Some(r) => r,
            None => return miss(),
        };

        // 3. Load entry (dcache + metastore fallback) — needed both for
        //    DT_LINK transparent follow (cold-cache + cross-mount safe)
        //    and the existing DT_PIPE / DT_STREAM IPC registry dispatch.
        //    The metastore fallback is what fixes the cold-cache DT_LINK
        //    bug; for DT_PIPE / DT_STREAM it's a no-op in practice (those
        //    entries normally only land in dcache via the IPC registry
        //    setattr path) but is harmless on the rare cross-call cold
        //    path.
        let route = self.capture_metastore_route(route);
        let entry = read_metadata(route.metastore.as_deref(), path)?;

        // 3a. DT_LINK transparent follow
        // (KERNEL-ARCHITECTURE.html "DT_LINK — Path-Internal Symlink").
        // Recursive call with `max_link_hops=0` rejects chained links via
        // this same branch.
        if let Some(e) = &entry {
            if let Some(target) = Self::dt_link_target(path, e)? {
                if max_link_hops == 0 {
                    return Err(KernelError::PermissionDenied(format!(
                        "DT_LINK chain rejected (ELOOP) at {path}"
                    )));
                }
                return self.sys_write_with_link_depth(
                    target,
                    ctx,
                    effective_content,
                    mode,
                    max_link_hops - 1,
                );
            }
        }

        let offset = match mode {
            WriteMode::Offset(offset) => offset,
            WriteMode::StreamOnce(_)
                if entry.as_ref().is_some_and(|e| e.entry_type == DT_STREAM) =>
            {
                0
            }
            WriteMode::StreamOnce(_) => {
                return Err(KernelError::NotCommitted(
                    "idempotent append requires a durable DT_STREAM".into(),
                ))
            }
        };
        // 3b. DT_PIPE / DT_STREAM: try Rust IPC registry
        if let Some(entry) = &entry {
            if entry.entry_type == DT_PIPE {
                if let Some(buf) = self.pipe_manager.get(path) {
                    match buf.push(effective_content) {
                        Ok(n) => {
                            // POST hooks fire on the IPC short-circuit
                            // path the same as for DT_REG. Hook
                            // self-exclusion (e.g. AuditHook on
                            // /__sys__/) prevents recursion when an
                            // observer's own sys_write would re-enter.
                            self.dispatch_native_post(&HookContext::Write(WriteHookCtx {
                                path: path.to_string(),
                                identity: HookIdentity::from(ctx),
                                content: effective_content.to_vec(),
                                is_new_file: false,
                                content_id: None,
                                new_version: 0,
                                size_bytes: Some(n as u64),
                            }));
                            return Ok(SysWriteResult {
                                hit: true,
                                content_id: None,
                                post_hook_needed: self.write_hook_count.load(Ordering::Relaxed) > 0,
                                version: 0,
                                gen: 0,
                                size: n as u64,
                                is_new: false,
                                old_content_id: None,
                                old_size: None,
                                old_version: None,
                                old_modified_at_ms: None,
                            });
                        }
                        Err(crate::pipe::PipeError::Full(_, _)) => {
                            // Full — return miss so Python async shell retries
                            return miss();
                        }
                        Err(crate::pipe::PipeError::Closed(msg)) => {
                            return Err(KernelError::PipeClosed(msg.to_string()));
                        }
                        Err(_) => {}
                    }
                }
                return miss();
            }
            if entry.entry_type == DT_STREAM {
                // Append through `StreamManager::write_frame` — the SSOT for
                // "push a frame AND wake parked tail readers". A bare `buf.push`
                // here (as this path used to do) silently skipped the wake, so a
                // blocking `read_at_blocking` / `sys_read(timeout>0)` on the same
                // node missed a local write until its timeout — the mailbox
                // append RPC (`stream_write_nowait`) already went through here.
                let address = super::StreamAddress::from_route(path, &ctx.zone_id, Some(&route));
                let mut target_ctx = ctx.clone();
                target_ctx.zone_id = address.zone.clone();
                let target_replacement = if address.path != path || address.zone != ctx.zone_id {
                    self.apply_mutating_write_hooks_with_route(
                        &address.path,
                        Some(&route),
                        &target_ctx,
                        effective_content,
                    )?
                } else {
                    None
                };
                let effective_content = target_replacement.as_deref().unwrap_or(effective_content);
                let request = mode.scoped_request(&target_ctx)?;
                match self.append_authorized_frame(&address, effective_content, request) {
                    Ok(receipt) => {
                        let offset = receipt.offset;
                        if !receipt.replayed {
                        // POST hooks fire on the IPC short-circuit
                        // path the same as for DT_REG. Hook
                        // self-exclusion (e.g. AuditHook on
                        // /__sys__/) prevents recursion when an
                        // observer's own sys_write would re-enter.
                        self.dispatch_native_post(&HookContext::Write(WriteHookCtx {
                            path: path.to_string(),
                            identity: HookIdentity::from(ctx),
                            content: effective_content.to_vec(),
                            is_new_file: false,
                            content_id: None,
                            new_version: 0,
                            size_bytes: Some(offset),
                        }));
                        }
                        return Ok(SysWriteResult {
                            hit: true,
                            content_id: None,
                            post_hook_needed: !receipt.replayed && self.write_hook_count.load(Ordering::Relaxed) > 0,
                            version: 0,
                            gen: 0,
                            size: offset,
                            is_new: false,
                            old_content_id: None,
                            old_size: None,
                            old_version: None,
                            old_modified_at_ms: None,
                        });
                    }
                    Err(crate::stream_manager::StreamManagerError::Backend(
                        crate::stream::StreamError::Closed(msg),
                    )) => return Err(KernelError::StreamClosed(msg.to_string())),
                    Err(crate::stream_manager::StreamManagerError::Backend(
                        crate::stream::StreamError::MetadataVisibility(error),
                    )) => return Err(KernelError::MetadataVisibility(error)),
                    // The append failed and the backend said why. Which stream,
                    // the reason as given, and whether it may have committed —
                    // what a client needs to decide between a retry and a
                    // read-back. None of it was reachable while this arrived as a
                    // `Closed` carrying a canned guess.
                    Err(crate::stream_manager::StreamManagerError::Backend(
                        crate::stream::StreamError::NotReplicated(why),
                    )) => {
                        return Err(KernelError::NotCommitted(format!(
                            "DT_STREAM append at {path} did not commit: {why}"
                        )))
                    }
                    Err(crate::stream_manager::StreamManagerError::Backend(
                        crate::stream::StreamError::OutcomeUnknown(why),
                    )) => {
                        return Err(KernelError::OutcomeUnknown(format!(
                            "DT_STREAM append at {path} has UNKNOWN outcome; it may have committed; reconcile before retry: {why}"
                        )))
                    }
                    // `Full` is BACKPRESSURE, not failure: the frame did not
                    // land, the ring is momentarily full, and the caller is
                    // expected to retry — that is what a miss means here.
                    Err(crate::stream_manager::StreamManagerError::Backend(
                        crate::stream::StreamError::Full(_, _),
                    )) => return miss(),
                    // Everything else is a genuine append failure (an
                    // `Oversized` frame, a backend that isn't there). It MUST
                    // NOT become a miss: `SysWriteResult { hit: false, size: 0 }`
                    // is indistinguishable from "appended at offset 0", so a
                    // caller — the stream-append RPC above all — reported
                    // success for a message that was dropped on the floor
                    // (#276). Fail loud instead.
                    Err(e) => {
                        return Err(KernelError::IOError(format!(
                            "DT_STREAM append at {path} failed: {e:?}"
                        )))
                    }
                }
            }
        }

        // 4. VFS lock (blocking write lock)
        let lock_handle =
            self.lock_manager
                .blocking_acquire(path, LockMode::Write, self.vfs_lock_timeout_ms());
        if lock_handle == 0 {
            return Err(KernelError::WouldBlock(format!(
                "write lock timed out at {path}"
            )));
        }

        let result = self.commit_write_through(WriteCommitInput {
            path,
            ctx,
            content: effective_content,
            offset,
            route: &route,
        });

        self.lock_manager.do_release(lock_handle);

        result
    }

    pub(super) fn replacement_file_metadata(
        &self,
        path: &str,
        zone_id: &str,
        written: &crate::abc::object_store::WriteResult,
        old: Option<&FileMetadata>,
    ) -> FileMetadata {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or(0);
        self.build_metadata(
            path,
            zone_id,
            DT_REG,
            written.size,
            Some(written.content_id.clone()),
            old.map_or(0, |entry| entry.gen).saturating_add(1),
            old.map_or(0, |entry| entry.version) + 1,
            None,
            old.and_then(|entry| entry.created_at_ms).or(Some(now_ms)),
            Some(now_ms),
        )
    }

    pub(super) fn file_write_result(
        &self,
        metadata: &FileMetadata,
        written: crate::abc::object_store::WriteResult,
        old: Option<&FileMetadata>,
    ) -> SysWriteResult {
        SysWriteResult {
            hit: true,
            content_id: Some(written.content_id),
            post_hook_needed: self.write_hook_count.load(Ordering::Relaxed) > 0,
            version: metadata.version,
            gen: metadata.gen,
            size: metadata.size,
            is_new: old.is_none(),
            old_content_id: old.and_then(|entry| entry.content_id.clone()),
            old_size: old.map(|entry| entry.size),
            old_version: old.map(|entry| entry.version),
            old_modified_at_ms: old.and_then(|entry| entry.modified_at_ms),
        }
    }

    /// Notify observers and native post-hooks after a regular file commit.
    pub(super) fn notify_file_write(
        &self,
        path: &str,
        ctx: &OperationContext,
        result: &SysWriteResult,
    ) {
        self.dispatch_mutation(FileEventType::FileWrite, path, ctx, |event| {
            event.size = Some(result.size);
            event.content_id = result.content_id.clone();
            event.version = Some(result.version);
            event.gen = Some(result.gen);
            event.is_new = result.is_new;
            event.old_content_id = result.old_content_id.clone();
        });
        self.dispatch_native_post(&HookContext::Write(WriteHookCtx {
            path: path.to_string(),
            identity: HookIdentity::from(ctx),
            content: Vec::new(),
            is_new_file: result.is_new,
            content_id: None,
            new_version: result.version.into(),
            size_bytes: Some(result.size),
        }));
    }

    fn publish_regular_file(
        &self,
        publisher: &dyn crate::abc::object_store::FilePublisher,
        path: &str,
        zone_id: &str,
        bytes: &[u8],
        offset: u64,
    ) -> Result<SysWriteResult, KernelError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| KernelError::IOError(e.to_string()))?
            .as_millis() as i64;
        let attributes = self.build_metadata(
            path,
            zone_id,
            DT_REG,
            0,
            None,
            0,
            0,
            None,
            Some(now),
            Some(now),
        );
        let receipt = publisher
            .replace(attributes, bytes, offset)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
        let id = receipt
            .selected
            .content_id
            .clone()
            .ok_or_else(|| KernelError::IOError("file publication missing its body".into()))?;
        let written = crate::abc::object_store::WriteResult {
            content_id: id.clone(),
            version: id,
            size: receipt.selected.size,
        };
        Ok(self.file_write_result(&receipt.selected, written, receipt.previous.as_ref()))
    }

    fn commit_write_through(
        &self,
        input: WriteCommitInput<'_>,
    ) -> Result<SysWriteResult, KernelError> {
        let miss = || {
            Ok(SysWriteResult {
                hit: false,
                content_id: None,
                post_hook_needed: false,
                version: 0,
                gen: 0,
                size: 0,
                is_new: false,
                old_content_id: None,
                old_size: None,
                old_version: None,
                old_modified_at_ms: None,
            })
        };

        // §5a. PR #80's defer-to-peer short-circuit removed under the
        // uniform local-first sys_write contract (PR #98): writes on a
        // federation-peer-mount placeholder route to the kernel-global
        // federation-cache backend (`kernel.federation_cache_arc()`)
        // so bytes land on the WRITER's local fs.  The metastore.put
        // below stamps `last_writer_address = self`; peer reads
        // resolve back via the last-writer-aware sys_read fallback.
        // Backend selection happens in step §5 below by substituting
        // the federation cache when `route.backend` is None.
        //
        // Partial writes (offset > 0) on a placeholder mount fall
        // through the same path — the federation cache backend's
        // CAS / PAS impl handles RMW locally; no cross-peer hop.

        // 5. Backend write (Rust-native ObjectStore).
        //    Pass backend_path as content_id for PAS; for CAS at offset=0
        //    content_id is ignored, but for offset>0 we need the OLD
        //    content hash so CASEngine::write_partial can splice against
        //    it. Look up old entry (dcache → metastore fallback).
        if let Some(publisher) = file_publisher(input.route)? {
            let published = self.publish_regular_file(
                publisher,
                input.path,
                &input.route.zone_id,
                input.content,
                input.offset,
            )?;
            self.notify_file_write(input.path, input.ctx, &published);
            return Ok(published);
        }
        let store = input.route.metastore.as_deref();
        let effective_content_id = if input.offset == 0 {
            input.route.backend_path.clone()
        } else {
            // Partial write path: use the CAS hash from the existing inode.
            // PathLocalBackend ignores content_id when offset>0 (uses the
            // on-disk file instead), so this value is only consulted by
            // CasLocalBackend.
            let old_entry = read_metadata(store, input.path)?;
            match old_entry {
                Some(e) => e.content_id.unwrap_or_default(),
                None => {
                    // Partial write requires an existing file — but
                    // `sys_write` contract says "file must exist" anyway,
                    // so just surface that.
                    return Err(KernelError::FileNotFound(input.path.to_string()));
                }
            }
        };
        // Backend resolution:
        //   * `Some(backend)` — regular mount with a local backend.
        //   * `None` + `target_zone_id = Some(_)` + federation cache
        //     wired — federation-peer-mount placeholder under the
        //     local-first sys_write contract (PR #98).  Substitute the
        //     kernel-global federation cache; bytes land on THIS
        //     voter's host fs at `<data_dir>/federation-cache/<path>`,
        //     metastore.put records `last_writer_address = self`, and
        //     remote readers route to us via the last-writer-aware
        //     sys_read fallback (§read).  Path-addressed: the canonical
        //     VFS path doubles as the on-disk relative path inside the
        //     cache root.
        //   * `None` + no federation cache wired (Rust unit-test embed,
        //     or operator did not install the cache slot) — surface
        //     miss, matching the legacy "Python connector or no backend
        //     installed" semantics.
        let federation_cache_substitution =
            input.route.backend.is_none() && input.route.target_zone_id.is_some();
        let resolved_backend = match input.route.backend.as_ref() {
            Some(backend) => Some(Arc::clone(backend)),
            None if federation_cache_substitution => self.federation_cache_arc(),
            None => None,
        };
        // For the federation cache substitution, override the
        // backend_path effective content id with the canonical VFS
        // path — PathLocalBackend addresses by content_id and the
        // canonical path is the SSOT identifier across voters.
        let effective_content_id = if federation_cache_substitution {
            input.path.to_string()
        } else {
            effective_content_id
        };
        // A path-addressed file changes here, ahead of the generation that
        // names its new bytes. What the write replaces is kept until the
        // metastore has answered, and goes back if nothing was stored.
        let mut replaced = None;
        let write_result = match resolved_backend {
            Some(backend) => {
                let store =
                    store.ok_or_else(|| KernelError::IOError("no metastore wired".into()))?;
                replaced = pre_image::capture(
                    backend.as_ref(),
                    &effective_content_id,
                    input.offset,
                    input.content.len(),
                )?;
                match backend.write_content(
                    input.content,
                    &effective_content_id,
                    input.ctx,
                    input.offset,
                ) {
                    Ok(wr) => {
                        if let Some(replaced) = replaced.as_mut() {
                            replaced.written();
                        }
                        Some((store, wr))
                    }
                    Err(storage_err) => {
                        // Storage/backend-level failure (connector wrapper raised a
                        // BackendError, disk full, permission denied, etc.). Surface
                        // the error to Python so callers can react (F2 C4 / Issue
                        // #3765 Cat-7 regression — previous code silently swallowed
                        // this via ``.ok()``).
                        let error = KernelError::BackendError(format!("{storage_err:?}"));
                        return Err(pre_image::undo(replaced, error));
                    }
                }
            }
            // Mount has no backend AND no federation cache substitution
            // applies — Python-side connector, or operator declined to
            // install the federation cache slot.  Caller treats as a
            // hit=false miss (legacy shape, preserved).
            None => None,
        };

        // 6. After write -> build metadata + metastore.put + dcache update
        let result = match write_result {
            Some((store, wr)) => {
                // Snapshot old state for OBSERVE event payload + Python
                // post-hook dispatch (is_new, old_content_id, old_size, etc.).
                // DCache → metastore fallback ensures accuracy even on cold
                // dcache (matches the authority that Python metadata.get()
                // had before this crossing elimination).
                let old_entry = match read_metadata(Some(store), input.path) {
                    Ok(entry) => entry,
                    Err(error) => return Err(pre_image::undo(replaced, error)),
                };
                let meta = self.replacement_file_metadata(
                    input.path,
                    &input.route.zone_id,
                    &wr,
                    old_entry.as_ref(),
                );
                let result = self.file_write_result(&meta, wr, old_entry.as_ref());
                // Atomic commit — metastore (raft) write. Hot path: bypass
                // the routing wrapper and dispatch through the trait via
                // route.metastore (already resolved above).
                if let Err(refusal) = store.put(input.path, meta) {
                    let error = KernelError::from_metastore(
                        &refusal,
                        format!("metastore_put({}): {refusal}", input.path),
                    );
                    return Err(if refusal.nothing_stored() {
                        pre_image::undo(replaced, error)
                    } else {
                        error
                    });
                }

                if let Some(physical_path) = result
                    .content_id
                    .as_deref()
                    .and_then(|id| input.route.backend.as_ref()?.resolve_physical_path(id))
                {
                    let _ = self.fdt.register(input.path, &physical_path);
                }
                self.notify_file_write(input.path, input.ctx, &result);
                Ok(result)
            }
            None => miss(),
        };

        result
    }

    // ── sys_stat ───────────────────────────────────────────────────────

    /// Set native file permissions through the route's reference backend.
    ///
    /// This capability does not change the syscall/plugin ABI or persist a
    /// shadow mode in the metastore. Authorization and mutation observation
    /// use the same identity and routing path as other filesystem mutations.
    pub fn set_file_mode(
        &self,
        path: &str,
        ctx: &OperationContext,
        mode: u32,
    ) -> Result<(), KernelError> {
        validate_path_fast(path)?;
        if mode & !0o777 != 0 {
            return Err(KernelError::InvalidPath(
                "invalid file permission bits".into(),
            ));
        }
        let route = self
            .select_route(path, &ctx.zone_id)?
            .ok_or_else(|| KernelError::FileNotFound(path.to_string()))?;
        self.check_permission_with_route(path, Some(&route), Permission::Write, ctx)?;
        if self
            .with_metastore_route(&route, |store| store.get(path).ok().flatten())
            .flatten()
            .is_some_and(|entry| {
                (entry.entry_type != DT_REG && entry.entry_type != DT_DIR)
                    || remote_content_origin(
                        &route.zone_id,
                        &entry,
                        self.self_address.read().as_deref(),
                    )
                    .is_some()
            })
        {
            return Err(KernelError::InvalidPath(
                "native permissions require a local regular file or directory".into(),
            ));
        }
        let backend = route
            .backend
            .ok_or_else(|| KernelError::IOError("file mode is unsupported by this route".into()))?;
        let lock =
            self.lock_manager
                .blocking_acquire(path, LockMode::Write, self.vfs_lock_timeout_ms());
        if lock == 0 {
            return Err(KernelError::IOError("file mode lock timed out".into()));
        }
        let result = backend.set_file_mode(&route.backend_path, mode);
        self.lock_manager.do_release(lock);
        result.map_err(|error| match error {
            crate::abc::object_store::StorageError::IOError(error)
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                KernelError::FileNotFound(path.to_string())
            }
            error => KernelError::IOError(format!("set file mode: {error:?}")),
        })?;
        self.dispatch_mutation(FileEventType::MetadataChange, path, ctx, |_| {});
        Ok(())
    }

    // ── sys_unlink ────────────────────────────────────────────────────

    /// Unified sys_unlink — accepts single or batch requests.
    ///
    /// Returns one `Result` per input request, preserving input order.
    /// `reqs.len() == 1` → fast path via `sys_unlink_single()`.
    /// `reqs.len() > 1` → loops `sys_unlink_single` per item.
    pub fn sys_unlink(
        &self,
        reqs: &[crate::kernel::UnlinkRequest],
        ctx: &OperationContext,
    ) -> Vec<Result<SysUnlinkResult, KernelError>> {
        if reqs.is_empty() {
            return Vec::new();
        }
        if reqs.len() == 1 {
            let req = &reqs[0];
            return vec![self.sys_unlink_single(&req.path, ctx, req.recursive)];
        }
        // Per-item errors propagate as-is — the return type is
        // Vec<Result> precisely so batch callers see them, and the
        // single-item fast path above already propagates. Mapping real
        // failures to hit=false misses hid fail-closed unmount errors
        // (#4343): a DT_MOUNT whose durable-row delete failed kept its
        // live route, while the batch caller got a silent miss and no
        // retry signal. True misses are Ok(hit=false) from
        // sys_unlink_single already, not Err.
        reqs.iter()
            .map(|req| self.sys_unlink_single(&req.path, ctx, req.recursive))
            .collect()
    }

    /// Single-path unlink implementation.
    ///
    /// Returns `hit=true` when Rust completed the full operation. Python only
    /// dispatches event notify + POST hooks.
    /// Returns `hit=false` for DT_EXTERNAL_STORAGE (5) → Python handles connector teardown.
    /// DT_DIR is handled inline via sys_rmdir (§12e).
    pub(crate) fn sys_unlink_single(
        &self,
        path: &str,
        ctx: &OperationContext,
        recursive: bool,
    ) -> Result<SysUnlinkResult, KernelError> {
        use crate::abc::meta_store::StatLookup;
        use crate::abc::object_store::StorageError;

        let miss = |et: u8| {
            Ok(SysUnlinkResult {
                hit: false,
                entry_type: et,
                post_hook_needed: false,
                path: path.to_string(),
                content_id: None,
                size: 0,
            })
        };

        // 1. Validate
        validate_path_fast(path)?;

        // 1b. Trie-resolved virtual paths (§11 trie resolution)
        if self.trie.lookup(path).is_some() {
            return miss(0);
        }

        // 1c. Permission gate (§13) — BEFORE native hooks.
        self.check_permission(path, Permission::Write, ctx)?;

        // 1d. Native INTERCEPT PRE hooks (§11 native hooks)
        self.dispatch_native_pre(&HookContext::Delete(DeleteHookCtx {
            path: path.to_string(),
            identity: HookIdentity::from(ctx),
        }))?;

        // 2. Route (check write access)
        let route = match self.select_route(path, &ctx.zone_id)? {
            Some(r) => self.capture_metastore_route(r),
            None => return miss(0),
        };

        // A mount's directory entry belongs to its parent. The target can expose
        // a subtree with its own nonempty backend path and directory contents.
        let mut file_owner = None;
        let entry = if route.is_mount_point(path)
            && (route.target_zone_id.is_some() || route.driver_zone_path.is_some())
        {
            FileMetadata {
                path: path.to_string(),
                size: 0,
                content_id: None,
                gen: 0,
                version: 1,
                entry_type: DT_MOUNT,
                zone_id: Some(route.zone_id.clone()),
                mime_type: None,
                created_at_ms: None,
                modified_at_ms: None,
                last_writer_address: None,
                target_zone_id: Some(route.zone_id.clone()),
                target_subtree: None,
                link_target: None,
                owner_id: None,
            }
        } else {
            // 3. Get metadata via the routed metastore (per-mount first,
            //    global fallback — internal cache fast path).
            let meta = if let Some(files) = super::file_mount::open_file_mount(&route)? {
                let observe = |e: crate::meta_store::MetaStoreError| {
                    KernelError::from_metastore(&e, e.to_string())
                };
                file_owner = Some(files.publisher);
                match files.view.metadata(path).map_err(observe)? {
                    Some(entry) => Some(entry),
                    None if files.view.is_implicit_directory(path).map_err(observe)? => {
                        Some(FileMetadata {
                            path: path.to_string(),
                            entry_type: DT_DIR,
                            ..Default::default()
                        })
                    }
                    None => return miss(0),
                }
            } else {
                let store = route.metastore.as_deref();
                match (store, read_metadata(store, path)?) {
                    (Some(store), None) => match super::stat::resolve_miss(store, path)? {
                        StatLookup::Entry(entry) => Some(*entry),
                        StatLookup::Directory => Some(FileMetadata {
                            path: path.to_string(),
                            entry_type: DT_DIR,
                            ..Default::default()
                        }),
                        StatLookup::Missing => None,
                    },
                    (_, entry) => entry,
                }
            };

            match meta {
                Some(e) => e,
                None => {
                    // Federation peer dispatch — sister of sys_readdir
                    // / sys_stat hooks: when the routed entry has no
                    // local backend (placeholder MountEntry shape
                    // installed by wire_mount_core for follower
                    // nodes) AND the entry carries `target_zone_id`,
                    // the file's SSOT lives on a peer.  Hand the
                    // delete to that peer's typed
                    // `NexusVFSService.Delete` so its sys_unlink runs
                    // the full lifecycle (metastore delete + backend
                    // delete_file + raft replication).  Result is
                    // symmetric: every voter's metastore drops the
                    // row, the SSOT-side LocalConnector removes the
                    // host fs entry.
                    //
                    // Same loop-avoidance caveat the helper documents:
                    // sys_unlink_single has `ctx`, but the dispatch
                    // helper doesn't gate on `propagates_cross_node`
                    // yet — for canonical 2-node cc-tasks-share the
                    // SSOT side has `backend = Some` and never
                    // reaches this branch, so re-entry is structurally
                    // impossible.
                    // Three-way unlink semantics encoded by
                    // `via_federation_unlink`:
                    //   * `None` — not a federation route; fall
                    //     through to the SSOT-local backend cleanup
                    //     below.
                    //   * `Some(true)` — federation route + peer
                    //     delete succeeded; short-circuit success.
                    //   * `Some(false)` — federation route + peer
                    //     delete missed; treat as "no hit in this
                    //     metastore-miss branch" and fall through
                    //     to the SSOT-local check (preserves the
                    //     original `&&`-gated behaviour).
                    if matches!(route.via_federation_unlink(self, path), Some(true)) {
                        return Ok(SysUnlinkResult {
                            hit: true,
                            entry_type: DT_REG,
                            post_hook_needed: self.delete_hook_count.load(Ordering::Relaxed) > 0,
                            path: path.to_string(),
                            content_id: None,
                            size: 0,
                        });
                    }
                    // SSOT-local fall-through for backend-only files:
                    // when the local backend is present BUT metastore
                    // has no entry, the file may exist as a host-fs-only
                    // write (e.g. Mac CC writing directly to
                    // ~/.claude/tasks/<n>.json without going through
                    // Nexus).  Without this fall-through, sys_unlink
                    // would treat it as miss(0), backend.delete_file
                    // never fires, and the host fs file persists as
                    // an orphan.  Symmetric with sys_stat / sys_readdir
                    // which already merge backend results when the
                    // metastore has nothing.
                    if let Some(backend) = route.namespace_backend() {
                        // A DIRECTORY reaches this branch too, and `delete_file` is the
                        // wrong tool for it. `path_local` creates parent directories
                        // physically on write, so a directory that was never mkdir'd has
                        // no row — and once its files are deleted, `sys_stat` and
                        // `sys_readdir` still report it (both merge backend results)
                        // while `delete_file` returns EISDIR. That error was swallowed
                        // into `miss(0)`, which a client reads as 404: the directory was
                        // visible and undeletable, and every emptied workspace folder on
                        // one production deployment was stuck that way (#320).
                        //
                        // `rmdir` is the tool: it tolerates a missing row, and it is
                        // where the non-empty refusal lives, so `recursive` keeps meaning
                        // what it means everywhere else.
                        let is_dir = match backend.stat(&route.backend_path) {
                            Ok(stat) => stat.is_dir,
                            Err(StorageError::NotFound(_) | StorageError::NotSupported(_)) => false,
                            Err(StorageError::IOError(error))
                                if error.kind() == std::io::ErrorKind::NotFound =>
                            {
                                false
                            }
                            Err(error) => {
                                return Err(KernelError::BackendError(format!(
                                    "stat before unlink({path}): {error:?}"
                                )))
                            }
                        };
                        if is_dir {
                            let removed = self.rmdir(path, ctx, recursive)?;
                            return Ok(SysUnlinkResult {
                                hit: removed.hit,
                                entry_type: DT_DIR,
                                post_hook_needed: removed.post_hook_needed,
                                path: path.to_string(),
                                content_id: None,
                                size: 0,
                            });
                        }
                        match backend.delete_file(&route.backend_path) {
                            Ok(()) => {
                                return Ok(SysUnlinkResult {
                                    hit: true,
                                    entry_type: DT_REG,
                                    post_hook_needed: self
                                        .delete_hook_count
                                        .load(Ordering::Relaxed)
                                        > 0,
                                    path: path.to_string(),
                                    content_id: None,
                                    size: 0,
                                });
                            }
                            Err(StorageError::NotFound(_) | StorageError::NotSupported(_)) => {}
                            Err(StorageError::IOError(error))
                                if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => {
                                return Err(KernelError::BackendError(format!(
                                    "unlink({path}): {error:?}"
                                )))
                            }
                        }
                    }
                    return miss(0);
                }
            }
        };

        // 4. Entry-type dispatch
        match entry.entry_type {
            DT_PIPE => {
                // The inode was read through this route, so it is deleted there.
                self.destroy_pipe_at(Some(&route), path)?;
                return Ok(SysUnlinkResult {
                    hit: true,
                    entry_type: DT_PIPE,
                    post_hook_needed: self.delete_hook_count.load(Ordering::Relaxed) > 0,
                    path: path.to_string(),
                    content_id: entry.content_id,
                    size: entry.size,
                });
            }
            DT_STREAM => {
                // The inode was read through this route, so it is deleted there.
                self.destroy_stream_at(Some(&route), path, &ctx.zone_id)?;
                return Ok(SysUnlinkResult {
                    hit: true,
                    entry_type: DT_STREAM,
                    post_hook_needed: self.delete_hook_count.load(Ordering::Relaxed) > 0,
                    path: path.to_string(),
                    content_id: entry.content_id,
                    size: entry.size,
                });
            }
            DT_DIR => {
                // §12e: handle DT_DIR inline instead of returning miss.
                // Delegates to the Tier 2 `rmdir` override, which handles
                // recursive delete, backend rmdir, dcache evict, and
                // observer dispatch.
                let rmdir_result = self.rmdir(path, ctx, recursive)?;
                return Ok(SysUnlinkResult {
                    hit: rmdir_result.hit,
                    entry_type: DT_DIR,
                    post_hook_needed: rmdir_result.post_hook_needed,
                    path: path.to_string(),
                    content_id: entry.content_id,
                    size: entry.size,
                });
            }
            // DT_MOUNT (2) → full unmount lifecycle (metastore + dcache + routing
            // table). Returns hit=true so callers don't need a separate
            // Python-side `unmount()` shim — `sys_unlink(mount_path)` is the
            // single entry point.
            DT_MOUNT => {
                // The live route was installed under the mount's TARGET
                // zone (`add_mount(path, target_zone)`), while metastore
                // rows carry the PARENT zone in `zone_id` and the target
                // in `target_zone_id`. Synthesized entries set both to
                // the target. Prefer `target_zone_id` so the route
                // removal below hits the right zone in both shapes.
                let zone_id = entry
                    .target_zone_id
                    .clone()
                    .or_else(|| entry.zone_id.clone())
                    .unwrap_or_else(|| ctx.zone_id.clone());
                // Fail closed (#4343): a failed durable-row delete keeps
                // the route installed and surfaces here, instead of the
                // unmount looking successful and the mount resurrecting
                // on the next restart/replay. A row WITHOUT a live route
                // is the normal pre-replay shape and unlinks row-only —
                // `removed` reflects whether anything actually went away.
                let removed = self.dlc.unmount(self, path, &ctx.zone_id, &zone_id)?;
                return Ok(SysUnlinkResult {
                    hit: removed,
                    entry_type: DT_MOUNT,
                    post_hook_needed: self.delete_hook_count.load(Ordering::Relaxed) > 0,
                    path: path.to_string(),
                    content_id: entry.content_id,
                    size: entry.size,
                });
            }
            // DT_EXTERNAL_STORAGE (5) — connector-backed mounts (oauth/api).
            // Their lifecycle (token revocation, connector teardown) lives
            // in Python; keep as a miss so the Python layer dispatches.
            5 => return miss(entry.entry_type),
            _ => {}
        }

        // 5a. Federation-peer mount short-circuit: when this mount
        // has no local backend (placeholder MountEntry installed by
        // wire_mount_core on the non-SSOT node) but carries a
        // `target_zone_id`, the SSOT for these bytes lives on a peer
        // voter.  Defer the ENTIRE unlink to that peer's typed
        // `NexusVFSService.Delete` — peer's sys_unlink runs the full
        // lifecycle (metastore delete + LocalConnector.delete_file +
        // raft replicates the metastore delete back to us).
        //
        // Order matters: dispatch BEFORE the local metastore delete.
        // If we deleted locally first, raft would replicate the
        // delete to the peer.  When our dispatch RPC then arrived,
        // the peer's sys_unlink would see the entry already gone
        // (metastore miss → miss(0)), skip its backend.delete_file,
        // and the host fs file would persist as an orphan.  Deferring
        // entirely to the peer avoids the race and keeps the SSOT
        // contract clean: ONE sys_unlink runs (the peer's), one
        // metastore commit happens, one backend delete fires.
        // Pure-defer unlink for federation-peer-mounts.  `Some(hit)`
        // = federation route, dispatch result is `hit`; return the
        // SysUnlinkResult with that flag.  `None` = not a federation
        // route; fall through to the local VFS-write-lock + backend
        // delete path below.
        let peer = match file_owner {
            Some(_) => None,
            None => route.via_federation_unlink(self, path),
        };
        if let Some(hit) = peer {
            return Ok(SysUnlinkResult {
                hit,
                entry_type: entry.entry_type,
                post_hook_needed: self.delete_hook_count.load(Ordering::Relaxed) > 0,
                path: path.to_string(),
                content_id: entry.content_id,
                size: entry.size,
            });
        }

        // 5. VFS write lock (DT_REG path)
        let lock_handle =
            self.lock_manager
                .blocking_acquire(path, LockMode::Write, self.vfs_lock_timeout_ms());
        if lock_handle == 0 {
            return Err(KernelError::WouldBlock(format!(
                "timed out acquiring write lock for {path}"
            )));
        }

        // 6. Atomic metastore delete + dcache evict (metadata-first ordering).
        // Metadata is deleted first so the file becomes invisible immediately;
        // on metastore failure the entry remains fully consistent for retry.
        // Backend bytes are cleaned up afterward (best-effort); orphaned objects
        // from a failed backend delete are collected by a background GC sweep.
        // The inverse ordering (backend-first) risks deleting bytes while leaving
        // live metadata if the metastore call fails — unrecoverable data loss.
        let entry_type = entry.entry_type;
        let removed = match file_owner {
            Some(files) => files.unlink(path),
            None => match route.metastore.as_deref() {
                Some(store) => store.delete(path).map(|deleted| deleted.then_some(entry)),
                None => Err(crate::meta_store::MetaStoreError::IOError(
                    "no metastore wired".into(),
                )),
            },
        };
        let entry = match removed {
            Ok(Some(removed)) => removed,
            other => {
                self.lock_manager.do_release(lock_handle);
                other
                    .map_err(|e| KernelError::from_metastore(&e, format!("unlink({path}): {e}")))?;
                return miss(entry_type);
            }
        };
        if file_owner.is_none() {
            if let Some(backend) = route.backend.as_ref() {
                let _ = backend.delete_file(&route.backend_path);
            }
        }

        // 7b. FDT cleanup — close pre-opened fd (if any).
        self.fdt.remove(path);

        // 8. Release VFS lock
        self.lock_manager.do_release(lock_handle);

        // 10. OBSERVE-phase dispatch (§11 OBSERVE): queue FileDelete.
        // Cloned out of `entry` because the SysUnlinkResult below also
        // moves them.
        let etag_for_event = entry.content_id.clone();
        let size_for_event = entry.size;
        self.dispatch_mutation(FileEventType::FileDelete, path, ctx, |ev| {
            ev.size = Some(size_for_event);
            ev.content_id = etag_for_event;
        });

        // 11. Return hit=true with metadata for event payload
        self.dispatch_native_post(&HookContext::Delete(DeleteHookCtx {
            path: path.to_string(),
            identity: HookIdentity::from(ctx),
        }));
        Ok(SysUnlinkResult {
            hit: true,
            entry_type: entry.entry_type,
            post_hook_needed: self.delete_hook_count.load(Ordering::Relaxed) > 0,
            path: path.to_string(),
            content_id: entry.content_id,
            size: entry.size,
        })
    }

    // ── sys_rename ────────────────────────────────────────────────────

    /// Rust syscall: full rename (validate → route → VFS lock → metastore → backend → dcache).
    ///
    /// Returns `hit=true` when Rust completed the full operation.
    /// Returns `hit=false` for DT_MOUNT/DT_PIPE/DT_STREAM → Python fallback.
    pub fn sys_rename(
        &self,
        old_path: &str,
        new_path: &str,
        ctx: &OperationContext,
    ) -> Result<SysRenameResult, KernelError> {
        let mut admission = self.renames.enter()?;
        let result = self.rename_admitted(old_path, new_path, ctx);
        admission.completed = result.as_ref().is_ok_and(|r| r.hit && r.success);
        result
    }

    fn rename_admitted(
        &self,
        old_path: &str,
        new_path: &str,
        ctx: &OperationContext,
    ) -> Result<SysRenameResult, KernelError> {
        let miss = || {
            Ok(SysRenameResult {
                hit: false,
                success: false,
                post_hook_needed: false,
                is_directory: false,
                old_content_id: None,
                old_size: None,
                old_version: None,
                old_modified_at_ms: None,
            })
        };

        // 1. Validate both
        validate_path_fast(old_path)?;
        validate_path_fast(new_path)?;

        // 1c. Permission gate (§13) — Write on both paths.
        self.check_permission(old_path, Permission::Write, ctx)?;
        self.check_permission(new_path, Permission::Write, ctx)?;

        // 1d. Native INTERCEPT PRE hooks (§11 native hooks)
        self.dispatch_native_pre(&HookContext::Rename(RenameHookCtx {
            old_path: old_path.to_string(),
            new_path: new_path.to_string(),
            identity: HookIdentity::from(ctx),
            is_directory: false,
        }))?;

        // 2. Route both
        let old_route = match self.select_route(old_path, &ctx.zone_id)? {
            Some(route) => self.capture_metastore_route(route),
            None => return miss(),
        };
        let new_route = match self.select_route(new_path, &ctx.zone_id)? {
            Some(route) => self.capture_metastore_route(route),
            None => return miss(),
        };
        if old_route.mount_point == new_route.mount_point {
            if let Some(owner) = file_publisher(&old_route)? {
                use crate::abc::object_store::RenameOutcome;
                if !new_route
                    .metastore
                    .as_deref()
                    .is_some_and(|other| std::ptr::addr_eq(owner.namespace(), other))
                {
                    return Err(KernelError::WouldBlock("rename mount is changing".into()));
                }
                let result = owner
                    .rename(old_path, new_path)
                    .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
                let original = match result {
                    RenameOutcome::Missing => {
                        return Err(KernelError::FileNotFound(old_path.into()))
                    }
                    RenameOutcome::DestinationConflict => {
                        return Err(KernelError::FileExists(new_path.into()))
                    }
                    RenameOutcome::Moved(image) => image,
                };
                let is_directory = original.as_ref().is_none_or(|m| m.entry_type == DT_DIR);
                return self.finish_rename(
                    old_path,
                    new_path,
                    ctx,
                    is_directory,
                    original.as_ref(),
                );
            }
        }

        // §2.7. Federation-peer mount side effect: when both paths
        // share a placeholder MountEntry (backend=None +
        // target_zone_id=Some, installed by `wire_mount_core` on
        // non-SSOT voters), FIRE the peer's typed
        // `NexusVFSService.Rename` so the SSOT-side LocalConnector
        // moves the host fs entry.  SUPPLEMENT, not defer-and-return
        // — the local-side flow BELOW (existence check + metastore
        // rename_path for the DT_REG / DT_DIR row) STILL runs so the
        // joiner's VFSRouter / dcache observes the new path
        // IMMEDIATELY for subsequent ops, without waiting for the
        // peer's metastore mutations to round-trip through raft
        // apply.  Raft LWW dedupes the two metastore mutations on
        // `modified_at_ms`.
        //
        // Same-mount gate: cross-mount rename is rejected unconditionally
        // at §6 below (no atomic 2PC for moving bytes across backends),
        // so firing the peer for cross-mount paths would waste an RPC.
        //
        // Best-effort: `supplement_rename` swallows dispatch failure
        // (no reachable voter / RPC error / coordinator without an
        // installed FederationGrpcOps) — the local-side flow proceeds
        // regardless, preserving the legacy "metadata-only rename on
        // backend-less mount succeeds" shape.  PR #81-equivalent
        // silent-miss semantics.  See
        // `feedback_defer_to_peer_only_for_byte_ops` for why this is
        // a supplement (rename produces routing state the joiner
        // needs LOCAL immediately) rather than the pure-defer pattern
        // sys_write / sys_unlink use.
        if old_route.mount_point == new_route.mount_point {
            old_route.supplement_rename(self, old_path, new_path);
        }

        // 3. Sorted VFS lock acquire (deadlock-free: min(old,new) first)
        let (first, second) = if old_path <= new_path {
            (old_path, new_path)
        } else {
            (new_path, old_path)
        };

        let lock1 =
            self.lock_manager
                .blocking_acquire(first, LockMode::Write, self.vfs_lock_timeout_ms());
        let lock2 = if first != second {
            self.lock_manager
                .blocking_acquire(second, LockMode::Write, self.vfs_lock_timeout_ms())
        } else {
            0
        };

        let release_locks = |lm: &LockManager, h1: u64, h2: u64| {
            if h2 > 0 {
                lm.do_release(h2);
            }
            if h1 > 0 {
                lm.do_release(h1);
            }
        };

        // Lock timeout check
        if lock1 == 0 {
            release_locks(&self.lock_manager, lock1, lock2);
            return miss();
        }
        if first != second && lock2 == 0 {
            release_locks(&self.lock_manager, lock1, lock2);
            return miss();
        }

        // 4. Existence check: get old metadata — use full VFS paths (R20.3 contract).
        // backend_path is used only for backend I/O and PAS content_id calculation.
        // The metastore impl serves cache hits from its own internal cache,
        // so no separate dcache fallback is needed.
        let old_meta = self
            .with_metastore_route(&old_route, |ms| ms.get(old_path).ok().flatten())
            .flatten();

        let (is_directory, entry_type) = match &old_meta {
            Some(m) => (m.entry_type == DT_DIR, m.entry_type),
            None => {
                // Check for implicit directory: no explicit entry, but has children
                let child_prefix = format!("{}/", old_path.trim_end_matches('/'));
                let has_children = self
                    .with_metastore_route(&old_route, |ms| {
                        ms.list(&child_prefix)
                            .map(|v| !v.is_empty())
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if has_children {
                    (true, DT_DIR)
                } else {
                    // Source truly does not exist — raise FileNotFound
                    release_locks(&self.lock_manager, lock1, lock2);
                    return Err(KernelError::FileNotFound(old_path.to_string()));
                }
            }
        };

        // DT_PIPE/DT_STREAM: rename not supported (IPC endpoints are identity-bound)
        // DT_MOUNT (2) / DT_EXTERNAL_STORAGE (5): single metastore entries —
        // normal rename logic handles them (backend.rename() is a no-op for mounts).
        match entry_type {
            DT_PIPE | DT_STREAM => {
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(KernelError::IOError(format!(
                    "rename not supported for entry type {} at {}",
                    entry_type, old_path
                )));
            }
            _ => {}
        }

        // 5. Destination handling — full VFS path (R20.3 addressing convention).
        //
        // `rename(2)` replaces an existing destination atomically, and that
        // guarantee is the reason programs use rename at all: write to a temp
        // name, then rename over the target, and a reader sees either the whole
        // old file or the whole new one even if the writer dies mid-way. git,
        // every editor, and every package manager update files this way.
        // Refusing the replace outright made the mount unusable for all of them
        // — `git init` cannot write its own config (nexus#4830).
        //
        // Replacement is only allowed where it is actually atomic and leaves no
        // orphans. File over file is: the PAS backend's own rename replaces the
        // bytes atomically, and the metastore rewrite is one redb transaction
        // whose `insert` overwrites. Anything involving a directory is refused
        // with the errno POSIX specifies, because a directory's children live
        // under its key prefix and replacing it would strand every one of them.
        let new_meta =
            Self::with_captured_metastore_route(&new_route, |ms| ms.get(new_path).ok().flatten())
                .flatten();
        let new_is_dir = match &new_meta {
            Some(m) => m.entry_type == DT_DIR,
            None => Self::with_captured_metastore_route(&new_route, |ms| {
                let prefix = format!("{}/", new_path.trim_end_matches('/'));
                ms.list(&prefix).map(|v| !v.is_empty()).unwrap_or(false)
            })
            .unwrap_or(false),
        };
        let replacing = new_meta.is_some() || new_is_dir;

        if replacing {
            let refusal = if is_directory && !new_is_dir {
                Some("cannot rename a directory over a file")
            } else if !is_directory && new_is_dir {
                Some("cannot rename a file over a directory")
            } else if is_directory && new_is_dir {
                // POSIX permits this when the destination is empty. Telling
                // "empty" from "has children" costs a scan, and no caller needs
                // it yet — so it is refused rather than half-implemented.
                Some("cannot replace a directory")
            } else {
                None
            };
            if let Some(why) = refusal {
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(KernelError::FileExists(format!(
                    "sys_rename: {why}: {new_path}"
                )));
            }
        }

        // 6. Rename — cross-mount vs same-mount
        let is_cross_mount = old_route.mount_point != new_route.mount_point;

        if is_cross_mount {
            // Cross-mount rename is always rejected regardless of addressing mode.
            //
            // For PAS: physically moving bytes requires a distributed 2PC that is
            // not atomic and cannot be compensated without a WAL.
            // For CAS-to-PAS or CAS-to-different-CAS: cloning metadata across
            // content-addressed namespaces leaves the destination pointing at a
            // content_id the destination backend cannot resolve, making the file
            // inaccessible after the source metastore entry is deleted.
            //
            // Callers must use sys_copy + sys_unlink for cross-mount moves.
            release_locks(&self.lock_manager, lock1, lock2);
            return Err(KernelError::IOError(
                "sys_rename: cross-mount rename not supported; use copy + delete instead"
                    .to_string(),
            ));
        } else {
            // Same-mount rename.
            //
            // For PAS (path-addressed) backends, rename bytes on storage BEFORE
            // committing the metastore update. If the backend rename fails the
            // metastore is untouched and the caller sees the error; no orphaned
            // metadata or aliased content_id is created. CAS backends return
            // None/NotSupported from rename_file (bytes are hash-addressed and
            // never moved), so the ordering does not matter for them.
            //
            // Errors from rename_file are propagated for PAS; for CAS/unsupported
            // backends the None result is silently accepted and only the metastore
            // rewrite happens (metadata-only rename, which is correct for CAS).
            // For PAS backends: rename bytes first so a storage failure never
            // leaves metadata committed to a path where no bytes were moved.
            // CAS backends do not move bytes on rename; drive them after metadata.
            let backend_renamed = if !old_route.is_cas {
                match old_route
                    .backend
                    .as_ref()
                    .map(|b| b.rename(&old_route.backend_path, &new_route.backend_path))
                {
                    Some(Err(e)) => {
                        release_locks(&self.lock_manager, lock1, lock2);
                        return Err(KernelError::IOError(format!(
                            "sys_rename: backend rename failed: {e:?}"
                        )));
                    }
                    Some(Ok(())) => true,
                    // None = no Rust backend (external connectors); fall through
                    // to metadata-only rename for those.
                    None => false,
                }
            } else {
                false
            };

            // Commit metadata after PAS bytes are moved (or immediately for CAS).
            // Use full VFS paths — metastore entries written by sys_write use full paths.
            let rename_result = Self::with_captured_metastore_route(&old_route, |ms| {
                ms.rename_path(old_path, new_path, !old_route.is_cas)
            })
            .ok_or_else(|| {
                KernelError::IOError(format!(
                    "sys_rename: no metastore for {}",
                    old_route.mount_point
                ))
            })?;
            if let Err(meta_err) = rename_result {
                // PAS: bytes already moved to new path — try to roll back so the
                // file is accessible again. If rollback also fails, report both
                // errors; data is at new backend path but metadata is at old path.
                if backend_renamed {
                    if let Some(Err(rollback_err)) = old_route
                        .backend
                        .as_ref()
                        .map(|b| b.rename(&new_route.backend_path, &old_route.backend_path))
                    {
                        release_locks(&self.lock_manager, lock1, lock2);
                        return Err(KernelError::from_metastore(
                            &meta_err,
                            format!(
                                "sys_rename: metastore failed and storage rollback also failed \
                             (data at {new_path} is inaccessible): meta={meta_err:?} \
                             rollback={rollback_err:?}"
                            ),
                        ));
                    }
                }
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(KernelError::from_metastore(
                    &meta_err,
                    format!("sys_rename: metastore.rename_path: {meta_err:?}"),
                ));
            }

            // CAS: drive backend rename (no-op for hash-addressed content) after metadata.
            if old_route.is_cas {
                let _ = old_route
                    .backend
                    .as_ref()
                    .map(|b| b.rename(&old_route.backend_path, &new_route.backend_path));
            }
        }

        // 9. Each metastore impl owns its own internal cache and
        // already invalidated old_path / repopulated new_path during
        // ``rename_path`` above. The kernel side has nothing left to do
        // — there is no kernel-global metadata cache to keep in sync.

        // 9b. FDT: re-key pre-opened fd (Unix rename keeps fd valid).
        self.fdt.rename(old_path, new_path);

        // 10. Release sorted locks
        release_locks(&self.lock_manager, lock1, lock2);

        self.finish_rename(old_path, new_path, ctx, is_directory, old_meta.as_ref())
    }

    fn finish_rename(
        &self,
        old_path: &str,
        new_path: &str,
        ctx: &OperationContext,
        is_directory: bool,
        old_meta: Option<&FileMetadata>,
    ) -> Result<SysRenameResult, KernelError> {
        // 11. OBSERVE-phase dispatch (§11 OBSERVE): queue FileRename.
        // Convention (mirrors Python FileEvent for renames): primary
        // `path` is the source, `new_path` is the destination.
        let new_path_owned = new_path.to_string();
        self.dispatch_mutation(FileEventType::FileRename, old_path, ctx, |ev| {
            ev.new_path = Some(new_path_owned);
        });

        // Native POST hooks
        self.dispatch_native_post(&HookContext::Rename(RenameHookCtx {
            old_path: old_path.to_string(),
            new_path: new_path.to_string(),
            identity: HookIdentity::from(ctx),
            is_directory,
        }));

        // Extract old metadata fields for Python post-hook dispatch.
        // Metastore is the SSOT — its internal cache covers what the
        // legacy dcache used to mirror.
        let (rename_old_etag, rename_old_size, rename_old_version, rename_old_modified_at_ms) =
            match old_meta {
                Some(m) => (
                    m.content_id.clone(),
                    Some(m.size),
                    Some(m.version),
                    m.modified_at_ms,
                ),
                None => (None, None, None, None),
            };

        Ok(SysRenameResult {
            hit: true,
            success: true,
            post_hook_needed: self.rename_hook_count.load(Ordering::Relaxed) > 0,
            is_directory,
            old_content_id: rename_old_etag,
            old_size: rename_old_size,
            old_version: rename_old_version,
            old_modified_at_ms: rename_old_modified_at_ms,
        })
    }

    // ── sys_copy ───────────────────────────────────────────────────────

    /// Rust syscall: copy file (validate → route → VFS lock → backend copy → metastore → dcache).
    ///
    /// Three strategies:
    ///   1. Same mount, CAS backend → metadata-only copy (content deduplicated by hash).
    ///   2. Same mount, PAS backend → `backend.copy_file()`, fallback to read+write.
    ///   3. Cross mount → `read_content()` from src + `write_content()` to dst.
    ///
    /// Returns `hit=false` for directories, DT_PIPE/DT_STREAM, or when src not found.
    pub fn sys_copy(
        &self,
        src_path: &str,
        dst_path: &str,
        ctx: &OperationContext,
    ) -> Result<SysCopyResult, KernelError> {
        // Outer entry point — one DT_LINK follow allowed on `src_path`.
        // The recursive call below passes 0 so a chained link rejects.
        // `dst` is never a link follow target — copying INTO an existing
        // link is a write operation that goes through sys_write's link
        // follow path separately.
        self.sys_copy_with_link_depth(src_path, dst_path, ctx, 1)
    }

    fn sys_copy_with_link_depth(
        &self,
        src_path: &str,
        dst_path: &str,
        ctx: &OperationContext,
        max_link_hops: u8,
    ) -> Result<SysCopyResult, KernelError> {
        let miss = || {
            Ok(SysCopyResult {
                hit: false,
                post_hook_needed: false,
                dst_path: dst_path.to_string(),
                content_id: None,
                size: 0,
                version: 0,
                gen: 0,
            })
        };

        // 1. Validate both paths
        validate_path_fast(src_path)?;
        validate_path_fast(dst_path)?;

        // 1c. Permission gate (§13) — Read on src, Write on dst.
        self.check_permission(src_path, Permission::Read, ctx)?;
        self.check_permission(dst_path, Permission::Write, ctx)?;

        // 2. Route both (read access for src, write access for dst)
        let src_route = match self.select_route(src_path, &ctx.zone_id)? {
            Some(r) => r,
            None => return miss(),
        };
        let src_route = self.capture_metastore_route(src_route);
        // Copy can publish a metadata alias without reading any bytes. Check
        // source ownership before every strategy and any destination effect.
        self.check_unscoped_content_io(src_path, &src_route)?;
        // 3. Get source metadata via the routed metastore (internal
        //    cache fast path) — full VFS paths (R20.3 contract).
        let src_meta: FileMetadata = match Self::with_captured_metastore_route(&src_route, |ms| {
            ms.get(src_path).ok().flatten()
        })
        .flatten()
        {
            Some(e) => e,
            None => return Err(KernelError::FileNotFound(src_path.to_string())),
        };

        // 3a. DT_LINK transparent follow on src — copy targets the
        // content the link points at, not the link's metadata entry.
        // (`cp -P` style "copy the link itself" is intentionally not
        // the default; sys_unlink and sys_rename keep operating on the
        // link entry directly.) Resolution runs AFTER routing + metadata
        // load so cold-cache and cross-mount links resolve against
        // authoritative metadata. Recursive call with `max_link_hops=0`
        // rejects chained links via this same branch.
        if let Some(target) = Self::dt_link_target(src_path, &src_meta)? {
            if max_link_hops == 0 {
                return Err(KernelError::PermissionDenied(format!(
                    "DT_LINK chain rejected (ELOOP) at {src_path}"
                )));
            }
            return self.sys_copy_with_link_depth(target, dst_path, ctx, max_link_hops - 1);
        }

        // 4. Reject non-regular files (§12e: explicit error, not miss)
        if src_meta.entry_type != DT_REG {
            return Err(KernelError::InvalidPath(format!(
                "sys_copy: source is not a regular file (entry_type={}): {}",
                src_meta.entry_type, src_path
            )));
        }

        let dst_route = match self.select_route(dst_path, &ctx.zone_id)? {
            Some(r) => r,
            None => return miss(),
        };
        let dst_route = self.capture_metastore_route(dst_route);
        // Copy requires a metadata commit. Refuse before touching destination
        // bytes when no store was captured, even if one appears during I/O.
        if dst_route.metastore.is_none() {
            return Err(KernelError::IOError(format!(
                "sys_copy: no metastore for {}",
                dst_route.mount_point
            )));
        }

        // 6. VFS lock both paths (sorted, deadlock-free)
        let (first, second) = if src_path <= dst_path {
            (src_path, dst_path)
        } else {
            (dst_path, src_path)
        };
        let lock1 =
            self.lock_manager
                .blocking_acquire(first, LockMode::Write, self.vfs_lock_timeout_ms());
        let lock2 = if first != second {
            self.lock_manager
                .blocking_acquire(second, LockMode::Write, self.vfs_lock_timeout_ms())
        } else {
            0
        };

        let release_locks = |lm: &LockManager, h1: u64, h2: u64| {
            if h2 > 0 {
                lm.do_release(h2);
            }
            if h1 > 0 {
                lm.do_release(h1);
            }
        };

        if lock1 == 0 {
            release_locks(&self.lock_manager, lock1, lock2);
            return miss();
        }
        if first != second && lock2 == 0 {
            release_locks(&self.lock_manager, lock1, lock2);
            return miss();
        }

        // Snapshot destination state under the VFS locks. Copy-overwrite
        // is a content mutation, so it bumps the destination generation/version.
        let old_dst_meta: Option<FileMetadata> =
            Self::with_captured_metastore_route(&dst_route, |ms| ms.get(dst_path).ok().flatten())
                .flatten();
        if let Some(meta) = old_dst_meta.as_ref() {
            if meta.entry_type != DT_REG {
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(KernelError::InvalidPath(format!(
                    "sys_copy: destination is not a regular file (entry_type={}): {}",
                    meta.entry_type, dst_path
                )));
            }
        }
        let new_version = old_dst_meta
            .as_ref()
            .map(|m| m.version)
            .unwrap_or(0)
            .saturating_add(1);
        let new_gen = old_dst_meta
            .as_ref()
            .map(|m| m.gen)
            .unwrap_or(0)
            .saturating_add(1);
        let old_dst_content: Option<Vec<u8>> = if !dst_route.is_cas && old_dst_meta.is_some() {
            let content_id = old_dst_meta
                .as_ref()
                .and_then(|m| m.content_id.as_deref())
                .filter(|id| !id.is_empty())
                .unwrap_or(&dst_route.backend_path);
            let backend = match dst_route.backend.as_ref() {
                Some(backend) => backend,
                None => {
                    release_locks(&self.lock_manager, lock1, lock2);
                    return Err(KernelError::IOError(format!(
                        "sys_copy: destination has tracked metadata but no backend: {dst_path}"
                    )));
                }
            };
            match backend.read_content(content_id, ctx) {
                Ok(content) => Some(content),
                Err(e) => {
                    release_locks(&self.lock_manager, lock1, lock2);
                    return Err(KernelError::BackendError(format!(
                        "sys_copy: failed to snapshot destination before overwrite: {e:?}"
                    )));
                }
            }
        } else {
            None
        };

        // For PAS backends, also check backend existence so rollback never
        // deletes a pre-existing untracked file at the destination path.
        // If the backend path already exists (untracked by metastore), reject
        // the copy rather than silently overwriting and potentially losing bytes
        // if the subsequent metastore commit fails.
        if !dst_route.is_cas {
            // Probe via the inline backend Arc — Some(true) means the file
            // exists, Some(false) means NotFound, None means no Rust backend
            // or the backend doesn't implement size probing (treat as
            // unknown — let the actual copy decide).
            let exists = dst_route.backend.as_ref().and_then(|b| {
                match b.get_content_size(&dst_route.backend_path) {
                    Ok(_) => Some(true),
                    Err(crate::abc::object_store::StorageError::NotFound(_)) => Some(false),
                    Err(_) => None,
                }
            });
            if old_dst_meta.is_none() && exists == Some(true) {
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(KernelError::IOError(format!(
                    "sys_copy: destination backend path already exists (untracked): {dst_path}"
                )));
            }
        }

        // Mount spelling can survive replacement. Fast copy requires the
        // captured backend itself to be shared by source and destination.
        let same_backend = matches!(
            (src_route.backend.as_ref(), dst_route.backend.as_ref()),
            (Some(src), Some(dst)) if Arc::ptr_eq(src, dst)
        );

        // Track whether this operation created destination bytes so rollback only
        // deletes bytes we wrote (not pre-existing untracked backend objects).
        let mut wrote_dst_bytes = false;

        let copy_result: Result<(String, u64), KernelError> = if same_backend {
            // Try server-side copy first (PAS backends)
            match src_route
                .backend
                .as_ref()
                .map(|b| b.copy_file(&src_route.backend_path, &dst_route.backend_path))
            {
                Some(Ok(wr)) => {
                    wrote_dst_bytes = true;
                    Ok((wr.content_id, wr.size))
                }
                Some(Err(crate::abc::object_store::StorageError::NotSupported(_))) | None => {
                    // No backend / operation not supported: fall back per addressing mode.
                    // For CAS: metadata-only copy is correct — same content_id, different path.
                    // For PAS: read+write to avoid creating a metadata alias pointing at
                    // source bytes that haven't been physically duplicated.
                    if src_route.is_cas {
                        let content_id = src_meta.content_id.clone().unwrap_or_default();
                        if !content_id.is_empty() {
                            Ok((content_id, src_meta.size))
                        } else {
                            let r =
                                self.copy_via_read_write(&src_route, &dst_route, &src_meta, ctx);
                            if r.is_ok() {
                                wrote_dst_bytes = true;
                            }
                            r
                        }
                    } else {
                        let r = self.copy_via_read_write(&src_route, &dst_route, &src_meta, ctx);
                        if r.is_ok() {
                            wrote_dst_bytes = true;
                        }
                        r
                    }
                }
                Some(Err(e)) => {
                    // Real backend error (disk full, permission denied, etc.) — propagate.
                    Err(KernelError::BackendError(format!("sys_copy: {e:?}")))
                }
            }
        } else {
            // Distinct captured backends: read from source, write to destination.
            let r = self.copy_via_read_write(&src_route, &dst_route, &src_meta, ctx);
            if r.is_ok() {
                wrote_dst_bytes = true;
            }
            r
        };

        let (content_id, size) = match copy_result {
            Ok(r) => r,
            Err(e) => {
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(e);
            }
        };

        // 8. Build destination metadata and persist
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let created_at_ms = old_dst_meta
            .as_ref()
            .and_then(|m| m.created_at_ms)
            .or(Some(now_ms));
        // Use full VFS dst_path for metastore key to match R20.3 convention.
        let meta = self.build_metadata(
            dst_path,
            &dst_route.zone_id,
            DT_REG,
            size,
            Some(content_id.clone()),
            new_gen,
            new_version,
            src_meta.mime_type.clone(),
            created_at_ms,
            Some(now_ms),
        );
        // 9. Atomic commit — metastore is the SSOT; its internal cache
        // is updated write-through by `put`.
        let put_result =
            Self::with_captured_metastore_route(&dst_route, move |ms| ms.put(dst_path, meta))
                .ok_or_else(|| {
                    KernelError::IOError(format!(
                        "sys_copy: no metastore for {}",
                        dst_route.mount_point
                    ))
                });
        let put_result = match put_result {
            Ok(r) => r,
            Err(e) => {
                release_locks(&self.lock_manager, lock1, lock2);
                return Err(e);
            }
        };
        if let Err(e) = put_result {
            // Metastore failed after bytes were written to the destination backend.
            // Restore tracked PAS destinations. Only delete the destination if this
            // operation created previously untracked bytes. An answer that leaves
            // the row possibly stored keeps the copied bytes.
            let rollback_err = if wrote_dst_bytes && e.nothing_stored() {
                if let Some(old_bytes) = old_dst_content.as_ref() {
                    dst_route.backend.as_ref().map(|b| {
                        b.write_content(old_bytes, &dst_route.backend_path, ctx, 0)
                            .map(|_| ())
                    })
                } else if old_dst_meta.is_none() {
                    dst_route
                        .backend
                        .as_ref()
                        .map(|b| b.delete_file(&dst_route.backend_path))
                } else {
                    None
                }
            } else {
                None
            };
            release_locks(&self.lock_manager, lock1, lock2);
            return Err(match rollback_err {
                Some(Err(rollback_err)) => KernelError::from_metastore(
                    &e,
                    format!(
                        "sys_copy: metastore.put failed ({e:?}) and rollback \
                     also failed ({rollback_err:?}); destination bytes at {} may remain",
                        dst_route.backend_path
                    ),
                ),
                _ => KernelError::from_metastore(&e, format!("sys_copy: metastore.put: {e:?}")),
            });
        }

        // 10. Release VFS locks
        release_locks(&self.lock_manager, lock1, lock2);

        // OBSERVE-phase dispatch (§11 OBSERVE): queue FileCopy to
        // the kernel observer ThreadPool. Returns immediately —
        // observer callbacks run off the syscall hot path.
        self.dispatch_mutation(FileEventType::FileCopy, dst_path, ctx, |ev| {
            ev.size = Some(size);
            ev.content_id = Some(content_id.clone());
            ev.version = Some(new_version);
            ev.gen = Some(new_gen);
        });

        Ok(SysCopyResult {
            hit: true,
            post_hook_needed: false,
            dst_path: dst_path.to_string(),
            content_id: Some(content_id),
            size,
            version: new_version,
            gen: new_gen,
        })
    }

    /// Internal: copy content via read_content + write_content (cross-mount or fallback).
    fn copy_via_read_write(
        &self,
        src_route: &crate::vfs_router::RouteResult,
        dst_route: &crate::vfs_router::RouteResult,
        src_meta: &FileMetadata,
        ctx: &OperationContext,
    ) -> Result<(String, u64), KernelError> {
        let content_id = match src_meta.content_id.as_deref().filter(|s| !s.is_empty()) {
            Some(id) => id,
            None => {
                return Err(KernelError::IOError(
                    "sys_copy: source has no content_id".into(),
                ))
            }
        };

        let content = super::native_lookup::optional(
            src_route.namespace_backend(),
            &src_meta.path,
            src_route
                .backend
                .as_ref()
                .map(|b| b.read_content(content_id, ctx)),
        )?
        .ok_or_else(|| {
            KernelError::IOError(format!(
                "sys_copy: failed to read source content at {}",
                src_route.backend_path
            ))
        })?;

        let wr = dst_route
            .backend
            .as_ref()
            .ok_or_else(|| {
                KernelError::IOError(format!(
                    "sys_copy: failed to write destination at {}",
                    dst_route.backend_path
                ))
            })?
            .write_content(&content, &dst_route.backend_path, ctx, 0)
            .map_err(|e| KernelError::BackendError(format!("sys_copy: {e:?}")))?;

        Ok((wr.content_id, wr.size))
    }

    // ── mkdir (Tier 2 override) ────────────────────────────────────────

    /// Tier 2 `mkdir` — optimized inherent body behind
    /// `KernelConvenience::mkdir` (validate → route → backend →
    /// metastore → observer dispatch).
    ///
    /// Returns `hit=true` when the kernel completed the full operation.
    /// `parents=true` creates parent directories; `exist_ok=true`
    /// treats an existing directory as success.
    pub(crate) fn mkdir(
        &self,
        path: &str,
        ctx: &OperationContext,
        parents: bool,
        exist_ok: bool,
    ) -> Result<SysMkdirResult, KernelError> {
        // 1. Validate
        validate_path_fast(path)?;

        // 1c. Permission gate (§13) — Write permission for mkdir.
        self.check_permission(path, Permission::Write, ctx)?;

        // 2. Route (check write access)
        let route = self
            .select_route(path, &ctx.zone_id)?
            .ok_or_else(|| KernelError::FileNotFound(path.to_string()))?;

        // 2.5. mkdir on a mount point itself: the mount IS the
        // directory, by virtue of being a mount.  Materialising a
        // second metadata entry inside the target zone's metastore
        // (a) duplicates what the DT_MOUNT entry already represents
        // and (b) routes the put into the target zone's raft, which
        // races with the zone's leader election on a freshly-created
        // zone (voter ConfState seeded but no leader yet).  The race
        // surfaced as ``ZoneMetaStore.put: not leader, leader hint:
        // None`` and broke TestCrossNodeContentRead /
        // TestCrossZoneDailyWorkflow / TestLastWriterAttribution after
        // federation_zones migrated to combined sys_setattr DT_MOUNT.
        //
        // Honour parents=True first — the caller may rely on
        // ensure_parent_directories materialising the mount-point's
        // parent path (caught by tests/unit/core/test_mount_directory_creation).
        if route.is_mount_point(path) {
            if parents {
                self.ensure_parent_directories(path, ctx)?;
            }
            return Ok(SysMkdirResult {
                hit: true,
                post_hook_needed: false,
            });
        }

        // Check this mount's explicit and implicit directory entries before
        // issuing any mkdir. A failed observation cannot authorize creation.
        let (explicit_exists, implicit_exists) = self
            .with_metastore_route(&route, |ms| {
                let explicit = ms.exists(path)?;
                let implicit = !explicit && ms.is_implicit_directory(path)?;
                Ok((explicit, implicit))
            })
            .transpose()
            .map_err(|e| KernelError::from_metastore(&e, format!("mkdir lookup({path}): {e}")))?
            .unwrap_or_default();

        // A mount served by a peer also needs its native directory created.
        // The local metadata path supplies the inode used for routing children.
        route.supplement_mkdir(self, path, parents, exist_ok);

        if explicit_exists || implicit_exists {
            if !exist_ok && !parents {
                return Err(KernelError::IOError(format!(
                    "Directory already exists: {path}"
                )));
            }
            // A logical inode can outlive an externally removed native dir.
            // Explicit mkdir must materialize the reference before returning.
            // Implicit dir: fall through to create explicit DT_DIR entry.
            if explicit_exists {
                materialize_reference_directory(&route, parents, true)?;
                if parents {
                    self.ensure_parent_directories(path, ctx)?;
                }
                return Ok(SysMkdirResult {
                    hit: true,
                    post_hook_needed: false,
                });
            }
        }

        // 4. A local reference must exist before publishing its inode. Other
        // backends retain their metadata-only directory semantics.
        if route
            .namespace_backend()
            .and_then(|backend| backend.resolve_physical_path(&route.backend_path))
            .is_some()
        {
            materialize_reference_directory(&route, parents, exist_ok || parents)?;
        } else {
            let _ = route
                .backend
                .as_ref()
                .map(|backend| backend.mkdir(&route.backend_path, parents, true));
        }

        // 5. Ensure parent directories
        if parents {
            self.ensure_parent_directories(path, ctx)?;
        }

        // 6. Create directory metadata in metastore (per-mount or global) — full path
        let meta = self.build_metadata(
            path,
            &route.zone_id,
            DT_DIR,
            0,
            None,
            0,
            1,
            Some("inode/directory".to_string()),
            None,
            None,
        );
        // 7. Atomic commit via the per-mount metastore Arc on RouteResult.
        self.on_selected_metastore(Some(&route), "metastore_put", path, |ms| ms.put(path, meta))?;

        // 8. OBSERVE-phase dispatch (§11 OBSERVE): queue DirCreate.
        // Only fires on the newly-created path — the early return at
        // step 3 (already-exists branch) does NOT dispatch because no
        // state actually changed. Parent directories created via
        // ensure_parent_directories don't get individual events; the
        // top-level mkdir event is enough for observers like
        // FileWatchRegistry to invalidate their dcache for the subtree.
        self.dispatch_mutation(FileEventType::DirCreate, path, ctx, |_ev| {});

        Ok(SysMkdirResult {
            hit: true,
            post_hook_needed: false,
        })
    }

    /// Create missing ancestor records in the metastore that owns each path.
    fn ensure_parent_directories(
        &self,
        path: &str,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let mut current = path;
        let mut missing = Vec::new();
        while let Some((parent, _)) = current.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            let route = self.select_route(parent, &ctx.zone_id)?;
            if let Some(route) = &route {
                let (_, surface) =
                    crate::vfs_router::extract_zone_from_canonical(&route.mount_point);
                if surface == parent {
                    break;
                }
            }
            let store = route
                .as_ref()
                .and_then(|r| r.metastore.clone())
                .or_else(|| self.boot_metastore());
            let Some(store) = store else { break };
            if store.exists(parent).map_err(|e| {
                KernelError::from_metastore(&e, format!("mkdir parent({parent}): {e}"))
            })? {
                break;
            }
            let zone = route
                .map(|r| r.zone_id)
                .unwrap_or_else(|| ctx.zone_id.clone());
            missing.push((parent, zone, store));
            current = parent;
        }
        for (parent, zone, store) in missing.into_iter().rev() {
            let meta = self.build_metadata(
                parent,
                &zone,
                DT_DIR,
                0,
                None,
                0,
                1,
                Some("inode/directory".to_string()),
                None,
                None,
            );
            store.put(parent, meta).map_err(|e| {
                KernelError::from_metastore(&e, format!("mkdir parent({parent}): {e}"))
            })?;
        }
        Ok(())
    }

    // ── rmdir (Tier 2 override) ────────────────────────────────────────

    /// Tier 2 `rmdir` — optimized inherent body behind
    /// `KernelConvenience::rmdir` (validate → route → children check →
    /// delete → observer dispatch).
    ///
    /// Returns `hit=true` when the kernel completed the full operation.
    /// Returns `hit=false` for DT_MOUNT/DT_EXTERNAL_STORAGE — unmount is
    /// handled by the mount-lifecycle path, not `rmdir`.
    pub(crate) fn rmdir(
        &self,
        path: &str,
        ctx: &OperationContext,
        recursive: bool,
    ) -> Result<SysRmdirResult, KernelError> {
        let miss = || {
            Ok(SysRmdirResult {
                hit: false,
                post_hook_needed: false,
                children_deleted: 0,
            })
        };

        // 1. Validate
        validate_path_fast(path)?;

        // 1c. Permission gate (§13) — Write permission for rmdir.
        self.check_permission(path, Permission::Write, ctx)?;

        // 2. Route (check write access)
        let route = self
            .select_route(path, &ctx.zone_id)?
            .ok_or_else(|| KernelError::FileNotFound(path.to_string()))?;

        // 3. Get metadata (per-mount or global) — full path
        let entry_type = self.on_selected_metastore(Some(&route), "metastore_get", path, |ms| {
            ms.get(path)
                .map(|entry| entry.map_or(DT_DIR, |m| m.entry_type))
        })?;

        // DT_MOUNT(2) / DT_EXTERNAL_STORAGE(5) → Python handles unmount
        if entry_type == 2 || entry_type == 5 {
            return miss();
        }

        let lock_handle =
            self.lock_manager
                .blocking_acquire(path, LockMode::Write, self.vfs_lock_timeout_ms());
        if lock_handle == 0 {
            return miss();
        }

        // 4. Check children (per-mount or global) — full-path prefix
        let children_result = self
            .with_metastore_route(&route, |ms| {
                let prefix = format!("{}/", path.trim_end_matches('/'));
                let children = ms.list(&prefix).map_err(|e| {
                    KernelError::from_metastore(&e, format!("metastore_list({prefix}): {e}"))
                })?;

                if !children.is_empty() {
                    if !recursive {
                        return Err(KernelError::IOError(format!("Directory not empty: {path}")));
                    }

                    // 5. Recursive: batch delete all children
                    let child_paths: Vec<String> =
                        children.iter().map(|c| c.path.clone()).collect();
                    ms.delete_batch(&child_paths).map_err(|e| {
                        KernelError::from_metastore(
                            &e,
                            format!("metastore_delete_batch({path}): {e}"),
                        )
                    })
                } else {
                    Ok(0)
                }
            })
            .ok_or_else(|| KernelError::IOError("no metastore wired".into()))
            .and_then(|result| result);
        let children_deleted = match children_result {
            Ok(deleted) => deleted,
            Err(err) => {
                self.lock_manager.do_release(lock_handle);
                return Err(err);
            }
        };

        // 6. Backend rmdir — BEFORE the row is deleted, and the result is read.
        //
        // This used to be `let _ = …`, "best-effort", and that discarded the one
        // answer that matters: a backend refusing to remove a non-empty directory.
        // The row was deleted anyway, the call returned success, and the directory
        // stayed on disk — a row gone while the thing it described lives on, which is
        // the worst of the three outcomes (#320).
        //
        // Order is the fix as much as the check: the metastore is the SSOT, so if the
        // backend still has the directory, the row must stay and say so.
        if let Some(backend) = route.namespace_backend() {
            match backend.rmdir(&route.backend_path, recursive) {
                Ok(()) => {}
                // Never had it, or a backend with no directory concept at all
                // (CAS / remote / api connectors) — the row is the whole truth there.
                Err(crate::abc::object_store::StorageError::NotFound(_))
                | Err(crate::abc::object_store::StorageError::NotSupported(_)) => {}
                Err(e) => {
                    self.lock_manager.do_release(lock_handle);
                    // The commonest cause is children this kernel cannot see: a
                    // physical-only subdirectory left by a write that never went
                    // through mkdir. Saying "not empty" for a non-recursive call is
                    // the same answer the metastore check above gives, so a caller
                    // gets one story regardless of which layer noticed.
                    return Err(KernelError::IOError(if recursive {
                        format!("rmdir({path}) failed in the backend: {e:?}")
                    } else {
                        format!("Directory not empty: {path}")
                    }));
                }
            }
        }

        // 7. Delete the parent row only after the backend accepted removal.
        // Metastore implementations invalidate their own cached metadata.
        let delete_result =
            self.on_selected_metastore(Some(&route), "metastore_delete", path, |ms| {
                ms.delete(path)
            });
        if let Err(err) = delete_result {
            self.lock_manager.do_release(lock_handle);
            return Err(err);
        }

        self.fdt.remove_tree(path);
        self.lock_manager.do_release(lock_handle);

        // 9. OBSERVE-phase dispatch (§11 OBSERVE): queue DirDelete.
        // Like mkdir, only the top-level rmdir event fires —
        // recursively-deleted children don't generate individual events
        // (observers needing per-child notifications can list the
        // directory before unlink themselves; the top-level event is
        // the cache-invalidation signal).
        self.dispatch_mutation(FileEventType::DirDelete, path, ctx, |_ev| {});

        Ok(SysRmdirResult {
            hit: true,
            post_hook_needed: false,
            children_deleted,
        })
    }

    // ── Tier 2 convenience methods ────────────────────────────────────

    /// Fast access check: validate + route + metastore existence.
    ///
    /// Returns true if a metadata entry exists for `path` and the
    /// path is routable. ``MetaStore::exists`` is a cache-fast check
    /// when the row is in the impl's internal cache, authoritative
    /// on a cache miss — no false negatives like the legacy
    /// dcache-only check produced.
    ///
    /// `true` is a confirmed entry. A route selection that did not complete
    /// confirms none, exactly as an unreadable row does.
    pub fn access(&self, path: &str, zone_id: &str) -> bool {
        if validate_path_fast(path).is_err() {
            return false;
        }
        let route = match self.vfs_router.try_route(path, zone_id) {
            Ok(Some(r)) => r,
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(%error, path, "access: route selection failed");
                return false;
            }
        };
        self.with_metastore_route(&route, |ms| ms.exists(path).unwrap_or(false))
            .unwrap_or(false)
    }

    /// True when some mount covers `path` in `zone_id`.
    ///
    /// Pure routing: it answers whether the namespace is here, NOT whether a
    /// file exists (that is `access`). A completed selection that finds no
    /// mount is the one signal that no mount covers the path, and the caller
    /// decides what a miss means — a reader can turn an unmounted path into a
    /// clear "outside your mounts" error instead of an ambiguous not-found.
    ///
    /// A selection that did not complete is not that signal, so the answer
    /// stays `true` and the operation on the path reports the failure.
    pub fn is_mounted(&self, path: &str, zone_id: &str) -> bool {
        if validate_path_fast(path).is_err() {
            return false;
        }
        match self.vfs_router.try_route(path, zone_id) {
            Ok(route) => route.is_some(),
            Err(error) => {
                tracing::warn!(%error, path, "is_mounted: route selection failed");
                true
            }
        }
    }

    // ── Internal batch functions (not Tier 1 syscalls) ────────────────

    /// Batch write implementation — sorted VFS lock acquisition,
    /// per-item backend write, grouped metastore commit.
    ///
    /// Called by `sys_write` when `reqs.len() > 1`.
    /// Returns `Vec<Result<SysWriteResult, KernelError>>` with per-item results.
    /// PRE-hooks are NOT dispatched here (caller handles batch pre-hooks).
    fn sys_write_batch_impl(
        &self,
        reqs: &[crate::kernel::WriteRequest],
        ctx: &OperationContext,
    ) -> Vec<Result<SysWriteResult, KernelError>> {
        let n = reqs.len();
        let mut results: Vec<Result<SysWriteResult, KernelError>> = Vec::with_capacity(n);

        let write_miss = || SysWriteResult {
            hit: false,
            content_id: None,
            post_hook_needed: false,
            version: 0,
            gen: 0,
            size: 0,
            is_new: false,
            old_content_id: None,
            old_size: None,
            old_version: None,
            old_modified_at_ms: None,
        };

        // 1. Validate all paths (fail-fast)
        for req in reqs {
            if validate_path_fast(&req.path).is_err() {
                return reqs
                    .iter()
                    .map(|r| Err(KernelError::InvalidPath(r.path.clone())))
                    .collect();
            }
        }

        // A partial write needs the current content ID under the file's write
        // lock. Process the batch in order so a later patch sees an earlier
        // item's committed version. Links also require ordinary path resolution.
        let paths: Vec<_> = reqs.iter().map(|req| req.path.clone()).collect();
        let stats = self.try_stat_batch(&paths, &ctx.zone_id);
        let requires_individual_write = match &stats {
            Ok(rows) => {
                rows.iter()
                    .flatten()
                    .any(|entry| entry.entry_type == crate::meta_store::DT_LINK)
                    || reqs.iter().any(|req| {
                        req.offset != 0
                            || !matches!(
                                self.directory_link_target(&req.path, &ctx.zone_id),
                                Ok(None)
                            )
                    })
            }
            Err(_) => true,
        };
        if requires_individual_write {
            return reqs
                .iter()
                .map(|req| {
                    if stats.is_err() {
                        self.try_stat(&req.path, &ctx.zone_id)?;
                    }
                    self.sys_write_with_link_depth(&req.path, ctx, &req.content, req.offset, 1)
                })
                .collect();
        }

        // 1b. Permission gate + native pre-hooks per item. The previous
        // Call-RPC write_batch path looped through KernelSyscall::sys_write, so
        // batch writes must preserve the same per-path authorization and
        // hook replacement semantics while still using the grouped commit.
        let mut pre_errors: Vec<Option<KernelError>> = vec![None; n];
        let mut replacements: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
        for (i, req) in reqs.iter().enumerate() {
            // The shared write seam runs the §13 gate (`check_permission`)
            // then the mutating hooks; a denial OR a fail-closed hook both
            // surface as `Err` here, same per-path authorization as before.
            match self.apply_mutating_write_hooks(&req.path, ctx, &req.content) {
                Ok(replacement) => replacements.push(replacement),
                Err(e) => {
                    pre_errors[i] = Some(e);
                    replacements.push(None);
                }
            }
        }

        // Keep a failed route with its request so other items can still commit.
        let global_store = self.boot_metastore();
        let routes: Vec<_> = reqs
            .iter()
            .map(|req| self.select_route(&req.path, &ctx.zone_id))
            .collect();

        // 3. Sorted VFS lock acquisition for all paths
        let mut lock_handles: Vec<u64> = vec![0; n];
        {
            // Sort indices by path to avoid deadlock
            let mut indices: Vec<usize> = (0..n).collect();
            indices.sort_by(|a, b| reqs[*a].path.cmp(&reqs[*b].path));

            for idx in indices {
                if matches!(routes[idx], Ok(Some(_))) && pre_errors[idx].is_none() {
                    lock_handles[idx] = self.lock_manager.blocking_acquire(
                        &reqs[idx].path,
                        LockMode::Write,
                        self.vfs_lock_timeout_ms(),
                    );
                }
            }
        }

        // 4. Write each item — collect metadata for batch put
        // Keep the original request index and its resolved route through commit.
        let mut batch_meta = Vec::new();
        // What each item's write replaced, until its row is stored.
        let mut replaced: Vec<Option<pre_image::PreImage>> = Vec::new();
        replaced.resize_with(n, || None);

        for (i, (req, route_opt)) in reqs.iter().zip(routes.iter()).enumerate() {
            if let Some(e) = pre_errors[i].take() {
                results.push(Err(e));
                continue;
            }

            let route = match route_opt {
                Ok(Some(r)) => r,
                Ok(None) => {
                    results.push(Ok(write_miss()));
                    continue;
                }
                Err(error) => {
                    results.push(Err(error.clone()));
                    continue;
                }
            };

            // Lock timeout check
            if lock_handles[i] == 0 {
                results.push(Err(KernelError::WouldBlock(format!(
                    "write lock timed out at {}",
                    req.path
                ))));
                continue;
            }

            // Backend write. ``sys_write_batch`` keeps per-item error
            // semantics: a failure only taints that item's result, not the
            // whole batch.
            let effective_content = replacements[i].as_deref().unwrap_or(&req.content);
            let publisher = match file_publisher(route) {
                Ok(publisher) => publisher,
                Err(error) => {
                    results.push(Err(error));
                    continue;
                }
            };
            if let Some(publisher) = publisher {
                results.push(self.publish_regular_file(
                    publisher,
                    &req.path,
                    &route.zone_id,
                    effective_content,
                    req.offset,
                ));
                continue;
            }
            let store = route.metastore.as_deref().or(global_store.as_deref());
            if route.backend.is_some() && store.is_none() {
                results.push(Err(KernelError::IOError("no metastore wired".into())));
                continue;
            }
            if let Some(backend) = route.backend.as_deref() {
                match pre_image::capture(backend, &route.backend_path, 0, effective_content.len()) {
                    Ok(before) => replaced[i] = before,
                    Err(error) => {
                        results.push(Err(error));
                        continue;
                    }
                }
            }
            let write_result = match route
                .backend
                .as_ref()
                .map(|backend| {
                    backend.write_content(effective_content, &route.backend_path, ctx, 0)
                })
                .transpose()
            {
                Ok(written) => written,
                Err(error) => {
                    let error = KernelError::BackendError(format!("{error:?}"));
                    results.push(Err(pre_image::undo(replaced[i].take(), error)));
                    continue;
                }
            };

            match write_result {
                Some(wr) => {
                    if let Some(replaced) = replaced[i].as_mut() {
                        replaced.written();
                    }
                    let batch_old_entry = match read_metadata(store, &req.path) {
                        Ok(entry) => entry,
                        Err(error) => {
                            results.push(Err(pre_image::undo(replaced[i].take(), error)));
                            continue;
                        }
                    };
                    let old_version = batch_old_entry.as_ref().map(|e| e.version).unwrap_or(0);
                    let old_gen = batch_old_entry.as_ref().map(|e| e.gen).unwrap_or(0);
                    let new_version = old_version + 1;
                    let new_gen = old_gen.saturating_add(1);

                    // Collect metadata for batch put (instead of N individual puts)
                    let meta = self.build_metadata(
                        &req.path,
                        &route.zone_id,
                        DT_REG,
                        wr.size,
                        Some(wr.content_id.clone()),
                        new_gen,
                        new_version,
                        None,
                        None,
                        None,
                    );
                    // Defer dcache + metastore commit to step 4b so
                    // we can group raft proposes per mount and mark
                    // each result hit/miss based on the actual
                    // commit outcome rather than eagerly lying.
                    results.push(Ok(self.file_write_result(
                        &meta,
                        wr,
                        batch_old_entry.as_ref(),
                    )));
                    batch_meta.push((i, route, meta));
                }
                None => {
                    results.push(Ok(write_miss()));
                }
            }
        }

        // 4b. Atomic per-item commit. Per-mount items dispatch through the
        // mount's own metastore (raft propose for federation zones); global
        // items (no per-mount metastore) collect into a batch put since the
        // global LocalMetaStore can do that as one redb txn. A commit failure
        // becomes an error on each affected request, as in the single-write path.
        if !batch_meta.is_empty() {
            let mut global_items: Vec<(String, crate::meta_store::FileMetadata)> = Vec::new();
            let mut global_idx: Vec<usize> = Vec::new();
            for (idx, route, meta) in batch_meta {
                let path = &reqs[idx].path;
                if let Some(store) = route.metastore.as_deref() {
                    if let Err(refusal) = store.put(path, meta) {
                        let error = KernelError::from_metastore(&refusal, refusal.to_string());
                        results[idx] = Err(if refusal.nothing_stored() {
                            pre_image::undo(replaced[idx].take(), error)
                        } else {
                            error
                        });
                    }
                    replaced[idx] = None;
                } else {
                    global_items.push((path.clone(), meta));
                    global_idx.push(idx);
                }
            }
            // An item is in this list only if its write found a metastore.
            let shared = global_store.as_ref().filter(|_| !global_items.is_empty());
            if let Some(Err(refusal)) = shared.map(|ms| ms.put_batch(&global_items)) {
                let error = KernelError::from_metastore(
                    &refusal,
                    format!("metastore_put_batch: {refusal:?}"),
                );
                for (idx, (path, proposed)) in global_idx.into_iter().zip(&global_items) {
                    // A batch can fail part-way, with earlier rows stored. A
                    // file goes back only when its row was read and is still
                    // older than the one proposed.
                    let unstored = refusal.nothing_stored()
                        && shared.is_some_and(|ms| {
                            matches!(ms.get(path), Ok(row) if row.as_ref().is_none_or(|row| row.gen < proposed.gen))
                        });
                    results[idx] = Err(if unstored {
                        pre_image::undo(replaced[idx].take(), error.clone())
                    } else {
                        error.clone()
                    });
                }
            }
        }

        // 5. Release all VFS locks
        for handle in &lock_handles {
            if *handle > 0 {
                self.lock_manager.do_release(*handle);
            }
        }

        // OBSERVE-phase dispatch (§11 OBSERVE): queue FileWrite per
        // successfully committed item. Fires after lock release, matching
        // the single-write sys_write dispatch pattern.
        for (i, req) in reqs.iter().enumerate() {
            if let Some(Ok(ref r)) = results.get(i) {
                if r.hit {
                    self.notify_file_write(&req.path, ctx, r);
                }
            }
        }

        results
    }

    /// Batch read implementation — Phase A (per-item auth + hooks)
    /// → Phase B (coalesce + rayon parallel fetch).
    ///
    /// Called by `sys_read` when `reqs.len() > 1`. Uses
    /// `read_batch_max_aggregate_bytes` from kernel config as the DoS cap.
    fn sys_read_batch_impl<T: From<SysReadResult>>(
        &self,
        reqs: &[crate::kernel::ReadRequest],
        ctx: &OperationContext,
        native: Option<SelectSource<'_, T>>,
        mode: ReadMode,
    ) -> Vec<Result<T, KernelError>> {
        let declared_namespace = self.vfs_router.mount_namespace.get().is_some();
        let n = reqs.len();
        let mut results: Vec<Option<Result<T, KernelError>>> = (0..n).map(|_| None).collect();
        let mut resolved: Vec<Option<ResolvedRead>> = (0..n).map(|_| None).collect();

        let mut views = BatchFileViews::default();
        // Phase A — validate, permission, route, metadata lookup.
        for (i, req) in reqs.iter().enumerate() {
            // 1. Path validation
            if let Err(e) = validate_path_fast(&req.path) {
                results[i] = Some(Err(e));
                continue;
            }
            if self.trie.lookup(&req.path).is_some() {
                results[i] = Some(Err(KernelError::FileNotFound(req.path.clone())));
                continue;
            }
            let cursor = ReadCursor {
                hops: 1,
                timeout_ms: req.timeout_ms,
                range: req.range(),
                mode,
            };
            let route = match self.admit_read_location(&req.path, ctx, cursor, native) {
                Ok(ReadLocation::Local(Ok(route))) => route,
                Ok(ReadLocation::Local(Err(error))) => {
                    results[i] = Some(Err(error));
                    continue;
                }
                Ok(ReadLocation::Selected(read)) => {
                    results[i] = Some(Ok(read));
                    continue;
                }
                Err(error) => {
                    results[i] = Some(Err(error));
                    continue;
                }
            };
            if let Err(error) = self.check_unscoped_content_io(&req.path, &route) {
                results[i] = Some(Err(error));
                continue;
            }
            let view = match views.get(&route) {
                Ok(view) => view,
                Err(error) => {
                    results[i] = Some(Err(error));
                    continue;
                }
            };
            let mount = ReadMount {
                route,
                view,
                declared_namespace,
            };
            let entry = match mount.metadata(&req.path) {
                Ok(entry) => entry,
                Err(error) => {
                    results[i] = Some(Err(error));
                    continue;
                }
            };
            if matches!(mode, ReadMode::Device(_))
                && entry
                    .as_ref()
                    .is_some_and(|row| row.entry_type != crate::meta_store::DT_LINK)
            {
                results[i] = Some(Err(device_path_error(&req.path)));
                continue;
            }
            if entry
                .as_ref()
                .is_some_and(|m| matches!(m.entry_type, DT_PIPE | DT_STREAM))
            {
                results[i] = Some(Err(KernelError::IOError(format!(
                    "batch read does not support pipes/streams: {}",
                    req.path
                ))));
                continue;
            }
            // An empty range still needs a successful lookup and access checks.
            if req.len == Some(0) && mount.view.is_none() {
                if let Some(m) = entry.as_ref() {
                    if m.entry_type != crate::meta_store::DT_LINK {
                        results[i] = Some(Ok(SysReadResult {
                            data: Some(Vec::new()),
                            post_hook_needed: self.read_hook_count.load(Ordering::Relaxed) > 0,
                            content_id: m.content_id.clone(),
                            gen: m.gen,
                            entry_type: m.entry_type,
                            stream_next_offset: None,
                        }
                        .into()));
                        continue;
                    }
                }
            }
            resolved[i] = Some(ResolvedRead { mount, entry });
        }

        if let Some(select) = native {
            self.prepare_registered_batch_misses(
                reqs,
                ctx,
                &mut resolved,
                &mut results,
                select,
                mode,
            );
        }

        if matches!(mode, ReadMode::Device(_)) {
            return results
                .into_iter()
                .zip(reqs)
                .map(|(item, req)| item.unwrap_or_else(|| Err(device_path_error(&req.path))))
                .collect();
        }

        // Aggregate-bytes cap from kernel config.
        let cap = self.read_batch_max_aggregate_bytes();
        if cap < usize::MAX {
            use std::collections::HashMap;
            let mut sizes: HashMap<ReadGroup, usize> = HashMap::new();
            let mut declared: usize = 0;
            // Indices to clear from `resolved` after the scan.
            let mut reject: Vec<usize> = Vec::new();
            for i in 0..n {
                let r = match resolved[i].as_ref() {
                    Some(r) => r,
                    None => continue,
                };
                let meta = match r.entry.as_ref() {
                    Some(m) => m,
                    None => {
                        results[i] = Some(Err(KernelError::IOError(format!(
                            "sys_read cannot bound metadata-less path under cap (cap={} bytes)",
                            cap
                        ))));
                        reject.push(i);
                        continue;
                    }
                };
                if meta.entry_type == crate::meta_store::DT_LINK {
                    results[i] = Some(Err(KernelError::IOError(format!(
                        "sys_read cannot pre-bound DT_LINK target size (cap={} bytes)",
                        cap
                    ))));
                    reject.push(i);
                    continue;
                }
                let cid = meta.content_id.as_deref().unwrap_or_default();
                let key = r.group_key(&reqs[i], cid);
                let span = key.range.within(meta.size);
                let blob_size = usize::try_from(span.end - span.start).unwrap_or(usize::MAX);
                if cid.is_empty() {
                    declared = declared.saturating_add(blob_size);
                } else {
                    let prev = sizes.entry(key).or_insert(0);
                    if blob_size > *prev {
                        declared = declared.saturating_add(blob_size - *prev);
                        *prev = blob_size;
                    }
                }
                if declared > cap {
                    for j in i..n {
                        if results[j].is_none() && resolved[j].is_some() {
                            results[j] = Some(Err(KernelError::IOError(format!(
                                "sys_read declared aggregate {} bytes exceeds {} bytes cap",
                                declared, cap
                            ))));
                            reject.push(j);
                        }
                    }
                    break;
                }
            }
            for idx in reject {
                resolved[idx] = None;
            }
        }

        // Coalesce only within one captured storage pair. Equal mount names
        // and content IDs do not identify a backend after mount replacement.
        use std::collections::HashMap;
        let mut groups: HashMap<ReadGroup, Vec<usize>> = HashMap::new();
        let mut singletons: Vec<usize> = Vec::new();
        for (i, slot) in resolved.iter().enumerate() {
            if results[i].is_some() {
                continue;
            }
            let r = match slot {
                Some(r) => r,
                None => continue,
            };
            let cid = r
                .entry
                .as_ref()
                .and_then(|e| e.content_id.as_deref())
                .unwrap_or("");
            if cid.is_empty()
                || r.mount.route.metastore.is_none()
                || (r.mount.view.is_none() && r.mount.route.backend.is_none())
            {
                singletons.push(i);
            } else {
                groups
                    .entry(r.group_key(&reqs[i], cid))
                    .or_default()
                    .push(i);
            }
        }

        // Phase B fan-out — bounded parallelism over distinct work units.
        use rayon::prelude::*;

        enum Unit {
            Group {
                indices: Vec<usize>,
                range: contracts::FileRange,
            },
            Singleton {
                idx: usize,
            },
        }

        let group_vec: Vec<(ReadGroup, Vec<usize>)> = groups.into_iter().collect();
        let mut units: Vec<Unit> = Vec::with_capacity(group_vec.len() + singletons.len());
        for (key, indices) in group_vec {
            units.push(Unit::Group {
                indices,
                range: key.range,
            });
        }
        for i in singletons {
            units.push(Unit::Singleton { idx: i });
        }

        let max_conc = self.read_batch_max_concurrency().max(1);
        let chunk_size = units.len().div_ceil(max_conc).max(1);

        let scattered: Vec<(usize, Result<SysReadResult, KernelError>)> = units
            .par_chunks(chunk_size)
            .flat_map_iter(|chunk| {
                let mut local: Vec<(usize, Result<SysReadResult, KernelError>)> =
                    Vec::with_capacity(chunk.len() * 2);
                for unit in chunk {
                    match unit {
                        Unit::Group { indices, range } => {
                            let lead = indices[0];
                            let req = &reqs[lead];
                            let lead_route = &resolved[lead]
                                .as_ref()
                                .expect("resolved set in Phase A")
                                .mount;
                            let shared =
                                self.sys_read_content_only(&req.path, ctx, lead_route, *range);
                            for &i in indices.iter() {
                                let consumer =
                                    resolved[i].as_ref().expect("resolved set in Phase A");
                                let consumer_route = &consumer.mount;
                                // A path may have been enrolled since Phase A.
                                // Recheck its own policy before sharing any bytes,
                                // even when an ordinary path leads the group.
                                if let Err(error) = self
                                    .check_unscoped_content_io(&reqs[i].path, &consumer_route.route)
                                {
                                    local.push((i, Err(error)));
                                    continue;
                                }
                                let window = if *range == contracts::FileRange::WHOLE {
                                    reqs[i].range()
                                } else {
                                    contracts::FileRange::WHOLE
                                };
                                if i == lead {
                                    local.push((i, clone_read_result(&shared, window, None)));
                                    continue;
                                }
                                let fresh_meta = match consumer_route.metadata(&reqs[i].path) {
                                    Ok(entry) => entry,
                                    Err(error) => {
                                        local.push((i, Err(error)));
                                        continue;
                                    }
                                };
                                let bytes_match = match (&shared, &fresh_meta) {
                                    (Ok(read), Some(meta))
                                        if read.content_id.is_some()
                                            && read.content_id == meta.content_id =>
                                    {
                                        // For another offset of the same path, preserve the
                                        // generation and writer of the observed read.
                                        req.path != reqs[i].path
                                            || (consumer.entry.as_ref() == Some(meta)
                                                && read.gen == meta.gen
                                                && read.entry_type == meta.entry_type)
                                    }
                                    _ => false,
                                };
                                if bytes_match {
                                    local.push((
                                        i,
                                        clone_read_result(&shared, window, fresh_meta.as_ref()),
                                    ));
                                } else {
                                    let r = self.sys_read_content_only(
                                        &reqs[i].path,
                                        ctx,
                                        consumer_route,
                                        reqs[i].range(),
                                    );
                                    local.push((i, r));
                                }
                            }
                        }
                        Unit::Singleton { idx } => {
                            let req = &reqs[*idx];
                            let route = &resolved[*idx]
                                .as_ref()
                                .expect("resolved set in Phase A")
                                .mount;
                            let r = self.sys_read_content_only(&req.path, ctx, route, req.range());
                            local.push((*idx, r));
                        }
                    }
                }
                local.into_iter()
            })
            .collect();

        for (i, r) in scattered {
            results[i] = Some(r.map(T::from));
        }

        results.into_iter().map(|o| o.unwrap()).collect()
    }

    /// Serve a peer's one-level lookup from this node. A completed local scan
    /// may return no entries. An unavailable directory authority returns its error.
    pub fn sys_readdir_peer_dispatch(
        &self,
        parent_path: &str,
        zone_id: &str,
        is_admin: bool,
    ) -> Result<Vec<(String, u8)>, KernelError> {
        self.try_directory_entries(parent_path, zone_id, is_admin, DirectoryScan::Peer(None))
    }

    pub fn sys_readdir(
        &self,
        path: &str,
        zone: &str,
        is_admin: bool,
        opts: crate::kernel::syscall::ReaddirOpts,
    ) -> Vec<(String, u8)> {
        self.directory_entries(path, zone, is_admin, DirectoryScan::Client(opts), &mut None)
    }

    /// Existence-aware directory listing — the POSIX-correct composition of
    /// [`Self::sys_readdir`] (pure child enumeration) and [`Self::sys_stat`]
    /// (the existence+type authority).
    ///
    /// `sys_readdir` alone returns an empty `Vec` for a path that does not
    /// exist, an empty directory, OR one it cannot route — indistinguishable,
    /// because enumeration has no not-found channel. This wrapper disambiguates
    /// ONLY the empty case (so the non-empty hot path pays nothing) by asking
    /// `sys_stat`, the single existence SSOT:
    ///   * exists + directory/mount  → `Ok(<entries>)` (a real, possibly empty dir);
    ///   * exists but not a directory → `Err(InvalidPath)` (ENOTDIR);
    ///   * does not exist anywhere    → `Err(FileNotFound)` (ENOENT).
    ///
    /// This keeps `sys_stat` ⊥ `sys_readdir` perfectly orthogonal — point
    /// metadata vs. pure enumeration, neither re-implements the other — while
    /// the boundaries that owe callers a POSIX result (the plugin C-ABI's
    /// documented `NotFound`, the gRPC `Readdir` RPC) get the distinction by
    /// composing the two. Internal enumerators that only want "the children I
    /// can see" keep calling `sys_readdir`.
    ///
    /// `opts` carries straight through to `sys_readdir` (recursive /
    /// limit — see [`crate::kernel::syscall::ReaddirOpts`]); the
    /// existence disambiguation is orthogonal to enumeration mode
    /// (`sys_stat` of the parent is the same regardless), so a recursive
    /// or capped listing gets the identical POSIX not-found semantics.
    #[inline]
    pub fn sys_readdir_checked(
        &self,
        parent_path: &str,
        zone_id: &str,
        is_admin: bool,
        opts: crate::kernel::syscall::ReaddirOpts,
    ) -> Result<Vec<(String, u8)>, KernelError> {
        let entries = self.try_directory_entries(
            parent_path,
            zone_id,
            is_admin,
            DirectoryScan::Client(opts),
        )?;
        if entries.is_empty() {
            self.check_empty_directory(parent_path, zone_id)?;
        }
        Ok(entries)
    }

    pub(super) fn check_empty_directory(&self, path: &str, zone: &str) -> Result<(), KernelError> {
        match self.try_stat(path, zone)? {
            None => Err(KernelError::FileNotFound(path.to_owned())),
            Some(s) if !s.is_directory => {
                Err(KernelError::InvalidPath(format!("not a directory: {path}")))
            }
            Some(_) => Ok(()),
        }
    }

    /// Paginated readdir: returns a page of children with cursor-based
    /// pagination. `limit=0` returns all (backward compat). Cursor is
    /// the last path from the previous page.
    ///
    /// Dispatches `/__sys__/…` paths to their registered
    /// [`crate::core::synthetic_view::SyntheticViewProvider`] (locks, zones, auth keys).
    pub fn readdir_paged(
        &self,
        parent_path: &str,
        zone_id: &str,
        is_admin: bool,
        limit: usize,
        cursor: Option<&str>,
    ) -> super::ReadDirResult {
        // Synthetic views — one dispatch covering every registered view. A
        // new view is a `synthetic_views.register(…)`, never another branch here.
        //
        // Every view lives under `/__sys__/`, so an ordinary readdir pays
        // exactly one `starts_with` and never touches the registry.
        if let Some((provider, sub_path)) = contracts::is_system_path(parent_path)
            .then(|| self.synthetic_views.resolve(parent_path))
            .flatten()
        {
            // A refused caller gets an empty listing rather than an
            // error: an error would tell them whether the entry exists.
            if provider.admin_only() && !is_admin {
                return super::ReadDirResult {
                    items: Vec::new(),
                    next_cursor: None,
                    has_more: false,
                };
            }
            let mut all = provider.readdir(self, &sub_path);
            // Sorting is what makes the cursor well-defined — a provider
            // hands back entries in whatever order its SSOT holds them.
            all.sort_by(|(a, _), (b, _)| a.cmp(b));
            let start_idx = match cursor {
                Some(c) => all
                    .iter()
                    .position(|(name, _)| name.as_str() > c)
                    .unwrap_or(all.len()),
                None => 0,
            };
            let page = &all[start_idx..];
            let effective_limit = if limit == 0 { 10_000 } else { limit };
            let has_more = page.len() > effective_limit;
            let items: Vec<(String, u8)> = page.iter().take(effective_limit).cloned().collect();
            let next_cursor = if has_more {
                items.last().map(|(name, _)| name.clone())
            } else {
                None
            };
            return super::ReadDirResult {
                items,
                next_cursor,
                has_more,
            };
        }

        // Normal readdir with optional pagination.
        let all = self.sys_readdir(
            parent_path,
            zone_id,
            is_admin,
            crate::kernel::syscall::ReaddirOpts::default(),
        );

        if limit == 0 {
            return super::ReadDirResult {
                items: all,
                next_cursor: None,
                has_more: false,
            };
        }

        // Apply cursor: skip entries up to and including the cursor path.
        let start_idx = if let Some(c) = cursor {
            all.iter()
                .position(|(p, _)| p.as_str() > c)
                .unwrap_or(all.len())
        } else {
            0
        };

        let end_idx = (start_idx + limit).min(all.len());
        let items: Vec<(String, u8)> = all[start_idx..end_idx].to_vec();
        let has_more = end_idx < all.len();
        let next_cursor = if has_more {
            items.last().map(|(p, _)| p.clone())
        } else {
            None
        };

        super::ReadDirResult {
            items,
            next_cursor,
            has_more,
        }
    }
}

#[cfg(test)]
mod read_batch_tests {
    use crate::abc::object_store::{ObjectStore, StorageError, WriteResult};
    use crate::kernel::{Kernel, KernelError};
    use contracts::OperationContext;
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn ctx() -> OperationContext {
        // Admin + system bypass — fine for unit tests.
        OperationContext::new("test", "root", true, None, true)
    }

    /// Minimal in-memory backend — enough for write + read round-trips.
    #[derive(Default)]
    struct MemBackend {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl ObjectStore for MemBackend {
        fn name(&self) -> &str {
            "mem"
        }

        fn write_content(
            &self,
            content: &[u8],
            content_id: &str,
            _ctx: &OperationContext,
            offset: u64,
        ) -> Result<WriteResult, StorageError> {
            let mut map = self.blobs.lock();
            let entry = map.entry(content_id.to_string()).or_default();
            let start = offset as usize;
            if start > entry.len() {
                entry.resize(start, 0);
            }
            let end = start + content.len();
            if end > entry.len() {
                entry.resize(end, 0);
            }
            entry[start..end].copy_from_slice(content);
            let size = entry.len() as u64;
            Ok(WriteResult {
                content_id: content_id.to_string(),
                version: content_id.to_string(),
                size,
            })
        }

        fn read_content(
            &self,
            content_id: &str,
            _ctx: &OperationContext,
        ) -> Result<Vec<u8>, StorageError> {
            self.blobs
                .lock()
                .get(content_id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound(content_id.into()))
        }

        fn delete_file(&self, path: &str) -> Result<(), StorageError> {
            self.blobs.lock().remove(path);
            Ok(())
        }

        fn get_content_size(&self, content_id: &str) -> Result<u64, StorageError> {
            self.blobs
                .lock()
                .get(content_id)
                .map(|d| d.len() as u64)
                .ok_or_else(|| StorageError::NotFound(content_id.into()))
        }

        fn copy_file(&self, src: &str, dst: &str) -> Result<WriteResult, StorageError> {
            let mut map = self.blobs.lock();
            let data = map
                .get(src)
                .cloned()
                .ok_or_else(|| StorageError::NotFound(src.into()))?;
            let size = data.len() as u64;
            map.insert(dst.to_string(), data);
            Ok(WriteResult {
                content_id: dst.to_string(),
                version: dst.to_string(),
                size,
            })
        }
    }

    /// Kernel pre-wired with an in-memory backend at `/`.
    fn kernel_with_backend() -> Kernel {
        let k = Kernel::new();
        let backend: Arc<dyn ObjectStore> = Arc::new(MemBackend::default());
        k.add_mount(
            "/",
            contracts::ROOT_ZONE_ID,
            Some(backend),
            None,
            None,
            false,
        )
        .expect("add_mount");
        k
    }

    /// Helper to build a ReadRequest with default timeout.
    fn rreq(path: &str, offset: u64, len: Option<u64>) -> crate::kernel::ReadRequest {
        crate::kernel::ReadRequest {
            path: path.into(),
            offset,
            len,
            timeout_ms: 5000,
        }
    }

    #[test]
    fn read_batch_empty_input_returns_empty_vec() {
        let k = Kernel::new();
        let out = k.sys_read(&[], &ctx());
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn read_batch_invalid_path_yields_per_item_err() {
        let k = Kernel::new();
        let reqs = vec![
            rreq("", 0, None),
            rreq("/definitely/does/not/exist", 0, None),
        ];
        let out = k.sys_read(&reqs, &ctx());
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0], Err(KernelError::InvalidPath(_))));
        assert!(matches!(out[1], Err(KernelError::FileNotFound(_))));
    }

    #[test]
    fn is_mounted_reflects_route_presence_not_file_existence() {
        // A kernel with a mount at `/` covers every path, whether or not a file
        // exists there — is_mounted is pure routing, distinct from access.
        let mounted = kernel_with_backend();
        assert!(mounted.is_mounted("/anything/here", contracts::ROOT_ZONE_ID));
        assert!(mounted.is_mounted("/no/such/file.txt", contracts::ROOT_ZONE_ID));

        // A kernel with no mounts covers nothing: the miss a caller turns into
        // an "outside your mounts" error rather than a plain not-found.
        let bare = Kernel::new();
        assert!(!bare.is_mounted("/anything/here", contracts::ROOT_ZONE_ID));

        // An invalid path is never mounted.
        assert!(!mounted.is_mounted("", contracts::ROOT_ZONE_ID));
    }

    #[test]
    fn read_batch_single_file_round_trip() {
        let k = kernel_with_backend();
        let c = ctx();
        k.sys_write_with_link_depth("/r3.txt", &c, b"hi there", 0, 1)
            .expect("write");
        let reqs = vec![rreq("/r3.txt", 0, None)];
        let out = k.sys_read(&reqs, &c);
        assert_eq!(out.len(), 1);
        let r = out[0].as_ref().expect("inner ok");
        assert_eq!(r.data.as_deref().unwrap(), b"hi there");
    }

    #[test]
    fn readdir_recursive_returns_whole_subtree_single_level_stays_shallow() {
        use crate::kernel::syscall::ReaddirOpts;
        let k = kernel_with_backend();
        let c = ctx();
        let z = contracts::ROOT_ZONE_ID;
        k.mkdir("/d", &c, true, true).expect("mkdir /d");
        k.mkdir("/d/sub", &c, true, true).expect("mkdir /d/sub");
        k.sys_write_with_link_depth("/d/a.txt", &c, b"a", 0, 1)
            .expect("write a");
        k.sys_write_with_link_depth("/d/sub/b.txt", &c, b"b", 0, 1)
            .expect("write b");
        k.sys_write_with_link_depth("/d/sub/c.txt", &c, b"c", 0, 1)
            .expect("write c");

        // Single-level (default): direct children of /d only — grandchildren absent.
        let shallow = k.sys_readdir("/d", z, true, ReaddirOpts::default());
        let shallow_paths: Vec<&str> = shallow.iter().map(|(p, _)| p.as_str()).collect();
        assert!(
            shallow_paths.contains(&"/d/a.txt"),
            "direct child: {shallow_paths:?}"
        );
        assert!(
            shallow_paths.contains(&"/d/sub"),
            "direct child dir: {shallow_paths:?}"
        );
        assert!(
            !shallow_paths.iter().any(|p| p.starts_with("/d/sub/")),
            "single-level must NOT include grandchildren: {shallow_paths:?}"
        );

        // Recursive: the whole subtree in ONE call — grandchildren present.
        let deep = k.sys_readdir(
            "/d",
            z,
            true,
            ReaddirOpts {
                recursive: true,
                limit: None,
            },
        );
        let deep_paths: Vec<&str> = deep.iter().map(|(p, _)| p.as_str()).collect();
        assert!(
            deep_paths.contains(&"/d/sub/b.txt"),
            "recursive incl grandchild: {deep_paths:?}"
        );
        assert!(
            deep_paths.contains(&"/d/sub/c.txt"),
            "recursive incl grandchild: {deep_paths:?}"
        );
        assert!(
            deep.len() > shallow.len(),
            "recursive returns more than single-level"
        );

        // Limit caps the recursive result (path-sorted, deterministic).
        let capped = k.sys_readdir(
            "/d",
            z,
            true,
            ReaddirOpts {
                recursive: true,
                limit: Some(2),
            },
        );
        assert_eq!(capped.len(), 2, "limit caps entry count: {capped:?}");
    }

    #[test]
    fn grep_subtree_walks_and_matches_in_one_scan() {
        use crate::kernel::convenience::{GrepOptions, KernelConvenience};
        let k = kernel_with_backend();
        let c = ctx();
        let z = contracts::ROOT_ZONE_ID;
        k.mkdir("/src", &c, true, true).expect("mkdir /src");
        k.mkdir("/src/inner", &c, true, true)
            .expect("mkdir /src/inner");
        k.write("/src/a.rs", &c, b"fn alpha() {}\nlet x = 1;\n", 0)
            .expect("write a");
        k.write("/src/inner/b.rs", &c, b"fn beta() {}\nfn gamma() {}\n", 0)
            .expect("write b");
        k.write("/src/notes.txt", &c, b"no functions here\n", 0)
            .expect("write notes");
        // Case-insensitivity fixture (literal-ignore-case path).
        k.write("/src/greet.txt", &c, b"Say HELLO There\n", 0)
            .expect("write greet");
        // Binary fixture: invalid UTF-8 whose *bytes* spell "fn zeta" — a
        // correct grep must SKIP it (a text grep skips binaries), so it must
        // never appear in results even though the pattern is present bytewise.
        k.write("/src/bin.dat", &c, b"\xff\xfefn zeta() {}\n", 0)
            .expect("write bin");

        // Regex over the whole subtree in ONE recursive scan (incl grandchild).
        let hits = k
            .grep_subtree("/src", z, true, &c, r"fn\s+\w+", GrepOptions::default())
            .expect("grep ok");
        let files: Vec<&str> = hits.iter().map(|m| m.file.as_str()).collect();
        assert!(
            files.contains(&"/src/a.rs"),
            "matched top-level file: {files:?}"
        );
        assert!(
            files.contains(&"/src/inner/b.rs"),
            "matched grandchild file: {files:?}"
        );
        assert!(
            !files.contains(&"/src/notes.txt"),
            "no fn in notes.txt: {files:?}"
        );
        assert!(
            !files.contains(&"/src/bin.dat"),
            "binary (non-UTF-8) file must be skipped, not matched: {files:?}"
        );
        assert_eq!(
            hits.iter().filter(|m| m.file == "/src/inner/b.rs").count(),
            2,
            "b.rs has two fn lines: {hits:?}"
        );

        // A bad regex is a validation error, not a panic.
        assert!(matches!(
            k.grep_subtree("/src", z, true, &c, r"(", GrepOptions::default()),
            Err(KernelError::InvalidPath(_))
        ));

        // max_results caps total matches deterministically (path-sorted scan).
        let capped = k
            .grep_subtree(
                "/src",
                z,
                true,
                &c,
                r"fn\s+\w+",
                GrepOptions {
                    max_results: 1,
                    ..GrepOptions::default()
                },
            )
            .expect("grep ok");
        assert_eq!(capped.len(), 1, "max_results caps total: {capped:?}");

        // ignore_case toggles the literal-ignore-case path: "hello" misses the
        // "HELLO" line case-sensitively, matches it case-insensitively.
        let sensitive = k
            .grep_subtree("/src", z, true, &c, "hello", GrepOptions::default())
            .expect("grep ok");
        assert!(
            sensitive.iter().all(|m| m.file != "/src/greet.txt"),
            "case-sensitive 'hello' must not match 'HELLO': {sensitive:?}"
        );
        let insensitive = k
            .grep_subtree(
                "/src",
                z,
                true,
                &c,
                "hello",
                GrepOptions {
                    ignore_case: true,
                    ..GrepOptions::default()
                },
            )
            .expect("grep ok");
        assert!(
            insensitive.iter().any(|m| m.file == "/src/greet.txt"),
            "case-insensitive 'hello' must match 'HELLO': {insensitive:?}"
        );
    }

    #[test]
    fn read_batch_coalesces_same_content_id() {
        let k = kernel_with_backend();
        let c = ctx();
        let payload = b"hello vectored world".to_vec();
        k.sys_write_with_link_depth("/coalesce.txt", &c, &payload, 0, 1)
            .expect("write");
        let reqs: Vec<_> = (0..5).map(|_| rreq("/coalesce.txt", 0, None)).collect();
        let out = k.sys_read(&reqs, &c);
        assert_eq!(out.len(), 5);
        for r in &out {
            let r = r.as_ref().expect("ok");
            assert_eq!(r.data.as_deref().unwrap(), payload.as_slice());
        }
    }

    #[test]
    fn read_batch_100_distinct_paths_parallel() {
        let k = kernel_with_backend();
        let c = ctx();
        let mut reqs = Vec::with_capacity(100);
        for i in 0..100u32 {
            let path = format!("/p{i:03}.txt");
            let payload = format!("payload-{i}").into_bytes();
            k.sys_write_with_link_depth(&path, &c, &payload, 0, 1)
                .expect("write");
            reqs.push(rreq(&path, 0, None));
        }
        let out = k.sys_read(&reqs, &c);
        assert_eq!(out.len(), 100);
        for (i, r) in out.iter().enumerate() {
            let r = r.as_ref().expect("ok");
            let expected = format!("payload-{i}").into_bytes();
            assert_eq!(r.data.as_deref().unwrap(), expected.as_slice());
        }
    }

    #[test]
    fn read_batch_range_slicing() {
        let k = kernel_with_backend();
        let c = ctx();
        let payload = b"0123456789".to_vec(); // 10 bytes
        k.sys_write_with_link_depth("/r.txt", &c, &payload, 0, 1)
            .unwrap();

        for letter in ["a", "b", "c", "d"] {
            k.sys_write_with_link_depth(&format!("/r_{letter}.txt"), &c, &payload, 0, 1)
                .unwrap();
        }

        let reqs = vec![
            rreq("/r_a.txt", 0, None),
            rreq("/r_b.txt", 3, Some(4)),
            rreq("/r_c.txt", 10, Some(5)),
            rreq("/r_d.txt", 8, Some(50)),
        ];
        let out = k.sys_read(&reqs, &c);
        assert_eq!(
            out[0].as_ref().unwrap().data.as_deref().unwrap(),
            b"0123456789"
        );
        assert_eq!(out[1].as_ref().unwrap().data.as_deref().unwrap(), b"3456");
        assert_eq!(out[2].as_ref().unwrap().data.as_deref().unwrap(), b"");
        assert_eq!(out[3].as_ref().unwrap().data.as_deref().unwrap(), b"89");
    }

    #[test]
    fn read_single_and_batch_ranges_have_identical_results() {
        let k = kernel_with_backend();
        let c = ctx();
        let payload = "héllo needle".as_bytes();
        k.sys_write_with_link_depth("/range.txt", &c, payload, 0, 1)
            .unwrap();
        for (offset, len, expected) in [
            (0, None, payload),
            (1, Some(3), &payload[1..4]),
            (1, None, &payload[1..]),
            (0, Some(0), &payload[0..0]),
            (payload.len() as u64, None, &payload[0..0]),
            (u64::MAX, None, &payload[0..0]),
            (2, Some(u64::MAX), &payload[2..]),
        ] {
            let single = k.sys_read(&[rreq("/range.txt", offset, len)], &c);
            let batch = k.sys_read(
                &[rreq("/range.txt", offset, len), rreq("/range.txt", 0, None)],
                &c,
            );
            let single = single[0].as_ref().unwrap();
            let batch = batch[0].as_ref().unwrap();
            assert_eq!(
                single.data.as_deref().unwrap(),
                expected,
                "offset={offset}, len={len:?}"
            );
            assert_eq!(batch.data.as_deref().unwrap(), expected);
            assert_eq!(single.content_id, batch.content_id);
            assert_eq!(single.gen, batch.gen);
            assert_eq!(single.entry_type, batch.entry_type);
        }
    }

    #[test]
    fn read_batch_rejects_pipe_entry() {
        use crate::meta_store::{FileMetadata, DT_PIPE};
        let k = kernel_with_backend();
        let c = ctx();
        let meta = FileMetadata {
            path: "/fake_pipe".into(),
            entry_type: DT_PIPE,
            ..FileMetadata::default()
        };
        let route = k
            .select_route("/fake_pipe", contracts::ROOT_ZONE_ID)
            .expect("route");
        k.put_selected(route.as_ref(), "/fake_pipe", meta)
            .expect("put");
        // Need 2+ reqs to hit batch path (single req goes through sys_read_single)
        let reqs2 = vec![rreq("/fake_pipe", 0, None), rreq("/fake_pipe", 0, None)];
        let out = k.sys_read(&reqs2, &c);
        match &out[0] {
            Err(KernelError::IOError(m)) => {
                assert!(m.contains("pipe") || m.contains("stream"), "got: {m}");
            }
            Err(e) => panic!("expected IOError, got different KernelError: {e:?}"),
            Ok(_) => panic!("expected IOError, got Ok"),
        }
    }

    #[test]
    fn read_batch_respects_max_concurrency_one() {
        let k = kernel_with_backend();
        k.set_read_batch_max_concurrency(1);
        let c = ctx();
        for i in 0..10 {
            k.sys_write_with_link_depth(
                &format!("/x{i}.txt"),
                &c,
                &format!("v{i}").into_bytes(),
                0,
                1,
            )
            .unwrap();
        }
        let reqs: Vec<_> = (0..10)
            .map(|i| rreq(&format!("/x{i}.txt"), 0, None))
            .collect();
        let out = k.sys_read(&reqs, &c);
        for (i, r) in out.iter().enumerate() {
            assert_eq!(
                r.as_ref().unwrap().data.as_deref().unwrap(),
                format!("v{i}").as_bytes()
            );
        }
    }
}

#[cfg(test)]
mod implied_dirs_tests {
    use crate::kernel::Kernel;

    /// Collect into owned strings so assertions read as the paths they are.
    fn implied(prefix: &str, path: &str, recursive: bool) -> Vec<String> {
        Kernel::implied_relative_dirs(prefix, path, recursive)
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_direct_child_implies_nothing() {
        // It IS the listing's child; there is no intermediate to derive.
        assert!(implied("/agents/", "/agents/bot", false).is_empty());
        assert!(implied("/agents/", "/agents/bot", true).is_empty());
    }

    #[test]
    fn single_level_takes_only_the_child_of_this_listing() {
        assert_eq!(
            implied("/agents/", "/agents/deep/conversations/x", false),
            vec!["deep"]
        );
    }

    #[test]
    fn recursive_takes_every_level_between() {
        // A recursive listing reports the subtree, so every level it will attach
        // children to has to be in the result.
        assert_eq!(
            implied("/agents/", "/agents/deep/conversations/x", true),
            vec!["deep", "deep/conversations"]
        );
    }

    #[test]
    fn the_root_listing_prefix_is_handled() {
        // The root's prefix is "/" rather than "<dir>/", the one case where the
        // prefix is not a directory path plus a separator.
        assert_eq!(implied("/", "/agents/deep", false), vec!["agents"]);
        assert_eq!(implied("/", "/agents/deep", true), vec!["agents"]);
        assert_eq!(
            implied("/", "/agents/deep/x", true),
            vec!["agents", "agents/deep"]
        );
    }

    #[test]
    fn a_path_shorter_than_the_prefix_yields_nothing() {
        // Defensive: the caller filters by `starts_with` first, so this is
        // unreachable there — and it must not panic if that ever changes.
        assert!(implied("/agents/deep/", "/agents", false).is_empty());
    }

    #[test]
    fn a_trailing_separator_does_not_imply_an_empty_segment() {
        // A row stored as "<dir>/" would otherwise derive the listing root itself.
        assert_eq!(implied("/agents/", "/agents/deep/", false), vec!["deep"]);
    }
}
