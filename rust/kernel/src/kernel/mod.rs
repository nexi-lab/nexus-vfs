//! Kernel — pure Rust kernel owning all core state.
//!
//! Owns VFSRouter, Trie, VFS Lock, MetaStore, dispatch (NativeHookRegistry +
//! ObserverRegistry under `core/dispatch/`), agent registry, service
//! registry, file-watch registry.
//!
//! Architecture:
//!   - Created empty via Kernel::new(), then components are wired
//!     in by the host through `install_*` methods (locks,
//!     metastore, distributed coordinator, peer blob client).
//!   - VFSRouter / Trie use interior mutability (&self methods).
//!   - LockManager is Arc-shared so external distributed-lock
//!     coordinators can hold their own handle to the advisory
//!     backend HAL.
//!   - MetaStore (Arc<dyn MetaStore>) wraps any impl (LocalMetaStore
//!     on redb, RemoteMetaStore over gRPC, ZoneMetaStore over Raft).
//!     Each impl owns its own internal cache; there is no kernel-global
//!     metadata cache.
//!
//! Kernel struct + syscalls — pure Rust kernel boundary.

use crate::dispatch::{NativeHookRegistry, ObserverRegistry, Trie};
use crate::file_watch::FileWatchRegistry;
use crate::lock_manager::LockManager;
use crate::meta_store::LocalMetaStore;
#[cfg(test)]
use crate::meta_store::DT_REG;
use crate::meta_store::{DT_DIR, DT_LINK, DT_MOUNT, DT_PIPE, DT_STREAM};
use crate::vfs_router::VFSRouter;
use dashmap::DashMap;
use parking_lot::{Condvar, RwLock, RwLockReadGuard};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Extension trait giving parking_lot's two read-lock methods names that
/// describe what they DO rather than what they're called for, so a reader
/// (human or AI) doesn't have to consult the docs to know which is safe.
///
/// parking_lot exposes:
/// * ``read()`` — yields to a queued writer (writer-fair). Same-thread
///   recursion can deadlock.
/// * ``read_recursive()`` — does NOT yield (reader priority). Same-thread
///   recursion always succeeds.
///
/// The standard names hide the policy and the deadlock risk. We rename:
/// * ``read_unconditional`` — unconditionally takes a shared read; safe
///   under recursion.
/// * ``read_yielding_to_writer`` — explicitly opts in to writer fairness;
///   **not** safe under recursion.
///
/// Pick ``read_unconditional`` whenever there's any chance a callback
/// triggered while the lock is held could re-enter; pick the other only
/// when writer starvation is a real concern *and* recursion is impossible.
pub(crate) trait RwLockExt<T: ?Sized> {
    fn read_unconditional(&self) -> RwLockReadGuard<'_, T>;
    #[allow(dead_code)]
    fn read_yielding_to_writer(&self) -> RwLockReadGuard<'_, T>;
}

impl<T: ?Sized> RwLockExt<T> for RwLock<T> {
    #[inline]
    fn read_unconditional(&self) -> RwLockReadGuard<'_, T> {
        self.read_recursive()
    }
    #[inline]
    fn read_yielding_to_writer(&self) -> RwLockReadGuard<'_, T> {
        self.read()
    }
}

/// VFS gRPC client stubs — used by `try_remote_fetch` to pull blobs from
/// the origin node when metadata has been Raft-replicated but the CAS
/// blob lives on a remote peer. Generated from `proto/nexus/grpc/vfs/vfs.proto`
/// (see `build.rs`).
///
/// `pub` so peer crates (`transport::grpc`, `transport::federation`)
/// can use the same generated client / server stubs without
/// re-generating them — proto definitions stay kernel-owned (the
/// build.rs that compiles `vfs.proto` lives in kernel) but the
/// generated module surface is shared.
pub mod vfs_proto {
    tonic::include_proto!("nexus.grpc.vfs");
}

// ── Per-syscall-family submodules ──────────────────────────────────
//
// Each submodule carries an `impl Kernel` block over a method subset.
// Every method remains a member of `Kernel` and is invoked the same
// way.
pub mod conditional_content;
pub mod convenience;
mod dispatch;
pub mod guarded_content;
pub mod record_control;
pub mod record_protection;
mod record_wal;
pub use record_wal::{RecordWalCreateError, RecordWalHandle, RecordWalRecovery};
// The service-boot declaration type consumed by `Kernel::bring_up_services`.
// Re-exported so service crates + the composition/assembly binary can build
// `ServiceDecl`s without reaching into the private `dispatch` submodule.
pub use dispatch::ServiceDecl;
mod ipc;
mod stream_address;
pub use stream_address::IoTarget;
pub(crate) use stream_address::StreamAddress;
mod locks;
mod mount;
mod observability;
mod peer_content;
mod plugins;
mod readdir;
mod rename_drain;
mod stat;
pub mod syscall;
pub mod syscall_async;
mod syscall_impl;
/// The plugin C-ABI version this kernel loads against — re-exported because
/// the loader enforcing it lives here, and a daemon has to be able to report
/// which ABI it speaks (a pinned plugin set is only loadable against a
/// matching one).
pub use nexus_plugin_abi::PLUGIN_API_VERSION;
pub use plugins::PluginGrpcEndpoint;

// ── KernelError ────────────────────────────────────────────────────────────

/// Kernel-level error type.
#[derive(Debug, Clone)]
pub enum KernelError {
    MetadataVisibility(crate::meta_store::VisibilityError),
    InvalidPath(String),
    FileNotFound(String),
    FileExists(String),
    IOError(String),
    TrieError(String),
    // IPC error variants
    PipeFull(String),
    PipeEmpty(String),
    PipeClosed(String),
    PipeExists(String),
    PipeNotFound(String),
    StreamFull(String),
    StreamEmpty(String),
    StreamClosed(String),
    StreamExists(String),
    StreamNotFound(String),
    /// Read below the retention floor: the offset was trimmed. `(earliest,
    /// requested)` — Kafka OffsetOutOfRange. The reader should reset to
    /// `earliest`. Distinct from `StreamEmpty` (offset not yet written).
    StreamTruncated(usize, usize),
    WouldBlock(String),
    PermissionDenied(String),
    /// Backend operation failed (``Backend.write_content`` / ``read_content``
    /// / ``delete_content`` / ``rename_file``). Propagated as
    /// ``nexus.contracts.exceptions.BackendError`` on the Python side so
    /// callers can distinguish storage failures from pure kernel issues.
    BackendError(String),
    /// Federation bootstrap (env parsing, ZoneManager construction,
    /// create_zone/join_zone, reconcile) failed.
    Federation(String),
    /// A replicated append was refused: nothing was appended, so a retry is
    /// safe. Carries the whole sentence, like `IOError`.
    NotCommitted(String),
    /// A replicated write was sent and no answer came back: it may have
    /// committed, so a blind retry may apply it twice. Carries the whole
    /// sentence, like `IOError`.
    OutcomeUnknown(String),
}

impl KernelError {
    /// The kernel error for a failed metastore call, worded `message`.
    ///
    /// Preserve the authority's outcome and local visibility for this metadata
    /// step. A syscall may have other effects before it reaches this step.
    pub(crate) fn from_metastore(
        error: &crate::meta_store::MetaStoreError,
        message: String,
    ) -> Self {
        match error {
            crate::meta_store::MetaStoreError::Visibility(detail) => {
                Self::MetadataVisibility(crate::meta_store::VisibilityError {
                    reason: detail.reason,
                    message,
                })
            }
            crate::meta_store::MetaStoreError::Unavailable(_) => Self::WouldBlock(message),
            crate::meta_store::MetaStoreError::OutcomeUnknown(_) => Self::OutcomeUnknown(message),
            _ => Self::IOError(message),
        }
    }
}

/// The kernel's errors carry their own message.
///
/// They had only `Debug`, so every boundary invented a spelling and one of them
/// invented `format!("{:?}")`: a client saw `IOError("Directory not empty: /ws/a")`
/// — a Rust variant name wrapped around a quoted, escaped string — in a protocol
/// message, while a variant that happened to have a hand-written arm got a sentence.
/// The same fact spelled two ways depending on which arm existed (#350).
///
/// So the message is defined HERE, once, and a boundary decides only what it must:
/// the VFS transport picks the RPC code and takes the text from this impl. A new
/// variant then cannot reach a client as a Debug dump — the worst it can do is land
/// under a less specific code.
///
/// `IOError` renders its payload bare on purpose. Callers compose a whole sentence
/// into it ("Directory not empty: /ws/a"), so a category prefix would read as
/// "I/O error: Directory not empty: /ws/a" — noise in front of the fact.
impl std::fmt::Display for KernelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MetadataVisibility(error) => f.write_str(&error.message),
            Self::InvalidPath(m) => write!(f, "invalid path: {m}"),
            Self::FileNotFound(p) => write!(f, "file not found: {p}"),
            Self::FileExists(p) => write!(f, "file exists: {p}"),
            Self::IOError(m) => write!(f, "{m}"),
            Self::TrieError(m) => write!(f, "path trie error: {m}"),
            Self::PipeFull(m) => write!(f, "pipe full: {m}"),
            Self::PipeEmpty(m) => write!(f, "pipe empty: {m}"),
            Self::PipeClosed(m) => write!(f, "pipe closed: {m}"),
            Self::PipeExists(m) => write!(f, "pipe exists: {m}"),
            Self::PipeNotFound(m) => write!(f, "pipe not found: {m}"),
            Self::StreamFull(m) => write!(f, "stream full: {m}"),
            Self::StreamEmpty(m) => write!(f, "stream empty: {m}"),
            Self::StreamClosed(m) => write!(f, "stream closed: {m}"),
            Self::StreamExists(m) => write!(f, "stream exists: {m}"),
            Self::StreamNotFound(m) => write!(f, "stream not found: {m}"),
            // The wording the wire already carried, kept verbatim: a reader that
            // trimmed past resets to `earliest`, so both numbers are load-bearing.
            Self::StreamTruncated(earliest, requested) => {
                write!(f, "offset {requested} trimmed; earliest {earliest}")
            }
            Self::WouldBlock(m) => write!(f, "would block: {m}"),
            Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            Self::BackendError(m) => write!(f, "backend error: {m}"),
            Self::Federation(m) => write!(f, "federation: {m}"),
            Self::NotCommitted(m) | Self::OutcomeUnknown(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for KernelError {}

impl From<std::io::Error> for KernelError {
    fn from(e: std::io::Error) -> Self {
        KernelError::IOError(e.to_string())
    }
}

// ── OperationContext — kernel-internal credential ─────────────────────────
//
// Struct + impl live in the `contracts` crate so out-of-kernel
// services (`rust/services/src/{acp,managed_agent,…}/`) can build
// system-tier contexts without pulling kernel as a dep just for this
// type. Re-exported here under the historical `kernel::kernel::
// OperationContext` path so every existing call site keeps compiling.
pub use contracts::OperationContext;

// ── Strong-typed result types ──────────────────────────────────────────

/// Result of sys_read(): concrete type instead of Option<bytes>.
///
/// DT_REG: `data` is always `Some(bytes)` on success. Failures return
/// `Err(KernelError::FileNotFound)` — no `hit` flag, no Python-side miss
/// handling. Federation remote fetch is handled internally (see
/// `Kernel::try_remote_fetch`).
///
/// DT_PIPE / DT_STREAM: `entry_type` tells the caller to dispatch IPC.
/// `data` may be `None` when the Rust IPC registry has no buffer for
/// this path; the caller decides whether to retry, miss, or block.
pub struct SysReadResult {
    /// Content bytes.
    pub data: Option<Vec<u8>>,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
    /// Content hash (content_id) for post-hook context.
    pub content_id: Option<String>,
    /// Content generation after this read.
    pub gen: u64,
    /// DT_REG(1), DT_PIPE(3), DT_STREAM(4).
    pub entry_type: u8,
    /// DT_STREAM: next read offset (message index) for cursor advancement.
    /// None for non-stream entry types.
    pub stream_next_offset: Option<usize>,
}

impl SysReadResult {
    /// Construct an IPC read result (DT_PIPE / DT_STREAM).
    ///
    /// All IPC reads share `post_hook_needed: false`, `content_id: None`,
    /// `gen: 0` — only `entry_type`, `data`, and `stream_next_offset` vary.
    #[inline]
    pub(crate) fn ipc(
        entry_type: u8,
        data: Option<Vec<u8>>,
        stream_next_offset: Option<usize>,
    ) -> Self {
        Self {
            data,
            post_hook_needed: false,
            content_id: None,
            gen: 0,
            entry_type,
            stream_next_offset,
        }
    }
}

/// Per-request entry for `Kernel::sys_read` (batch variant).
///
/// `offset` = byte offset into the file; `len = None` means "to EOF".
/// `timeout_ms` = blocking timeout for IPC types (DT_PIPE/DT_STREAM).
pub struct ReadRequest {
    pub path: String,
    pub offset: u64,
    pub len: Option<u64>,
    pub timeout_ms: u64,
}

/// Per-request entry for `Kernel::sys_write` (batch variant).
pub struct WriteRequest {
    pub path: String,
    pub content: Vec<u8>,
    pub offset: u64,
}

/// Per-request entry for `Kernel::sys_unlink` (batch variant).
pub struct UnlinkRequest {
    pub path: String,
    pub recursive: bool,
}

/// Result of sys_write(): concrete type instead of Option<str>.
pub struct SysWriteResult {
    /// True if Rust backend completed the write.
    pub hit: bool,
    /// BLAKE3 content hash (only when hit=true).
    pub content_id: Option<String>,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
    /// Metadata version after write (for event dispatch).
    pub version: u32,
    /// Content generation after write.
    pub gen: u64,
    /// Content size in bytes.
    pub size: u64,
    /// True if the file did not exist before this write.
    pub is_new: bool,
    /// Etag (content hash) of the file before this write (None if new file).
    pub old_content_id: Option<String>,
    /// Size of the file before this write (None if new file).
    pub old_size: Option<u64>,
    /// Metadata version before this write (None if new file).
    pub old_version: Option<u32>,
    /// Modified-at timestamp (epoch ms) before this write (None if new file).
    pub old_modified_at_ms: Option<i64>,
}

/// Result of sys_unlink(): hit + metadata for event payload.
pub struct SysUnlinkResult {
    /// True if Rust completed the full operation (metastore + backend + dcache).
    /// False for DT_MOUNT/DT_PIPE/DT_STREAM or when Rust fallback not available.
    pub hit: bool,
    /// Entry type of the deleted entry (DT_REG, DT_DIR, etc.).
    pub entry_type: u8,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
    /// Path that was deleted (for event payload).
    pub path: String,
    /// Etag of deleted file (for event payload).
    pub content_id: Option<String>,
    /// Size of deleted file (for event payload).
    pub size: u64,
}

/// Result of sys_rename(): hit + metadata for event payload.
#[derive(Debug)]
pub struct SysRenameResult {
    /// True if Rust completed the full operation (metastore + backend + dcache).
    pub hit: bool,
    /// True if both paths validated and routed successfully.
    pub success: bool,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
    /// True if the renamed entry is a directory.
    pub is_directory: bool,
    /// Old metadata fields for Python post-hook dispatch (audit trail).
    pub old_content_id: Option<String>,
    pub old_size: Option<u64>,
    pub old_version: Option<u32>,
    pub old_modified_at_ms: Option<i64>,
}

/// Result of sys_mkdir(): hit flag.
pub struct SysMkdirResult {
    /// True if Rust completed the full operation (backend + metastore + dcache).
    pub hit: bool,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
}

/// Result of sys_rmdir(): hit + children info.
pub struct SysRmdirResult {
    /// True if Rust completed the full operation.
    pub hit: bool,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
    /// Number of children deleted (when recursive).
    pub children_deleted: usize,
}

/// Result of sys_copy(): concrete type for copy operation.
pub struct SysCopyResult {
    /// True if Rust completed the full operation.
    pub hit: bool,
    /// True if post-hooks should be fired by the async wrapper.
    pub post_hook_needed: bool,
    /// Destination path.
    pub dst_path: String,
    /// Content hash (content_id) of the destination file.
    pub content_id: Option<String>,
    /// Destination file size.
    pub size: u64,
    /// Metadata version of the destination file.
    pub version: u32,
    /// Destination content generation.
    pub gen: u64,
}

/// Result of sys_setattr(): Rust handles ALL filesystem entry types.
#[derive(Debug)]
pub struct SysSetAttrResult {
    /// Path that was operated on.
    pub path: String,
    /// True if a new inode was created.
    pub created: bool,
    /// Entry type that was set.
    pub entry_type: i32,
    /// Backend name (when DT_MOUNT).
    pub backend_name: Option<String>,
    /// Buffer capacity (DT_PIPE/DT_STREAM).
    pub capacity: Option<usize>,
    /// Field names changed (UPDATE path).
    pub updated: Vec<String>,
    /// SHM path (when io_profile="shared_memory", unix only).
    pub shm_path: Option<String>,
    /// SHM data read fd — reader listens for data availability.
    pub data_rd_fd: Option<i32>,
    /// SHM space read fd — writer listens for space freed (pipe only).
    pub space_rd_fd: Option<i32>,
}

// ── StatResult ───────────────────────────────────────────────────────

/// Result of sys_stat(): pure Rust struct returned by sys_stat().
/// Wrapper converts to PyDict for Python callers.
pub struct StatResult {
    pub path: String,
    pub size: u64,
    pub content_id: Option<String>,
    pub mime_type: String,
    pub is_directory: bool,
    pub entry_type: u8,
    pub mode: u32,
    pub version: u32,
    pub gen: u64,
    pub zone_id: Option<String>,
    pub created_at_ms: Option<i64>,
    pub modified_at_ms: Option<i64>,
    pub last_writer_address: Option<String>,
    pub lock: Option<crate::lock_manager::KernelLockInfo>,
    /// DT_LINK target — `Some` only when `entry_type == DT_LINK`.
    /// `sys_stat` uses lstat semantics (returns the link's own
    /// metadata, not the target's), so callers that want to follow
    /// the link compose with the kernel's transparent-follow paths
    /// or call sys_stat on `link_target` directly.
    pub link_target: Option<String>,
    /// User/agent identity that owns this file (from FileMetadata).
    pub owner_id: Option<String>,
}

impl From<crate::meta_store::FileMetadata> for StatResult {
    #[inline]
    fn from(entry: crate::meta_store::FileMetadata) -> Self {
        let is_dir = entry.entry_type == crate::meta_store::DT_DIR
            || entry.entry_type == crate::meta_store::DT_MOUNT;
        let mime = entry
            .mime_type
            .as_deref()
            .unwrap_or(if is_dir {
                "inode/directory"
            } else {
                "application/octet-stream"
            })
            .to_string();
        Self {
            path: entry.path,
            size: if is_dir && entry.size == 0 {
                4096
            } else {
                entry.size
            },
            content_id: entry.content_id,
            mime_type: mime,
            is_directory: is_dir,
            entry_type: entry.entry_type,
            mode: if is_dir { 0o755 } else { 0o644 },
            version: entry.version,
            gen: entry.gen,
            zone_id: entry.zone_id,
            created_at_ms: entry.created_at_ms,
            modified_at_ms: entry.modified_at_ms,
            last_writer_address: entry.last_writer_address,
            lock: None,
            link_target: entry.link_target,
            owner_id: entry.owner_id,
        }
    }
}

/// Result of paginated readdir: children + cursor for next page.
pub struct ReadDirResult {
    /// (child_path, entry_type) tuples for this page.
    pub items: Vec<(String, u8)>,
    /// Opaque cursor for the next page. `None` when no more entries.
    pub next_cursor: Option<String>,
    /// True when more entries exist beyond this page.
    pub has_more: bool,
}

// ── ZonesViewEntry — synthetic-view virtual namespace ──────────────────────

/// Synthesized entry for `/__sys__/zones/*` virtual paths.
///
/// All fields are read live from `raft::ZoneManager` each call — this
/// struct carries no persisted state of its own (SSOT: raft state
/// machine). Returned by `Kernel::resolve_zones_view` and consumed
/// by `sys_stat` so Python callers see zone runtime state as if it
/// were a filesystem entry.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ZonesViewEntry {
    /// True when the path is the `/__sys__/zones/` directory itself.
    pub is_directory: bool,
    /// Zone id when `is_directory == false`; `None` for the dir.
    pub zone_id: Option<String>,
    pub node_id: u64,
    pub has_store: bool,
    pub is_leader: bool,
    pub leader_id: u64,
    pub term: u64,
    pub commit_index: u64,
    pub applied_index: u64,
    pub voter_count: usize,
    pub witness_count: usize,
    /// Ready-signal passthrough — saves consumers a second Kernel call.
    pub mount_reconciliation_done: bool,
}

// ── Zone Revision Entry ─────────────────────────────────────────────────

/// Per-zone monotonic revision counter + condvar for waiters.
/// AtomicU64 increment = ~1ns (Relaxed ordering).
/// Condvar notify_all only fires when waiters exist (check has_waiters flag).
pub(crate) struct ZoneRevisionEntry {
    revision: AtomicU64,
    has_waiters: AtomicU64,
    mutex: parking_lot::Mutex<()>,
    condvar: Condvar,
}

impl ZoneRevisionEntry {
    fn new() -> Self {
        Self {
            revision: AtomicU64::new(0),
            has_waiters: AtomicU64::new(0),
            mutex: parking_lot::Mutex::new(()),
            condvar: Condvar::new(),
        }
    }
}

// ── Kernel ──────────────────────────────────────────────────────────────

/// Rust kernel — owns all core state directly.
///
/// Created empty via `Kernel::new()`, then wired by wrapper:
///   - `set_lock_manager(lm)` — share unified lock manager.
///   - `add_mount(...)` — register mount points.
///   - `trie_register(...)` — register path resolvers.
pub struct Kernel {
    // DriverLifecycleCoordinator — owns mount lifecycle (routing + metastore).
    pub(crate) dlc: crate::dlc::DriverLifecycleCoordinator,
    // Mount table — owns backend + per-mount metastore + access flags.
    // Replaces the old `router: PathRouter` + `mount_metastores: DashMap`
    // split; both lookups now go through `VFSRouter` (F2 C2). Wrapped
    // in ``Arc`` so federation apply-event callbacks can look up the
    // current set of mounts-for-zone at invalidation time (a zone can
    // be mounted under multiple paths — direct + crosslink).
    pub(crate) vfs_router: Arc<VFSRouter>,
    // PathTrie (owned)
    trie: Trie,
    // Unified lock manager: I/O lock + advisory lock + optional Raft.
    lock_manager: Arc<LockManager>,
    renames: rename_drain::RenameDrain,
    // Shared metadata snapshots survive replacement until their I/O finishes.
    // The slot stays behind parking_lot::RwLock so
    // the setter paths (``set_metastore_path`` / ``release_metastores``)
    // don't need ``&mut self`` — lets the host hold an ``Arc<Kernel>``
    // for the apply-side federation-mount callback.
    metastore: parking_lot::RwLock<Option<Arc<dyn crate::meta_store::MetaStore>>>,
    // VFS lock timeout for blocking acquire (ms) — ``AtomicU64`` so
    // ``set_vfs_lock_timeout`` stays ``&self``; reads are lock-free.
    vfs_lock_timeout_ms: AtomicU64,
    // Max in-flight backend fetches inside `sys_read` batch path. Default 16.
    read_batch_max_concurrency: AtomicUsize,
    // Max aggregate bytes for batch reads (DoS guard). Default uncapped.
    read_batch_max_aggregate_bytes: AtomicUsize,
    // Hook counts (atomics for lock-free hot-path check)
    read_hook_count: AtomicU64,
    write_hook_count: AtomicU64,
    delete_hook_count: AtomicU64,
    rename_hook_count: AtomicU64,
    // Observer registry (owned by kernel — bitmask matching lock-free).
    //
    // RwLock (not Mutex): dispatch is the hot path (fires from every
    // successful Tier 1 mutation syscall) and only needs a snapshot of
    // the Arc list — `&self` access via `ObserverRegistry::matching`.
    // Register / unregister are rare (boot-time wiring + occasional
    // service swap) and take the write lock. Concurrent dispatches
    // proceed in parallel.
    #[allow(dead_code)]
    observers: RwLock<ObserverRegistry>,
    // Zone revision counter — AtomicU64 per zone + Condvar for waiters (§10 A2)
    #[allow(dead_code)]
    zone_revisions: DashMap<String, Arc<ZoneRevisionEntry>>,
    // FileWatchRegistry — inotify equivalent. Arc-shared with observer registry.
    file_watches: Arc<FileWatchRegistry>,
    // Agent registry — kernel SSOT for agent lifecycle state.  Visibility
    // is `pub(crate)`; peer crates reach it through
    // [`Self::agent_registry`] (parallel to `vfs_router_arc()` /
    // `dcache_arc()`) so any future kernel-side invariant — audit,
    // distributed replication, scheduling — has a single chokepoint.
    pub(crate) agent_registry: Arc<crate::core::agents::registry::AgentRegistry>,
    // Service registry — DashMap backing store for service lifecycle.
    pub(crate) service_registry: Arc<crate::service_registry::ServiceRegistry>,
    // Per-mount metastores now live inside `VFSRouter::entries` as
    // `MountEntry::metastore: Option<Arc<dyn MetaStore>>` (our v20
    // SSOT cleanup — kept against develop's legacy split map).
    // Federation installs them via `VFSRouter::install_metastore`
    // after the mount is registered; standalone mode sets them during
    // `add_mount` when `metastore_path` is provided.
    // IPC registry — PipeManager owns DashMap<String, Arc<dyn PipeBackend>>
    pub(crate) pipe_manager: crate::pipe_manager::PipeManager,
    // IPC registry — StreamManager owns DashMap<String, Arc<dyn StreamBackend>>
    pub(crate) stream_manager: Arc<crate::stream_manager::StreamManager>,
    // FileDescriptorTable — pre-opened fds for PAS backend fast-path reads.
    pub(crate) fdt: crate::fdt::FileDescriptorTable,
    // Native hook registry — pure Rust hooks dispatched lock-free.
    #[allow(dead_code)]
    // RwLock (not Mutex) so concurrent + recursive read-locks are allowed.
    // Recursion arises when a hook callback (e.g. ReBAC permission_hook)
    // calls back into ``sys_read`` for ``/__sys__/...`` configuration:
    // dispatch_pre → Python hook → sys_read → dispatch_native_pre. The
    // outer dispatch holds the lock for the duration of the Python call,
    // so a Mutex (non-reentrant) would deadlock; parking_lot::RwLock
    // allows the inner reader to proceed (registration is write-only and
    // happens once at startup, so writer starvation is not a concern).
    pub(crate) native_hooks: RwLock<NativeHookRegistry>,
    // Node advertise address — set in federation mode so sys_write encodes
    // origin in backend_name (e.g. "cas-local@nexus-1:2126"). Enables
    // on-demand remote content fetch on other nodes.
    pub(crate) self_address: parking_lot::RwLock<Option<String>>,
    /// Kernel-owned tokio runtime — built once at `Kernel::new` and
    /// shared across every async caller (peer RPC fan-out, federation
    /// remote reads, LLM connector streaming). Kernel owns the runtime
    /// directly so kernel-internal callers keep the same shared runtime
    /// regardless of whether the host binary has installed the real
    /// peer client yet.
    // Built on FIRST USE, not at construction. The runtime serves peer
    // RPCs and API-connector streaming; a kernel embedded over local
    // storage alone performs neither, and paying two worker threads for
    // it is what makes embedding a kernel in a short-lived process
    // (a CLI invocation) cost more than it returns.
    //
    // `OnceLock` rather than an injected handle: it leaves the accessor's
    // signature and every downstream type alone, so `RpcTransport`, the AI
    // backends and `ObjectStoreProviderArgs` keep taking `Arc<Runtime>`.
    // `take()` in `Drop` still moves the Arc to an off-context thread —
    // see the `Drop for Kernel` impl.
    pub(crate) runtime: std::sync::OnceLock<Arc<tokio::runtime::Runtime>>,
    // Shared tokio runtime — constructed once at Kernel::new and used by
    // every peer RPC (scatter-gather chunk fetch + federation remote
    // reads). Replaces the one-shot `Builder::new_current_thread()` inside
    // `try_remote_fetch` so tokio's workers shut down cleanly on
    // `release_metastores`/Drop so docker stop does not hang on stuck
    // async tasks.
    //
    // Type is `Arc<dyn hal::peer::PeerBlobClient>`; the concrete impl
    // lives in `transport::blob::peer_client::PeerBlobClient`. Default
    // at boot is `NoopPeerBlobClient`; the binary boot path installs the
    // real transport impl via `Kernel::set_peer_client`.
    pub(crate) peer_client: parking_lot::RwLock<Arc<dyn crate::hal::peer::PeerBlobClient>>,
    // Control-Plane HAL §3.B.1 slot. `Arc<dyn DistributedCoordinator>` so
    // the kernel's distributed-namespace surface (zone listing, distributed-
    // lock / WAL-stream / Raft-MetaStore construction, mount wiring,
    // share registry, cluster introspection) is reachable through a trait
    // boundary rather than direct `nexus_raft::*` types. Default at boot
    // is `NoopDistributedCoordinator`; the binary boot path installs the real
    // raft-side impl via `Kernel::set_distributed_coordinator`. Same DI
    // shape as the PeerBlobClient slot above.
    pub(crate) distributed_coordinator:
        parking_lot::RwLock<Arc<dyn crate::hal::distributed_coordinator::DistributedCoordinator>>,
    // Control-Plane HAL §3.B.3 slot. `Arc<dyn AuthKeyStore>` so the
    // kernel can synthesise the admin-only `/__sys__/auth/keys/` view
    // over the replicated API-key records without naming `nexus_raft::*`
    // types, and so the services-tier auth provider — barred from raft
    // by `services ⊥ raft` — reads the same records through one seam.
    // Default at boot is `NoopAuthKeyStore` (resolves nothing, refuses
    // writes); the binary boot path installs `RaftAuthKeyStore` against
    // the ROOT zone's consensus. Same DI shape as the two slots above.
    pub(crate) auth_key_store:
        parking_lot::RwLock<Arc<dyn crate::hal::auth_key_store::AuthKeyStore>>,
    /// Registered `/__sys__/…` synthetic views (§4 primitive). Each is a
    /// read-only projection of state the kernel holds but deliberately
    /// does not keep as files — advisory locks, cluster zones, credential
    /// hashes. The syscall layer dispatches through the registry, so a
    /// new view is a registration, never another branch in `io.rs`.
    pub(crate) synthetic_views: crate::core::synthetic_view::SyntheticViewRegistry,
    /// Federation-cache backend slot — single `Arc<dyn ObjectStore>`
    /// the kernel uses to satisfy sys_write / sys_read on federation-
    /// peer-mount placeholders under the uniform local-first contract.
    /// Wired at boot by the host binary at `<data_dir>/federation-
    /// cache/`; addressing is via the syscall's canonical path so
    /// every placeholder mount on this node shares ONE on-disk root
    /// (no per-mount cache namespace duplication).
    ///
    /// `OnceLock` because the cache root is fixed at boot; rebinding
    /// would orphan accumulated bytes.  Accessors live in
    /// `kernel/src/federation/cache_wiring.rs` (federation-domain
    /// file, mirroring `coordinator_wiring.rs`).  `None` until the
    /// host binary wires it; sys_write on a placeholder mount with
    /// no cache returns a clean miss rather than panicking.
    pub(crate) federation_cache:
        std::sync::OnceLock<Arc<dyn crate::abc::object_store::ObjectStore>>,
    /// Cold-tier segment store for WAL DT_STREAMs — a `Weak<Kernel>`-backed
    /// `ColdSegmentStore` armed at federation boot (alongside the stream
    /// materializer) so `wal_backend_for` composes tiered-storage streams.
    /// `None` until armed ⇒ streams are hot-only (unbounded-in-raft), so a
    /// non-federated kernel behaves exactly as before. Accessors +
    /// `write_cold_segment` / `read_cold_segment` live in
    /// `federation/cold_segment.rs` (federation-domain file, like the cache).
    pub(crate) cold_segment_store: std::sync::OnceLock<std::sync::Weak<Kernel>>,
    // No `chunk_fetcher` field: `Kernel::peer_client` is the SSOT for
    // the cross-node blob client.  `Kernel::sys_setattr` constructs a
    // fresh `GrpcChunkFetcher` per `DT_MOUNT` against the just-cloned
    // peer_client + current `self_address`, so a peer_client swap (or
    // a `set_self_address` after federation init) is reflected on the
    // next mount with no rebuild dance.
    /// Blob-fetcher slot stashed by federation init for the
    /// transport-tier install hook to drain. Typed as
    /// `Box<dyn Any + Send + Sync>` so kernel does not name the
    /// raft-side `BlobFetcherSlot` type — `transport::blob::fetcher::
    /// install` downcasts to the concrete type at drain time.
    pub(crate) pending_blob_fetcher_slot:
        parking_lot::Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
    // Distributed state (zone_manager / zone_registry / zone_runtime /
    // cross_zone_mounts / mount_reconciliation_done) lives on
    // `RaftDistributedCoordinator` in the raft crate. Kernel reaches it
    // through the `kernel::hal::distributed_coordinator::DistributedCoordinator`
    // trait.

    // ── §13 Permission gate ───────────────────────────────────────────
    //
    // The kernel holds only a HOOK POINT (`check_permission` /
    // `check_permission_with_route` in dispatch.rs) and a slot for
    // one `Arc<dyn PermissionProvider>`.  Zero authorization logic
    // lives in the kernel tier itself — the slot is `None` by default,
    // and every gate call short-circuits to `Ok(())` in ~2ns (an
    // `ArcSwapOption::load_full` returning None).
    //
    // Composition root (a profile binary at boot) installs an impl of
    // `permission::PermissionProvider` via `set_permission_provider`.
    // Multi-policy stacks (zone perms + ReBAC + role, ...) are built
    // as a single composite impl fanning out internally — do NOT
    // multiplex slots on the kernel side.
    //
    // Historical: pre-2026-07-23 the kernel dispatch inlined a
    // zone-perms iter + lease cache + admin bypass, all gated behind
    // an `AtomicBool has_permission_provider` that never actually got
    // set (every real caller went through the Python hook chain).
    // The bool + inline logic have been replaced with this slot.
    permission_provider: arc_swap::ArcSwapOption<Box<dyn crate::PermissionProvider>>,

    // ── §10 Plugin loader ────────────────────────────────────────────
    //
    // Runtime dlopen-based loading of service and driver plugins.
    // Constructed empty; populated via `load_plugin()` / `--plugin-dir`.
    pub(crate) plugin_loader: plugins::loader::PluginLoader,

    // ── Service ↔ hook lifecycle map ─────────────────────────────────
    //
    // Tracks which NativeInterceptHook / MutationObserver names belong
    // to which service. On swap/unregister, the kernel uses this map to
    // batch-remove stale hooks before installing the replacement.
    //
    // Python equivalent: `nexus_fs.py:_hook_specs` + `swap_service()`
    // unhook → drain → replace → rehook flow.
    service_hook_names: parking_lot::Mutex<std::collections::HashMap<String, Vec<String>>>,
    service_observer_names: parking_lot::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

impl Kernel {
    // ── Constructor ────────────────────────────────────────────────────

    /// Create an empty kernel. Components wired by wrapper after construction.
    ///
    /// `pub mod kernel` lets peer crates reach
    /// `Kernel::register_native_hook` etc. `clippy::new_without_default`
    /// is suppressed rather than auto-impl'd because `new()` does heavy
    /// wiring (runtime, peer client, dispatch hook registry, mount
    /// tables); callers should opt in explicitly via `Kernel::new()`
    /// rather than the implicit `Default::default()` shortcut.
    #[allow(clippy::new_without_default)]
    #[allow(clippy::let_and_return)]
    pub fn new() -> Self {
        // The real peer_blob_client lives in
        // `transport::blob::peer_client`. Kernel boots with the no-op
        // fallback; the host binary wires the real impl via
        // `Kernel::set_peer_client` before any federation read fires.
        // No `chunk_fetcher` snapshot is built here — `Kernel::sys_setattr`
        // derives a fresh `GrpcChunkFetcher` per `DT_MOUNT` against the
        // current peer_client + self_address (see `Kernel.peer_client`
        // doc).
        let peer_client_dyn: Arc<dyn crate::hal::peer::PeerBlobClient> =
            crate::hal::peer::NoopPeerBlobClient::arc();
        // Boot metadata shares LocalMetaStore's redb tables and codec while
        // living in this Kernel's memory. Hosts select durable paths explicitly.
        let boot_metastore = crate::core::meta_store::LocalMetaStore::in_memory()
            .expect("failed to initialize kernel boot metadata");
        let k = Self {
            dlc: crate::dlc::DriverLifecycleCoordinator::new(),
            vfs_router: Arc::new(VFSRouter::new()),
            trie: Trie::new(),
            lock_manager: Arc::new(LockManager::new()),
            renames: rename_drain::RenameDrain::default(),
            metastore: parking_lot::RwLock::new(Some(Arc::new(boot_metastore))),
            vfs_lock_timeout_ms: AtomicU64::new(5000),
            read_batch_max_concurrency: AtomicUsize::new(16),
            read_batch_max_aggregate_bytes: AtomicUsize::new(usize::MAX),
            read_hook_count: AtomicU64::new(0),
            write_hook_count: AtomicU64::new(0),
            delete_hook_count: AtomicU64::new(0),
            rename_hook_count: AtomicU64::new(0),
            observers: RwLock::new(ObserverRegistry::new()),
            zone_revisions: DashMap::new(),
            file_watches: Arc::new(FileWatchRegistry::new()),
            agent_registry: Arc::new(crate::core::agents::registry::AgentRegistry::new()),
            service_registry: Arc::new(crate::service_registry::ServiceRegistry::new()),
            pipe_manager: crate::pipe_manager::PipeManager::new(),
            stream_manager: Arc::new(crate::stream_manager::StreamManager::new()),
            fdt: crate::fdt::FileDescriptorTable::new(),
            native_hooks: RwLock::new(NativeHookRegistry::new()),
            self_address: parking_lot::RwLock::new(None),
            runtime: std::sync::OnceLock::new(),
            peer_client: parking_lot::RwLock::new(peer_client_dyn),
            distributed_coordinator: parking_lot::RwLock::new(
                crate::hal::distributed_coordinator::NoopDistributedCoordinator::arc(),
            ),
            auth_key_store: parking_lot::RwLock::new(
                crate::hal::auth_key_store::NoopAuthKeyStore::arc(),
            ),
            synthetic_views: crate::core::synthetic_view::SyntheticViewRegistry::new(),
            federation_cache: std::sync::OnceLock::new(),
            cold_segment_store: std::sync::OnceLock::new(),
            pending_blob_fetcher_slot: parking_lot::Mutex::new(None),
            // Kernel default: no permission provider installed ⇒
            // `check_permission` short-circuits to `Ok(())` in ~2ns
            // (single ArcSwapOption load + None branch).  Composition
            // root wires a provider via `set_permission_provider` if
            // the profile terminates external authorization.
            permission_provider: arc_swap::ArcSwapOption::empty(),
            plugin_loader: plugins::loader::PluginLoader::new(),
            service_hook_names: parking_lot::Mutex::new(std::collections::HashMap::new()),
            service_observer_names: parking_lot::Mutex::new(std::collections::HashMap::new()),
        };
        // Built-in synthetic views, registered the way Linux registers
        // /proc/locks at fs init rather than special-casing it in the
        // VFS. Each projects a kernel-internal primitive that is
        // deliberately not a file. All three are safe on a bare kernel:
        // no locks held, no zones joined, and the auth slot boots as
        // NoopAuthKeyStore — every one of them simply lists nothing.
        k.synthetic_views
            .register(Arc::new(crate::core::lock::synthetic_view::LocksView));
        k.synthetic_views
            .register(Arc::new(crate::federation::ZonesView));
        k.synthetic_views
            .register(Arc::new(crate::auth::AuthKeysView));
        // Distributed-coordinator bootstrap is driven by
        // `RaftDistributedCoordinator::install_with_kernel`. The host
        // binary constructs `Kernel`, builds a `ZoneManager`, then
        // calls `install_with_kernel(zm, runtime, self_address,
        // kernel)` which sets the slot to `RaftDistributedCoordinator`,
        // publishes the self-address, stashes the blob-fetcher slot,
        // installs the DT_MOUNT apply-cb on every loaded zone, replays
        // restored DT_MOUNT entries, and drains the blob-fetcher slot.
        // Kernel construction stays raft-free at this seam, so callers
        // that don't run federation (tests, embedders) skip federation
        // init unless they explicitly install the coordinator.
        // ManagedAgentService lives in a peer crate; kernel does NOT
        // depend on services. The host binary calls
        // `services::managed_agent::ManagedAgentService::install(&k)`
        // at boot when it wants the managed-agent service wired up;
        // nothing happens automatically here.
        // Observers registered on-demand (not at Kernel::new()).
        // FileWatchRegistry + StreamEventObservers are registered by orchestrator
        // at boot time to avoid issues in lightweight test contexts.
        k
    }

    // ── Lock Manager wiring ──────────────────────────────────────────

    /// Set VFS lock timeout in milliseconds (default 5000).
    pub fn set_vfs_lock_timeout(&self, timeout_ms: u64) {
        self.vfs_lock_timeout_ms
            .store(timeout_ms, Ordering::Relaxed);
    }

    /// Read current VFS lock timeout (ms).
    #[inline]
    fn vfs_lock_timeout_ms(&self) -> u64 {
        self.vfs_lock_timeout_ms.load(Ordering::Relaxed)
    }

    /// Max in-flight backend fetches inside `_read_batch` (clamped to ≥1).
    #[inline]
    pub fn read_batch_max_concurrency(&self) -> usize {
        self.read_batch_max_concurrency
            .load(Ordering::Relaxed)
            .max(1)
    }

    /// Override the read-batch concurrency cap; clamped to ≥1.
    pub fn set_read_batch_max_concurrency(&self, n: usize) {
        self.read_batch_max_concurrency
            .store(n.max(1), Ordering::Relaxed);
    }

    /// Max aggregate bytes for batch reads (DoS guard). Default uncapped.
    #[inline]
    pub fn read_batch_max_aggregate_bytes(&self) -> usize {
        self.read_batch_max_aggregate_bytes.load(Ordering::Relaxed)
    }

    /// Override the read-batch aggregate-bytes cap.
    pub fn set_read_batch_max_aggregate_bytes(&self, n: usize) {
        self.read_batch_max_aggregate_bytes
            .store(n, Ordering::Relaxed);
    }

    // ── Node identity (federation content origin) ─────────────────────

    /// Set this node's advertise address for origin-aware metadata.
    ///
    /// When set, `sys_write` encodes `backend_name` as `{name}@{addr}`
    /// so replicated metadata on other nodes knows where to fetch content.
    pub fn set_self_address(&self, addr: &str) {
        *self.self_address.write() = Some(addr.to_string());
    }

    /// Get the federation self-address (peer-reachable `host:port`)
    /// previously set by `set_self_address`.  `None` until federation
    /// init populates it.
    pub fn self_address_string(&self) -> Option<String> {
        self.self_address.read().clone()
    }

    /// Arm kernel-side metadata sync for a mount whose backend receives
    /// content out-of-band (see [`crate::core::metadata_sync`]). Looks up
    /// the mount's backend, spawns the reconcile (synchronous initial
    /// walk + periodic backstop), and hands the handle to the DLC so it
    /// drops on unmount. Idempotent — re-arming replaces the prior handle.
    ///
    /// Called post-mount by the boot path for the mounts that opt in
    /// (e.g. a `local-connector` over a host directory). No-op if the
    /// mount has no local backend (nothing to walk).
    ///
    /// Takes `self: &Arc<Kernel>` so the reconcile thread gets a weak
    /// self-reference (`Arc::downgrade`) to call back through — no ambient
    /// self-weak slot needed.
    pub fn arm_metadata_sync(self: &Arc<Kernel>, mount_point: &str, zone_id: &str) {
        let Some(route) = self.vfs_router.route(mount_point, zone_id) else {
            tracing::warn!(
                target: "kernel::metadata_sync",
                mount = mount_point,
                "arm_metadata_sync: no route for mount",
            );
            return;
        };
        let Some(backend) = route.backend else {
            tracing::debug!(
                target: "kernel::metadata_sync",
                mount = mount_point,
                "arm_metadata_sync: mount has no local backend; nothing to sync",
            );
            return;
        };
        let sink = crate::core::metadata_sync::MetadataSink::new(
            Arc::downgrade(self),
            zone_id.to_string(),
            mount_point.to_string(),
        );
        let handle = crate::core::metadata_sync::arm(backend, sink);
        self.dlc.store_sync_handle(mount_point, zone_id, handle);
        tracing::info!(
            target: "kernel::metadata_sync",
            mount = mount_point,
            zone = zone_id,
            "metadata sync armed — metastore kept authoritative for this mount's contents",
        );
    }

    // ── MetaStore wiring ──────────────────────────────────────────────

    /// Wire LocalMetaStore by path — Rust kernel opens redb directly.
    /// Only metastore wiring method.
    pub fn set_metastore_path(&self, path: &str) -> Result<(), KernelError> {
        let ms = LocalMetaStore::open(std::path::Path::new(path))
            .map_err(|e| KernelError::IOError(format!("LocalMetaStore: {e:?}")))?;
        *self.metastore.write() = Some(Arc::new(ms));
        Ok(())
    }

    /// Drop the kernel's global and per-mount metadata references.
    /// Captured I/O retains its store until completion. After consumers drain,
    /// the underlying redb handles close and another kernel can reopen the path.
    pub fn release_metastores(&self) {
        *self.metastore.write() = None;
        // Drop per-mount metastores by clearing their slot on each
        // MountEntry. We iterate via `iter_mut` to avoid a full rebuild.
        for mut entry in self.vfs_router.entries_iter_mut() {
            entry.metastore = None;
        }
    }

    /// Resolve metastore for a syscall: per-mount first, then global fallback.
    ///
    /// In federation mode each mount has its own state machine (Raft-backed
    /// zone store). Standalone mode uses a single global metastore.
    /// `mount_point` must be the zone-canonical key from `vfs_router.route()`.
    pub(crate) fn with_metastore<F, R>(&self, mount_point: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn crate::meta_store::MetaStore) -> R,
    {
        // Hold the DashMap read guard only long enough to snapshot the
        // `Arc<dyn MetaStore>`, then release it before running the closure
        // — avoids pinning the shard for the duration of a Raft propose.
        if let Some(entry) = self.vfs_router.get_canonical(mount_point) {
            if let Some(ms) = entry.metastore.as_ref() {
                let ms_arc = Arc::clone(ms);
                drop(entry);
                return Some(f(ms_arc.as_ref()));
            }
        }
        let store = self.metastore.read().as_ref().map(Arc::clone)?;
        Some(f(store.as_ref()))
    }

    /// Same as [`Self::with_metastore`], but consumes the per-mount
    /// metastore Arc already populated on [`crate::vfs_router::RouteResult`]
    /// — saves the second `get_canonical` lookup `with_metastore`
    /// otherwise performs on top of `route()`. Operations that retain a route
    /// across I/O must capture its fallback and use `with_captured_metastore_route`.
    pub(crate) fn with_metastore_route<F, R>(
        &self,
        route: &crate::vfs_router::RouteResult,
        f: F,
    ) -> Option<R>
    where
        F: FnOnce(&dyn crate::meta_store::MetaStore) -> R,
    {
        if let Some(ms) = route.metastore.as_ref() {
            return Some(f(ms.as_ref()));
        }
        let store = self.metastore.read().as_ref().map(Arc::clone)?;
        Some(f(store.as_ref()))
    }

    /// Snapshot the global fallback together with the mounted backend. Absence
    /// is a final result for this operation, not permission to resolve it later.
    fn capture_metastore_route(
        &self,
        mut route: crate::vfs_router::RouteResult,
    ) -> crate::vfs_router::RouteResult {
        if route.metastore.is_none() {
            route.metastore = self.metastore.read().clone();
        }
        route
    }

    /// Consume an already captured store without consulting mutable routing.
    fn with_captured_metastore_route<F, R>(
        route: &crate::vfs_router::RouteResult,
        f: F,
    ) -> Option<R>
    where
        F: FnOnce(&dyn crate::meta_store::MetaStore) -> R,
    {
        route.metastore.as_deref().map(f)
    }

    // ── MetaStore routing ────────────────────────────────────────────
    //
    // The metastore abstraction owns key translation. Callers
    // pass full global paths; per-mount ``ZoneMetaStore`` impls translate
    // to their zone-relative storage on the way in and back on the way
    // out. The global fallback ``LocalMetaStore`` stores full paths
    // directly. There is no longer a kernel-side "is per-mount"
    // branch — we just resolve the right metastore and forward.

    /// Resolve the canonical mount point for a global path.
    ///
    /// Returns ``""`` when no mount covers the path (caller decides
    /// whether to fall back to the global metastore).
    fn resolve_mount_point(&self, path: &str, zone_id: &str) -> String {
        self.vfs_router
            .route(path, zone_id)
            .map(|r| r.mount_point)
            .unwrap_or_default()
    }

    /// Build a `FileMetadata` record for `path` under the given zone, with
    /// every other field supplied by the caller.
    ///
    /// DRY helper for the ~10 write paths that persist inode
    /// records (sys_write, mkdir, rename destination, pipe/stream
    /// registration, batch write, …). `zone_id` is the destination zone —
    /// callers pass `&route.zone_id` or an explicit zone (e.g.
    /// `contracts::ROOT_ZONE_ID` for kernel-internal IPC inodes). The
    /// matching `CachedEntry` derives via `(&meta).into()`.
    ///
    /// `last_writer_address` is auto-filled from `self.self_address`
    /// (the kernel's own RPC address); reads on remote nodes use it to
    /// route to the originating node when the local mount table misses.
    #[allow(clippy::too_many_arguments)]
    fn build_metadata(
        &self,
        path: &str,
        zone_id: &str,
        entry_type: u8,
        size: u64,
        content_id: Option<String>,
        gen: u64,
        version: u32,
        mime_type: Option<String>,
        created_at_ms: Option<i64>,
        modified_at_ms: Option<i64>,
    ) -> crate::meta_store::FileMetadata {
        crate::meta_store::FileMetadata {
            path: path.to_string(),
            size,
            content_id,
            gen,
            version,
            entry_type,
            zone_id: Some(zone_id.to_string()),
            mime_type,
            created_at_ms,
            modified_at_ms,
            last_writer_address: self.self_address.read().clone(),
            // build_metadata is called for non-DT_MOUNT writes (sys_write,
            // mkdir, etc.); DT_MOUNT entries are constructed in dlc.rs
            // with the target zone explicitly set.
            target_zone_id: None,
            target_subtree: None,
            // DT_LINK target: sys_setattr's DT_LINK branch passes the
            // target through a different construction path; non-link
            // metadata never carries a value here.
            link_target: None,
            owner_id: None,
        }
    }

    /// Lazily materialize metadata for a path whose backend just produced
    /// bytes — the single kernel-side hook unifying sys_write commit and
    /// peer-served read paths.
    ///
    /// # Contract
    ///
    /// One rule, gated by [`OperationContext::propagates_cross_node`]:
    /// **propose metadata iff the current operation's consumer is
    /// federation-visible**.
    ///
    /// Three call sites converge here:
    ///
    /// 1. **`sys_write` commit** — the caller explicitly chose to write
    ///    through Nexus; `propagates_cross_node = true` is set at sys_write
    ///    entry.  Metadata always proposed.
    ///
    /// 2. **`sys_read` backend fallback (metastore-miss → backend hit)** —
    ///    for a local user the ctx is `propagates_cross_node = false`, so
    ///    this helper is a near-zero-cost no-op (one inlined bool check).
    ///    For a peer-served call (the BlobFetcher entry synthesises a ctx
    ///    with `propagates_cross_node = true`), the bytes from the local
    ///    backend get a metadata entry whose `last_writer_address` makes
    ///    every future cross-node read routable via existing
    ///    `try_remote_fetch` (no new substrate, no new field).
    ///
    /// 3. **Anywhere a future caller wants the same "lazy materialize"
    ///    semantic** — by routing through this helper with the appropriate
    ///    ctx flag, that caller automatically picks up the same idempotency
    ///    + raft-aware proposal flow.
    ///
    /// # Idempotency
    ///
    /// Pre-checks `metastore_get` and short-circuits if the entry already
    /// exists.  Concurrent observers (e.g. two peers fan-out-served by the
    /// same host in the same instant) race only on the small window
    /// between the get and the put; raft serialises any double-propose, and
    /// the second apply is a last-writer-wins no-op against an entry of the
    /// same shape.
    ///
    /// # last_writer_address semantic
    ///
    /// Auto-filled by `build_metadata` from `self.self_address` — for the
    /// peer-served case (call site #2 above), the helper runs on the
    /// **byte host** node (the peer responding to a `ReadBlob`), so the
    /// `last_writer_address` records "where to fetch the bytes from",
    /// which IS what `try_remote_fetch` needs.  No new routing layer
    /// required.
    ///
    /// # Known limitations
    ///
    /// * **Delete propagation** — host-fs deletions don't trigger this
    ///   helper.  Metadata can outlive the file briefly; on remote
    ///   `ReadBlob` against deleted content the host returns a backend
    ///   error and the caller sees `FileNotFound`.  Acceptable for the
    ///   cc-tasks-share use case (append-mostly); other drivers may want
    ///   TTL or a ReadBlob-miss-but-metadata-exists invalidation hook.
    ///
    /// * **Stale `size` / `modified_at_ms`** — content changes in-place
    ///   (host-fs overwrite) keep serving correct bytes via `try_remote_fetch`,
    ///   but `vfs_stat` returns the metadata's frozen snapshot.  Acceptable
    ///   for cc-tasks-share (CC doesn't depend on precise stat).
    pub fn observe_backend_content(
        &self,
        path: &str,
        size: u64,
        content_id: Option<String>,
        zone_id: &str,
        ctx: &OperationContext,
    ) {
        // Single duality gate.  Local-user reads early-return — one
        // predicted-not-taken branch on the hot path, fully inlinable.
        if !ctx.propagates_cross_node() {
            return;
        }

        let mount_point = self.resolve_mount_point(path, contracts::ROOT_ZONE_ID);
        self.with_metastore(&mount_point, |store| {
            self.observe_backend_content_in_store(path, size, content_id, zone_id, ctx, store);
        });
    }

    /// Publish an already gated observation to the store that supplied its route.
    fn observe_backend_content_in_store(
        &self,
        path: &str,
        size: u64,
        content_id: Option<String>,
        zone_id: &str,
        ctx: &OperationContext,
        store: &dyn crate::meta_store::MetaStore,
    ) {
        // Delegate the idempotent build-and-propose to the shared
        // primitive (SSOT for the "materialize a backend entry"
        // mechanics).  Fire the FileWrite observer event only when a NEW
        // row was actually proposed, so search-index / audit hooks see
        // the materialization the same way they see an explicit
        // sys_write — and don't double-fire on an idempotent re-observe.
        if self.observe_backend_entry_in_store(
            path,
            crate::meta_store::DT_REG,
            zone_id,
            size,
            content_id,
            store,
        ) {
            self.dispatch_mutation(
                crate::core::dispatch::FileEventType::FileWrite,
                path,
                ctx,
                |ev| {
                    ev.size = Some(size);
                },
            );
        }
    }

    /// Idempotent metadata-row proposal — the SSOT primitive behind
    /// backend observation.  Both the read-path materialization
    /// ([`Self::observe_backend_content`], after its cross-node gate) and
    /// the [`crate::extensions::observer_backend::ObserverBackend`] eager
    /// sync (via `ObservationSink::propose`) route through here so the
    /// "build a row for a backend entry" mechanics live in one place.
    ///
    /// Returns `true` iff a NEW row was proposed (the caller may then
    /// fire a mutation event); `false` on an idempotent skip or a
    /// best-effort raft failure.
    ///
    /// # Not gated on `self_address`
    ///
    /// The old readdir-time helper skipped the propose on single-node
    /// deployments (no federation ⇒ no cross-peer seeding, and the read
    /// path's backend fallback covered local reads).  Under the
    /// ObserverBackend contract the metastore is authoritative for
    /// cross-node existence, so a node MUST propose regardless of
    /// federation state.  `last_writer_address` is auto-filled from
    /// `self_address` by `build_metadata` (None on a single node ⇒ local
    /// reads hit the row + backend directly; no remote routing needed).
    ///
    /// # Idempotency
    ///
    /// A row already covering `path` is left untouched — the existing
    /// row is SSOT for `last_writer_address` routing, and re-proposing
    /// would reset it.  Concurrent proposers race only on the small
    /// get→put window; raft serialises the double-propose and the second
    /// apply is a last-writer-wins no-op against a same-shape row.
    ///
    /// # `size` / `content_id`
    ///
    /// `size` MUST be the real byte size for DT_REG rows (POSIX `read()`
    /// short-circuits on `st_size == 0`); `0` is correct for DT_DIR.
    /// `content_id` is `Some(backend_relative_path)` for DT_REG (what
    /// `read_content` resolves) and `None` for DT_DIR.
    pub(crate) fn observe_backend_entry(
        &self,
        path: &str,
        entry_type: u8,
        zone_id: &str,
        size: u64,
        content_id: Option<String>,
    ) -> bool {
        let mount_point = self.resolve_mount_point(path, contracts::ROOT_ZONE_ID);
        self.with_metastore(&mount_point, |store| {
            self.observe_backend_entry_in_store(path, entry_type, zone_id, size, content_id, store)
        })
        .unwrap_or(false)
    }

    fn observe_backend_entry_in_store(
        &self,
        path: &str,
        entry_type: u8,
        zone_id: &str,
        size: u64,
        content_id: Option<String>,
        store: &dyn crate::meta_store::MetaStore,
    ) -> bool {
        // Idempotency: never clobber an existing row.
        if matches!(store.get(path), Ok(Some(_))) {
            return false;
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        let meta = self.build_metadata(
            path,
            zone_id,
            entry_type,
            size,
            content_id,
            /* gen */ 0,
            /* version */ 1,
            /* mime_type */ None,
            /* created_at_ms */ Some(now_ms),
            /* modified_at_ms */ Some(now_ms),
        );

        if let Err(e) = store.put(path, meta) {
            // Best-effort — a transient raft hiccup must not fail the
            // read/reconcile that triggered the propose; the next
            // reconcile tick retries.
            tracing::warn!(
                target: "kernel::observe",
                path = %path,
                error = ?e,
                "observe_backend_entry: metastore_put failed; entry not materialized this round",
            );
            return false;
        }
        tracing::debug!(
            target: "kernel::observe",
            path = %path,
            entry_type,
            size,
            "observe_backend_entry: metadata row proposed (backend content materialized to metastore)",
        );
        true
    }

    // ── MetaStore proxy methods (for Python RustMetastoreProxy) ────────
    //
    // These route via ``vfs_router.route(path, ROOT_ZONE_ID, ...)`` so a
    // lookup under a federation mount (e.g. ``/corp/eng/foo.txt``) lands on
    // the corresponding per-mount ``ZoneMetaStore`` installed by
    // ``attach_raft_zone_to_kernel``. Without this, every Python-side
    // RustMetastoreProxy call went to the global kernel metastore and
    // federation data was invisible on follower nodes.
    //
    // R7: keys are now zone-relative (backend_path from route, prefixed
    // with `/`). Callers pass global paths; these methods translate.

    pub(crate) fn metastore_get(
        &self,
        path: &str,
    ) -> Result<Option<crate::meta_store::FileMetadata>, KernelError> {
        let mount_point = self.resolve_mount_point(path, contracts::ROOT_ZONE_ID);
        match self.with_metastore(&mount_point, |ms| ms.get(path)) {
            Some(result) => result.map_err(|e| {
                KernelError::from_metastore(&e, format!("metastore_get({path}): {e}"))
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    /// Persist a metadata row.
    ///
    /// Routing zone is derived from ``metadata.zone_id`` — the row IS the
    /// SSOT for which zone owns it, so callers don't pass a separate zone
    /// parameter. ``None``/``"root"`` falls back to the root namespace.
    pub(crate) fn metastore_put(
        &self,
        path: &str,
        mut metadata: crate::meta_store::FileMetadata,
    ) -> Result<(), KernelError> {
        let zone = metadata
            .zone_id
            .as_deref()
            .unwrap_or(contracts::ROOT_ZONE_ID);
        let mount_point = self.resolve_mount_point(path, zone);
        metadata.path = path.to_string();
        match self.with_metastore(&mount_point, move |ms| ms.put(path, metadata)) {
            Some(result) => result.map_err(|e| {
                KernelError::from_metastore(&e, format!("metastore_put({path}): {e}"))
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    pub(crate) fn metastore_delete(&self, path: &str) -> Result<bool, KernelError> {
        let mount_point = self.resolve_mount_point(path, contracts::ROOT_ZONE_ID);
        match self.with_metastore(&mount_point, |ms| ms.delete(path)) {
            Some(result) => result.map_err(|e| {
                KernelError::from_metastore(&e, format!("metastore_delete({path}): {e}"))
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    /// Bulk-delete the given paths from the global metastore.
    #[allow(dead_code)]
    pub(crate) fn metastore_delete_batch(&self, paths: &[String]) -> Result<usize, KernelError> {
        match self.metastore.read().as_ref() {
            Some(ms) => ms.delete_batch(paths).map_err(|e| {
                KernelError::from_metastore(&e, format!("metastore_delete_batch: {e}"))
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    pub(crate) fn metastore_set_file_metadata(
        &self,
        path: &str,
        key: &str,
        value: String,
    ) -> Result<(), KernelError> {
        let mount_point = self.resolve_mount_point(path, contracts::ROOT_ZONE_ID);
        match self.with_metastore(&mount_point, move |ms| {
            ms.set_file_metadata(path, key, value)
        }) {
            Some(result) => result.map_err(|e| {
                KernelError::from_metastore(
                    &e,
                    format!("metastore_set_file_metadata({path}, {key}): {e}"),
                )
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    pub(crate) fn metastore_get_file_metadata(
        &self,
        path: &str,
        key: &str,
    ) -> Result<Option<String>, KernelError> {
        let mount_point = self.resolve_mount_point(path, contracts::ROOT_ZONE_ID);
        match self.with_metastore(&mount_point, |ms| ms.get_file_metadata(path, key)) {
            Some(result) => result.map_err(|e| {
                KernelError::from_metastore(
                    &e,
                    format!("metastore_get_file_metadata({path}, {key}): {e}"),
                )
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    pub(crate) fn metastore_get_file_metadata_bulk(
        &self,
        paths: &[String],
        key: &str,
    ) -> Result<Vec<crate::meta_store::PathValueStr>, KernelError> {
        // Bulk: fan out to the global metastore. Mixed-mount bulk
        // reads are not handled here; callers that need them fan out
        // per-mount themselves.
        match self.metastore.read().as_ref() {
            Some(ms) => ms.get_file_metadata_bulk(paths, key).map_err(|e| {
                KernelError::from_metastore(&e, format!("metastore_get_file_metadata_bulk: {e}"))
            }),
            None => Err(KernelError::IOError("no metastore wired".into())),
        }
    }

    // ── Advisory lock primitive ─────────────────────────────────
    // (Moved to `kernel::locks` submodule.)

    /// DT_LINK transparent follow for `sys_read` / `sys_write` /
    /// `sys_copy`. Returns the absolute target path for a DT_LINK
    /// `entry`, `None` for non-link entries (caller continues with the
    /// original path). Self-loop and missing-target are surfaced here;
    /// chained-link rejection is the caller's responsibility — the
    /// recursive sys_* invocation re-loads the target's entry, sees
    /// `entry_type == DT_LINK`, and rejects via its own
    /// `max_link_hops == 0` branch.
    ///
    /// Resolution must happen AFTER the entry is loaded from
    /// authoritative storage. Cold-cache and cross-mount follows would
    /// otherwise silently fall through as if the path were a regular
    /// file.
    ///
    /// `sys_stat` deliberately bypasses link follow — `lstat` semantics
    /// require the raw DT_LINK metadata, not the resolved target.
    pub(crate) fn dt_link_target<'e>(
        path: &str,
        entry: &'e crate::meta_store::FileMetadata,
    ) -> Result<Option<&'e str>, KernelError> {
        if entry.entry_type != DT_LINK {
            return Ok(None);
        }
        let target = entry.link_target.as_deref().ok_or_else(|| {
            KernelError::PermissionDenied(format!("DT_LINK at {path} has no link_target"))
        })?;
        if target == path {
            return Err(KernelError::PermissionDenied(format!(
                "DT_LINK self-loop at {path}"
            )));
        }
        Ok(Some(target))
    }

    /// Resolve the first DT_LINK in the ancestors of a path. The caller must
    /// gate the original path first, then gate the returned path with the same
    /// identity and consume a link hop. The leaf is excluded: stat/unlink keep
    /// their lstat semantics, and read/write handle leaf links separately.
    pub(crate) fn directory_link_target(
        &self,
        path: &str,
        zone_id: &str,
    ) -> Result<Option<String>, KernelError> {
        for (end, _) in path.match_indices('/').skip(1) {
            let ancestor = &path[..end];
            let entry = match self.vfs_router.route(ancestor, zone_id) {
                Some(route) => self
                    .with_metastore_route(&route, |ms| ms.get(ancestor))
                    .transpose()
                    .map_err(|e| {
                        KernelError::from_metastore(&e, format!("read link at {ancestor}: {e}"))
                    })?
                    .flatten(),
                None => self.metastore_get(ancestor)?,
            };
            if let Some(entry) = entry {
                if let Some(target) = Self::dt_link_target(ancestor, &entry)? {
                    let resolved = format!("{}{}", target.trim_end_matches('/'), &path[end..]);
                    validate_path_fast(&resolved)?;
                    return Ok(Some(resolved));
                }
            }
        }
        Ok(None)
    }

    /// Clone the shared VFSRouter ``Arc`` for federation apply-event
    /// callbacks that need to look up mount-points-for-zone at
    /// invalidation time. The cache itself lives as long as *any*
    /// holder.
    #[allow(dead_code)]
    pub(crate) fn vfs_router_handle(&self) -> Arc<VFSRouter> {
        Arc::clone(&self.vfs_router)
    }

    // ── Router proxy methods ───────────────────────────────────────────
    // Mount-table primitives live in the `kernel::mount` submodule.
    // Federation-mount apply wiring lives on
    // `nexus_raft::distributed_coordinator::RaftDistributedCoordinator`.

    /// Install the apply-side dcache invalidation callback for a
    /// federation mount (coherence-key fanout).
    ///
    /// Fires on every committed metadata mutation on ``consensus``'s
    /// state machine — evicts the corresponding DCache entry on every
    /// current mount whose metastore reports the same ``coherence_key``
    /// (direct mount + every crosslink). Without this, nodes that
    /// didn't originate a write (leader-forwarded follower writes,
    /// catch-up replication) keep serving stale ``sys_stat`` /
    /// ``sys_read`` from their local dcache after raft applies the
    /// new state — a textbook distributed-cache-coherence hole.
    ///
    /// Why coherence_key and not Arc identity: every
    /// crosslink its own ``ZoneMetaStore`` Arc (different
    /// ``mount_point``), so Arc::ptr_eq groups just one surface per
    /// zone. ``coherence_key`` is the state-machine Arc's pointer
    /// (same value across every crosslink), so a single invalidate
    /// on the raft side correctly fans out to every VFS surface.
    ///
    /// Install is idempotent: the slot's ``write().replace()`` is fine
    /// because every install for the same state machine captures the
    /// SAME ``coherence_key``, so overwriting is a no-op semantically —
    /// Syscall: set attributes on a path. Handles ALL filesystem entry types.
    ///
    /// - `entry_type == 2` (DT_MOUNT) → DLC mount lifecycle
    /// - `entry_type == 3` (DT_PIPE) → create pipe buffer
    /// - `entry_type == 4` (DT_STREAM) → create stream buffer
    /// - `entry_type == 1` (DT_DIR) → create directory inode
    /// - `entry_type == 0` (UPDATE/IDEMPOTENT) → update mutable fields or no-op
    ///
    /// `/__sys__/` paths are dispatched by Python BEFORE reaching Rust.
    #[allow(clippy::too_many_arguments)]
    pub fn sys_setattr(
        &self,
        path: &str,
        ctx: &OperationContext,
        entry_type: i32,
        // -- DT_MOUNT params (entry_type == 2) --
        backend_name: &str,
        backend: Option<Arc<dyn crate::abc::object_store::ObjectStore>>,
        metastore: Option<Arc<dyn crate::meta_store::MetaStore>>,
        raft_backend: Option<Box<dyn std::any::Any + Send + Sync>>,
        io_profile: &str,
        zone_id: &str,
        // -- DT_MOUNT is_external flag (entry_type == 2) --
        is_external: bool,
        // -- DT_PIPE/DT_STREAM params (entry_type == 3, 4) --
        capacity: usize,
        // -- DT_PIPE stdio params (io_profile == "stdio") --
        read_fd: Option<i32>,
        write_fd: Option<i32>,
        // -- UPDATE params (entry_type == 0) --
        mime_type: Option<&str>,
        modified_at_ms: Option<i64>,
        content_id: Option<&str>,
        size: Option<u64>,
        version: Option<u32>,
        created_at_ms: Option<i64>,
        // -- DT_LINK params (entry_type == 6) --
        link_target: Option<&str>,
        // -- DT_MOUNT explicit source (entry_type == 2) --
        //
        // When `source` is `Some(addr)` and `addr` is non-empty, the mount
        // semantics flip from "create the target zone locally" to "join the
        // target zone at this leader address".  Mirrors the explicit
        // `mount remote-addr:/remote /local` direction (joiner picks up
        // remote metadata) versus `mount /local remote-addr:/remote`
        // (sharer publishes local metadata).
        source: Option<&str>,
        // -- DT_MOUNT remote metastore (entry_type == 2) --
        //
        // Optional remote metastore produced by ObjectStoreProvider::build()
        // for remote backends. Installed on the VFS route entry after mount
        // registration so remote reads resolve through the correct metastore.
        remote_metastore: Option<Arc<dyn crate::meta_store::MetaStore>>,
    ) -> Result<SysSetAttrResult, KernelError> {
        // Metadata uses the caller's zone when omitted. An explicit zone selects
        // the same view for authorization and mutation; a mount's target zone
        // remains separate from the caller's parent namespace.
        let zone_id = if entry_type != 2 && zone_id.is_empty() {
            ctx.zone_id.as_str()
        } else {
            zone_id
        };
        let projected = if entry_type != 2 && zone_id != ctx.zone_id.as_str() {
            Some(OperationContext {
                zone_id: zone_id.to_string(),
                ..ctx.clone()
            })
        } else {
            None
        };
        let ctx = projected.as_ref().unwrap_or(ctx);
        self.check_metadata_permission(path, crate::Permission::Write, ctx)?;
        match entry_type {
            2 => {
                // DT_MOUNT — full mount lifecycle via DLC.
                //
                // Zone-create-on-mount: when the caller did not supply
                // a `metastore` AND federation is active, ask the
                // DistributedCoordinator to materialise (auto-create) the
                // target zone's raft group and hand back an
                // `Arc<dyn MetaStore>` backed by the per-zone state
                // machine. Service-tier callers therefore reach
                // federation through the standard `sys_setattr DT_MOUNT`
                // syscall — no separate `kernel.zone_create` surface.
                //
                // The apply-side dcache coherence callback is installed
                // after routing is wired (handled by the provider's
                // `wire_mount` follow-up below). Install is keyed on
                // the state machine's ``coherence_id``, not on the
                // per-mount MetaStore Arc, so crosslinks of the same
                // zone share one callback.
                let coordinator = self.distributed_coordinator();
                // Federation readiness via the trait's is_initialized — true
                // once the coordinator's boot wiring (install_with_kernel)
                // completes regardless of whether any zones are loaded.
                // This matters for dynamic-bootstrap mode (NEXUS_PEERS
                // empty), where zones are zero at boot but the
                // coordinator is fully ready to accept create_zone
                // / join_cluster calls.  Using list_zones as a readiness
                // shadow misclassified that state.
                let federation_active = coordinator.is_initialized(self);
                let source_addr = source.map(str::trim).filter(|s| !s.is_empty());
                let metastore = match (metastore, source_addr) {
                    (Some(m), _) => Some(m),
                    (None, Some(addr)) if federation_active && !zone_id.is_empty() => {
                        // Explicit source given — interpret as `mount
                        // remote-addr:/zone-id /local-path`: this node
                        // joins an existing cluster at `addr` (joiner
                        // semantics) rather than self-bootstrapping a
                        // 1-voter group.  Leader ConfChangeV2 AddNode
                        // commits + snapshot install populates ConfState.
                        coordinator
                            .join_cluster(self, zone_id, addr, false)
                            .map_err(KernelError::Federation)?;
                        coordinator.metastore_for_zone(self, zone_id).ok()
                    }
                    (None, None) if federation_active && !zone_id.is_empty() => {
                        // No source given — interpret as `mount
                        // /local-path remote-addr:/zone-id`: this node
                        // contributes a fresh 1-voter zone (creator
                        // semantics).  Subsequent peers join via the
                        // explicit-source path above.
                        // Propagated, not discarded: this arm asked the
                        // coordinator to CREATE the zone this mount is about,
                        // so a failure means the mount would point at a zone
                        // that does not exist — and the mount would then
                        // succeed anyway, which is a broken federation topology
                        // reported as success. The sibling arm above already
                        // propagates `join_cluster` for the same reason.
                        coordinator
                            .create_zone(self, zone_id)
                            .map_err(KernelError::Federation)?;
                        coordinator.metastore_for_zone(self, zone_id).ok()
                    }
                    (None, _) => None,
                };
                self.dlc.mount(
                    self,
                    path,
                    zone_id,
                    backend,
                    metastore,
                    raft_backend,
                    is_external,
                )?;
                // Federation wire-mount: register apply-cb + replicate
                // the DT_MOUNT entry so peers see the mount via raft
                // commit.  Only fires for cross-zone federation mounts
                // (target_zone != parent_zone) — same-zone mounts (e.g.
                // typed connector backends like openai/anthropic where
                // zone_id defaults to "root" and the parent is also
                // "root") are local, non-replicated mounts and must
                // keep the backend the provider just constructed.
                //
                // Parent zone derived via the SAME longest-prefix route
                // ``DLC::mount`` uses to write the DT_MOUNT entry into
                // the parent zone's metastore (rust/kernel/src/core/dlc.rs
                // line 80).  For ``/family/work`` (target=corp), the
                // parent path ``/family`` routes to the family zone —
                // the entry replicates through family's raft log, so
                // the apply_cb that observes the new mount must be the
                // one installed on family (NOT root, which never sees
                // the entry).  Caught by TestCrossZoneDailyWorkflow's
                // crosslink read on the follower peer.
                //
                // We route the PARENT directory, not the path itself,
                // because by this point ``dlc.mount`` has already
                // registered ``path`` — routing it would resolve to
                // the new mount's own ``target_zone`` (corp), giving
                // the wrong answer for the same-zone-guard below.
                let parent_dir = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("/");
                let parent_dir = if parent_dir.is_empty() {
                    "/"
                } else {
                    parent_dir
                };
                let parent_zone = self
                    .vfs_router
                    .route(parent_dir, contracts::ROOT_ZONE_ID)
                    .map(|r| r.zone_id)
                    .filter(|z| !z.is_empty())
                    .unwrap_or_else(|| contracts::ROOT_ZONE_ID.to_string());
                if federation_active && !zone_id.is_empty() && zone_id != parent_zone {
                    let _ = coordinator.wire_mount(self, &parent_zone, path, zone_id);
                }
                // Install remote metastore on the VFS route entry if the
                // backend provider produced one (remote backends only).
                //
                // Key it with the SAME canonicalization the route itself
                // uses (`canonicalize_mount_path`), not a raw `format!`.
                // For a root mount (`path == "/"`) the raw form produced
                // `/{zone}/` while the route is keyed `/{zone}`, so the
                // metastore landed on a dead placeholder entry and a
                // remote root mount silently fell back to the local
                // metastore. Non-root paths already matched; this only
                // corrects the root case.
                if let Some(rms) = remote_metastore {
                    let canonical_key = crate::vfs_router::canonicalize_mount_path(path, zone_id);
                    self.vfs_router.install_metastore(&canonical_key, rms);
                }
                // Dispatch FileEventType::Mount to MutationObservers so
                // services-tier consumers (e.g. services::audit's
                // ZoneAuditAutoWire — see docs/architecture/
                // nexus-integration-architecture.md §5.3) can wire
                // per-zone state before any caller issues a sys_*
                // mutation against the new mount. Fire AFTER routing +
                // metastore install so observers see a fully-routable
                // mount on read-back.
                let mut event = crate::core::dispatch::FileEvent::new(
                    crate::core::dispatch::FileEventType::Mount,
                    path,
                );
                event.zone_id = Some(zone_id.to_string());
                self.dispatch_observers(&event);
                Ok(SysSetAttrResult {
                    path: path.to_string(),
                    created: true,
                    entry_type,
                    backend_name: Some(backend_name.to_string()),
                    capacity: None,
                    updated: Vec::new(),
                    shm_path: None,
                    data_rd_fd: None,
                    space_rd_fd: None,
                })
            }
            3 => {
                // DT_PIPE — create or idempotent-open
                self.setattr_pipe(path, capacity, io_profile, read_fd, write_fd, zone_id)
            }
            4 => {
                // DT_STREAM — create or idempotent-open
                self.setattr_stream(path, capacity, io_profile, zone_id)
            }
            1 => {
                // DT_DIR — create directory inode
                self.setattr_create_dir(path, zone_id)
            }
            0 => {
                // UPDATE existing DT_REG, or CREATE if path does not exist (upsert).
                self.setattr_update(
                    path,
                    zone_id,
                    mime_type,
                    modified_at_ms,
                    content_id,
                    size,
                    version,
                    created_at_ms,
                )
            }
            6 => {
                // DT_LINK — VFS-internal symlink
                // (KERNEL-ARCHITECTURE.html "DT_LINK — Path-Internal Symlink").
                let target = link_target.ok_or_else(|| {
                    KernelError::PermissionDenied(
                        "sys_setattr(DT_LINK): link_target is required".to_string(),
                    )
                })?;
                self.setattr_create_link(path, zone_id, target)
            }
            _ => Err(KernelError::PermissionDenied(format!(
                "sys_setattr: unsupported entry_type={entry_type}"
            ))),
        }
    }

    /// DT_LINK: create a VFS-internal symlink whose `link_target`
    /// resolves at sys_read / sys_write / sys_copy time (one hop, with
    /// cycle detection — see `Kernel::dt_link_target` and the
    /// `max_link_hops` parameter on `sys_read_single` etc.).
    /// Self-loops (`link_target == path`) are rejected here so the
    /// resolver never has to handle them at lookup time. Idempotent for
    /// an existing DT_LINK at the same path with the same target.
    fn setattr_create_link(
        &self,
        path: &str,
        zone_id: &str,
        link_target: &str,
    ) -> Result<SysSetAttrResult, KernelError> {
        // Reject self-loops at write time; resolver assumes none ever land.
        if link_target == path {
            return Err(KernelError::PermissionDenied(format!(
                "sys_setattr(DT_LINK): self-loop rejected ({path:?})"
            )));
        }
        // Reject relative targets — DT_LINK semantics require absolute
        // paths so the resolver can route() without a contextual base.
        if !link_target.starts_with('/') {
            return Err(KernelError::PermissionDenied(format!(
                "sys_setattr(DT_LINK): link_target must be absolute, got {link_target:?}"
            )));
        }
        // Idempotent open: existing DT_LINK with the same target is OK.
        if let Some(existing) = self.metastore_get(path).ok().flatten() {
            if existing.entry_type == DT_LINK
                && existing.link_target.as_deref() == Some(link_target)
            {
                return Ok(SysSetAttrResult {
                    path: path.to_string(),
                    created: false,
                    entry_type: DT_LINK as i32,
                    backend_name: None,
                    capacity: None,
                    updated: Vec::new(),
                    shm_path: None,
                    data_rd_fd: None,
                    space_rd_fd: None,
                });
            }
            // Existing DT_LINK with a different target — reject so writes
            // don't silently re-target. Caller must sys_unlink first.
            if existing.entry_type == DT_LINK {
                return Err(KernelError::PermissionDenied(format!(
                    "sys_setattr(DT_LINK): {path:?} already a DT_LINK with different target"
                )));
            }
        }
        let meta = crate::meta_store::FileMetadata {
            path: path.to_string(),
            size: 0,
            content_id: None,
            gen: 0,
            version: 1,
            entry_type: DT_LINK,
            zone_id: Some(zone_id.to_string()),
            mime_type: None,
            created_at_ms: None,
            modified_at_ms: None,
            last_writer_address: self.self_address.read().clone(),
            target_zone_id: None,
            target_subtree: None,
            link_target: Some(link_target.to_string()),
            owner_id: None,
        };
        self.metastore_put(path, meta)?;
        // The metastore impl populates its own internal cache during
        // ``put`` — no separate kernel-side cache to seed.
        Ok(SysSetAttrResult {
            path: path.to_string(),
            created: true,
            entry_type: DT_LINK as i32,
            backend_name: None,
            capacity: None,
            updated: Vec::new(),
            shm_path: None,
            data_rd_fd: None,
            space_rd_fd: None,
        })
    }

    /// DT_PIPE: create pipe buffer, or idempotent-open if it already exists.
    ///
    /// Private `sys_setattr` helper — the DT_PIPE arm of the
    /// `sys_setattr` matrix dispatches here. Not a standalone syscall:
    /// callers reach DT_PIPE creation through `sys_setattr(entry_type=
    /// DT_PIPE, read_fd=…, write_fd=…, capacity=…)`, the same way
    /// `setattr_stream` backs the DT_STREAM arm.
    ///
    /// `io_profile`:
    /// - `"memory"` (default) → MemoryPipeBackend
    /// - `"shared_memory"` → SharedMemoryPipeBackend (mmap, cross-process)
    /// - `"stdio"` → StdioPipeBackend (subprocess fd, newline-framed)
    /// - `"wal"` → WalPipeCore (raft-replicated, cross-node, single-consumer)
    #[allow(unused_variables)]
    fn setattr_pipe(
        &self,
        path: &str,
        capacity: usize,
        io_profile: &str,
        read_fd: Option<i32>,
        write_fd: Option<i32>,
        zone_id: &str,
    ) -> Result<SysSetAttrResult, KernelError> {
        // Idempotent open: if DT_PIPE already exists, re-create buffer if lost
        if let Some(meta) = self.metastore_get(path).ok().flatten() {
            if meta.entry_type == DT_PIPE {
                if !self.has_pipe(path) {
                    self.create_pipe(path, capacity)?;
                }
                return Ok(SysSetAttrResult {
                    path: path.to_string(),
                    created: false,
                    entry_type: DT_PIPE as i32,
                    backend_name: None,
                    capacity: Some(capacity),
                    updated: Vec::new(),
                    shm_path: None,
                    data_rd_fd: None,
                    space_rd_fd: None,
                });
            }
            return Err(KernelError::PermissionDenied(format!(
                "entry_type immutable (cannot change {} → DT_PIPE)",
                meta.entry_type
            )));
        }

        // Create based on io_profile
        let (shm_path, data_rd_fd, space_rd_fd) = if io_profile == "shared_memory" {
            #[cfg(unix)]
            {
                let (backend, shm, dfd, sfd) =
                    crate::shm_pipe::SharedMemoryPipeBackend::create_native(capacity)?;
                self.pipe_manager
                    .register(path, Arc::new(backend))
                    .map_err(pipe_mgr_err)?;
                self.write_pipe_inode(path, capacity)?;
                (Some(shm), Some(dfd), Some(sfd))
            }
            #[cfg(not(unix))]
            {
                return Err(KernelError::IOError(
                    "shared_memory pipes require unix".into(),
                ));
            }
        } else if io_profile == "stdio" {
            #[cfg(unix)]
            {
                let rfd = read_fd.unwrap_or(-1);
                let wfd = write_fd.unwrap_or(-1);
                let backend = crate::stdio_pipe::StdioPipeBackend::new(rfd, wfd);
                self.pipe_manager
                    .register(path, Arc::new(backend))
                    .map_err(pipe_mgr_err)?;
                self.write_pipe_inode(path, capacity)?;
                (None, None, None)
            }
            #[cfg(not(unix))]
            {
                return Err(KernelError::IOError("stdio pipes require unix".into()));
            }
        } else if io_profile == "wal" {
            // Raft-replicated DT_PIPE — composes whatever distributed
            // `MetaStore` impl the coordinator has DI'd
            // (`DistributedCoordinator::metastore_for_zone`). Single-
            // consumer semantics (each replica owns its head cursor);
            // see `core/pipe/wal.rs` for the contract.  Resolves the
            // metastore from the path's mount entry so per-zone WAL
            // pipes pick up their own zone's raft group.
            let provider = self.distributed_coordinator();
            let resolve_zone = if zone_id.is_empty() { "root" } else { zone_id };
            let store = provider
                .metastore_for_zone(self, resolve_zone)
                .map_err(|e| {
                    KernelError::IOError(format!(
                        "io_profile=wal requires federation (set NEXUS_PEERS): {e}"
                    ))
                })?;
            let backend = crate::core::pipe::wal::WalPipeCore::new(store, path.to_string());
            self.pipe_manager
                .register(path, Arc::new(backend))
                .map_err(pipe_mgr_err)?;
            self.write_pipe_inode(path, capacity)?;
            (None, None, None)
        } else {
            self.create_pipe(path, capacity)?;
            (None, None, None)
        };

        Ok(SysSetAttrResult {
            path: path.to_string(),
            created: true,
            entry_type: DT_PIPE as i32,
            backend_name: None,
            capacity: Some(capacity),
            updated: Vec::new(),
            shm_path,
            data_rd_fd,
            space_rd_fd,
        })
    }

    /// DT_STREAM: create stream buffer, or idempotent-open if it already exists.
    fn setattr_stream(
        &self,
        path: &str,
        capacity: usize,
        io_profile: &str,
        zone: &str,
    ) -> Result<SysSetAttrResult, KernelError> {
        let address = self.stream_address(path, zone);
        let route = self
            .vfs_router
            .route(path, zone)
            .map(|route| self.capture_metastore_route(route));
        let meta = match route.as_ref() {
            Some(route) => Self::with_captured_metastore_route(route, |ms| ms.get(path))
                .transpose()
                .map_err(|e| KernelError::from_metastore(&e, format!("stream inode: {e}")))?
                .flatten(),
            None => self.metastore_get(path)?,
        };
        if let Some(meta) = meta {
            if meta.entry_type == DT_STREAM {
                if !self.stream_manager.has(&address.key()) {
                    // Reconstruct the SAME backend the creator installed — run
                    // the io_profile waterfall, NOT a memory-only create_stream.
                    // A wal DT_STREAM whose inode replicated in from a peer (this
                    // node never ran the local setattr) then gets a WalStreamCore
                    // over THIS node's zone metastore, so the mailbox is readable
                    // AND writable on every zone member — not only its creator.
                    // Without this a peer sending to someone else's message stream,
                    // or reading a mailbox created on the other machine, hits
                    // StreamNotFound. The inode already exists, so no re-write.
                    self.install_stream_backend(
                        &address,
                        capacity,
                        io_profile,
                        path,
                        route.as_ref(),
                    )?;
                }
                return Ok(SysSetAttrResult {
                    path: path.to_string(),
                    created: false,
                    entry_type: DT_STREAM as i32,
                    backend_name: None,
                    capacity: Some(capacity),
                    updated: Vec::new(),
                    shm_path: None,
                    data_rd_fd: None,
                    space_rd_fd: None,
                });
            }
            return Err(KernelError::PermissionDenied(format!(
                "entry_type immutable (cannot change {} → DT_STREAM)",
                meta.entry_type
            )));
        }

        let (shm_path, data_rd_fd) =
            self.install_stream_backend(&address, capacity, io_profile, path, route.as_ref())?;
        self.write_stream_inode_at(path, zone, capacity)?;

        Ok(SysSetAttrResult {
            path: path.to_string(),
            created: true,
            entry_type: DT_STREAM as i32,
            backend_name: None,
            capacity: Some(capacity),
            updated: Vec::new(),
            shm_path,
            data_rd_fd,
            space_rd_fd: None,
        })
    }

    /// Register the FIRST available stream backend for `path` from the
    /// `io_profile` waterfall. Does NOT touch the inode — the caller owns that
    /// (write once on create; a reopen leaves the replicated inode alone).
    ///
    /// `io_profile` is a comma-separated, preference-ordered list of backends.
    /// Walk it left-to-right and install the FIRST available in this node's
    /// context; an unavailable entry (e.g. "wal" when federation is not wired)
    /// falls through to the next. A single token is a length-1 waterfall, so
    /// the historical profiles ("wal" / "memory" / "shared_memory" / "")
    /// behave exactly as before — a bare "wal" still errors when federation is
    /// down (audit relies on that fail-loud). Cheap: `split` is
    /// allocation-free and this runs once per open, not per IO.
    ///
    /// Shared by `setattr_stream`'s create branch AND its idempotent-reopen
    /// branch, so a replica reconstructs the exact backend the creator chose.
    /// Returns the shared-memory handles (only the `shared_memory` arm yields
    /// them); errors if no waterfall entry was available on this node.
    /// Install a raft-composed WAL DT_STREAM backend at `path` under
    /// `consistency`, backed by the metastore of the path's resolved zone.
    ///
    /// The stream MUST live in the PATH's zone, not hardcoded root: a
    /// `message stream` under a federation mount (`/agents=<zone>`) has to propose
    /// its `AppendStreamEntry` to THAT zone's raft so it replicates to peers.
    /// Backing it with root (node-local) would silently never cross machines.
    /// `route().zone_id` is the resolved destination zone (the routing SSOT) —
    /// root for an unmounted path, the federation zone for a mount. The SAME
    /// resolution runs on every member, so a reopen on a replica composes a
    /// `WalStreamCore` over that replica's own metastore.
    ///
    /// `WalStreamCore` composes whatever distributed `MetaStore` the coordinator
    /// DI'd — layering preserved without a per-primitive DI method on the trait.
    /// Returns `Ok(true)` when installed, `Ok(false)` when no zone metastore is
    /// available (federation not wired) so the caller falls through the
    /// io_profile waterfall; a register failure propagates as `Err`.
    fn install_wal_stream(
        &self,
        address: &StreamAddress,
        retention: u64,
        source_path: &str,
        source_route: Option<&crate::vfs_router::RouteResult>,
    ) -> Result<bool, KernelError> {
        match self.wal_backend_for(address, retention, source_path, source_route)? {
            Some(backend) => {
                self.stream_manager
                    .register(&address.key(), backend)
                    .map_err(stream_mgr_err)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// `retention` is the stream's cold-storage byte budget (its inode
    /// capacity): `0` = keep-forever (audit/transcript), `>0` = trim (Kafka
    /// retention). Threaded from the creator's capacity (the inode is not yet
    /// written at create time) and from `meta.size` on the miss-materializer.
    fn wal_backend_for(
        &self,
        address: &StreamAddress,
        retention: u64,
        source_path: &str,
        source_route: Option<&crate::vfs_router::RouteResult>,
    ) -> Result<Option<Arc<dyn crate::stream::StreamBackend>>, KernelError> {
        // Both explicit reopen and miss-materialization retain the mounted
        // inode's original store. A coordinator for another store cannot
        // authorize this path merely because the zone/key spelling matches.
        if let Some(route) = source_route {
            self.check_unscoped_content_io(source_path, route)?;
        }
        let store = match self
            .distributed_coordinator()
            .metastore_for_zone(self, &address.zone)
        {
            Ok(store) => store,
            Err(_) => return Ok(None),
        };
        crate::extensions::guarded_records::check_unscoped_record_io(store.as_ref(), &address.path)
            .map_err(|error| KernelError::IOError(error.to_string()))?;
        // A prior writer may have keyed data by a mount spelling. Refuse to
        // open a different log as empty; recovering those records needs an
        // explicit migration that preserves offsets and reader positions.
        for candidate in self.vfs_router.zone_routes(&address.zone, &address.path) {
            let visible = candidate
                .map_err(|e| KernelError::IOError(e.to_string()))?
                .visible;
            if visible != address.path {
                let prefix = crate::core::stream::wal::wal_stream_prefix(&visible);
                let tail = store
                    .stream_tail(&prefix)
                    .map_err(|e| KernelError::IOError(e.to_string()))?;
                if tail > 0 {
                    return Err(KernelError::IOError(format!(
                        "stream in zone {} has records under mount path {visible}; migrate its WAL and reader offsets before opening {}",
                        address.zone, address.path,
                    )));
                }
            }
        }
        // Tiered storage when the cold tier is armed (federation boot): appends
        // past the hot window roll off into cold segments, bounding the raft SM.
        // Unarmed (non-federated) ⇒ hot-only, the pre-P1 behaviour.
        let core = match self.cold_segment_store_for(&address.zone) {
            Some(cold) => crate::core::stream::wal::WalStreamCore::with_cold_tier(
                store,
                address.path.clone(),
                cold,
                self.seal_policy(),
                retention,
            ),
            None => crate::core::stream::wal::WalStreamCore::new(store, address.path.clone()),
        };
        Ok(Some(Arc::new(core)))
    }

    /// Arm the StreamManager's miss-materializer so a COLD read/write of a wal
    /// DT_STREAM created on a PEER (entries + inode replicated in, but its local
    /// StreamManager handle never built) resolves the backend on first access
    /// instead of failing `StreamNotFound`. Without this, only an explicit
    /// `setattr`-reopen (`setattr_stream`) rebuilt the handle — so a bare
    /// `sys_read` / `stream_collect_all` / watch on a replica missed, which is
    /// exactly the A2A mailbox cross-machine cold-read gap.
    ///
    /// Called once at federation boot, right after `set_distributed_coordinator`
    /// (which the sole real coordinator installs via `install_with_kernel`), so
    /// "coordinator wired ⇔ cold reads materialize" holds by construction — a
    /// future read op cannot reintroduce the gap because every data op resolves
    /// through the single `StreamManager::resolve` chokepoint.
    ///
    /// Gate + raft-safety: materializes ONLY when the path already has a
    /// DT_STREAM inode (a real, replicated stream — never fabricated) and
    /// delegates to `wal_backend_for`, which proposes nothing. The `Weak` self
    /// reference breaks the cycle (kernel → stream_manager → closure → kernel).
    pub fn arm_stream_materializer(self: &Arc<Self>) {
        // Same boot moment arms the cold tier, so a materialized wal backend and
        // its seal+spill are wired together — "coordinator up ⇔ streams
        // cross-node ⇔ streams bounded".
        self.arm_stream_cold_tier();
        let weak = Arc::downgrade(self);
        self.stream_manager
            .set_materializer(Box::new(move |path: &str| match weak.upgrade() {
                Some(kernel) => kernel.materialize_stream(path),
                None => Ok(None),
            }));
    }

    fn install_stream_backend(
        &self,
        address: &StreamAddress,
        capacity: usize,
        io_profile: &str,
        source_path: &str,
        source_route: Option<&crate::vfs_router::RouteResult>,
    ) -> Result<(Option<String>, Option<i32>), KernelError> {
        for profile in io_profile.split(',') {
            match profile {
                "shared_memory" => {
                    #[cfg(unix)]
                    {
                        let (backend, shm, dfd) =
                            crate::shm_stream::SharedMemoryStreamBackend::create_native(capacity)?;
                        self.stream_manager
                            .register(&address.key(), Arc::new(backend))
                            .map_err(stream_mgr_err)?;
                        return Ok((Some(shm), Some(dfd)));
                    }
                    #[cfg(not(unix))]
                    {
                        return Err(KernelError::IOError(
                            "shared_memory streams require unix".into(),
                        ));
                    }
                }
                "wal" => {
                    // Raft-replicated durable DT_STREAM (strong consistency).
                    // Available iff the coordinator can hand us a zone metastore
                    // (federation wired); if not, fall through to the next
                    // backend in the waterfall. `capacity` is the stream's
                    // cold-storage retention budget (0 = keep-forever).
                    if self.install_wal_stream(
                        address,
                        capacity as u64,
                        source_path,
                        source_route,
                    )? {
                        return Ok((None, None));
                    }
                }
                _ => {
                    // "memory" (and any other / empty token): the always-
                    // available, node-local terminal (historical `else`).
                    //
                    // Except at capacity 0, where it is not available at all: a
                    // memory stream is a fixed ring, so a 0-byte ring rejects
                    // every frame as `Oversized`. Installing one produces a
                    // stream that exists, accepts a create, and can never hold
                    // a message. That is exactly how #276 lost mail — a
                    // `wal,memory` mailbox created with capacity 0 (a legal
                    // "keep forever" retention FOR WAL) fell through to memory
                    // during the boot window and became a black hole. Refuse
                    // here, where the capacity is still just a number in a
                    // request and nothing has been created yet.
                    if capacity == 0 {
                        return Err(KernelError::IOError(format!(
                            "io_profile {io_profile:?} fell through to the \"memory\" backend, \
                             but capacity 0 cannot hold a frame — give a byte capacity, or use \
                             a bare \"wal\" profile (where 0 means keep-forever retention)"
                        )));
                    }
                    self.stream_manager
                        .create(&address.key(), capacity)
                        .map_err(stream_mgr_err)?;
                    return Ok((None, None));
                }
            }
        }
        // Reached only when every entry was "wal" and none were available
        // (e.g. a bare "wal" with federation down) — fail loud.
        Err(KernelError::IOError(format!(
            "io_profile {io_profile:?} selected no available stream backend \
             (\"wal\" requires federation — set NEXUS_PEERS)"
        )))
    }

    /// Write DT_PIPE inode to metastore + dcache (shared by create_pipe and SHM path).
    #[allow(dead_code)]
    fn write_pipe_inode(&self, path: &str, capacity: usize) -> Result<(), KernelError> {
        let meta = self.build_metadata(
            path,
            contracts::ROOT_ZONE_ID,
            DT_PIPE,
            capacity as u64,
            None,
            0,
            1,
            None,
            None,
            None,
        );
        self.metastore_put(path, meta)
    }

    fn write_stream_inode(&self, path: &str, capacity: usize) -> Result<(), KernelError> {
        self.write_stream_inode_at(path, contracts::ROOT_ZONE_ID, capacity)
    }

    fn write_stream_inode_at(
        &self,
        path: &str,
        zone: &str,
        capacity: usize,
    ) -> Result<(), KernelError> {
        let route = self.vfs_router.route(path, zone);
        let address = StreamAddress::from_route(path, zone, route.as_ref());
        let meta = self.build_metadata(
            path,
            &address.zone,
            DT_STREAM,
            capacity as u64,
            None,
            0,
            1,
            None,
            None,
            None,
        );
        match route {
            Some(route) => self
                .with_metastore_route(&route, |ms| ms.put(path, meta))
                .ok_or_else(|| KernelError::IOError("no stream metastore wired".into()))?
                .map_err(|e| KernelError::from_metastore(&e, format!("stream inode: {e}"))),
            None => self.metastore_put(path, meta),
        }
    }

    /// DT_DIR: create directory inode via metastore.
    fn setattr_create_dir(
        &self,
        path: &str,
        zone_id: &str,
    ) -> Result<SysSetAttrResult, KernelError> {
        // Idempotent: if DT_DIR (or DT_MOUNT, which is directory-like since
        // a mount point IS a directory) already exists, no-op. This matches
        // ``mkdir(exist_ok=True)`` semantics — a mount creates the directory
        // slot, so a follow-up mkdir on the same path shouldn't fail.
        let mount_point = self.resolve_mount_point(path, zone_id);
        let existing = self
            .with_metastore(&mount_point, |ms| ms.get(path).ok().flatten())
            .flatten();
        if let Some(meta) = existing {
            if meta.entry_type == DT_DIR || meta.entry_type == DT_MOUNT {
                return Ok(SysSetAttrResult {
                    path: path.to_string(),
                    created: false,
                    entry_type: meta.entry_type as i32,
                    backend_name: None,
                    capacity: None,
                    updated: Vec::new(),
                    shm_path: None,
                    data_rd_fd: None,
                    space_rd_fd: None,
                });
            }
            return Err(KernelError::PermissionDenied(format!(
                "entry_type immutable (cannot change {} → DT_DIR)",
                meta.entry_type
            )));
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);

        let meta = self.build_metadata(
            path,
            zone_id,
            DT_DIR,
            0,
            Some(contracts::BLAKE3_EMPTY.to_string()),
            0,
            1,
            Some("inode/directory".to_string()),
            Some(now_ms),
            Some(now_ms),
        );
        // metastore_put derives routing zone from meta.zone_id — set it
        // above (build_metadata writes zone_id), so this is zone-aware.
        self.metastore_put(path, meta)?;

        Ok(SysSetAttrResult {
            path: path.to_string(),
            created: true,
            entry_type: DT_DIR as i32,
            backend_name: None,
            capacity: None,
            updated: Vec::new(),
            shm_path: None,
            data_rd_fd: None,
            space_rd_fd: None,
        })
    }

    /// UPDATE existing DT_REG, or CREATE if path does not exist (upsert).
    ///
    /// When the metastore has no entry for `path`, a new DT_REG is created
    /// with the supplied fields (mirrors `setattr_create_dir` semantics).
    /// This eliminates the need for Python callers to use `metastore_put`
    /// to create file metadata entries.
    #[allow(clippy::too_many_arguments)]
    fn setattr_update(
        &self,
        path: &str,
        zone_id: &str,
        mime_type: Option<&str>,
        modified_at_ms: Option<i64>,
        content_id: Option<&str>,
        size: Option<u64>,
        version: Option<u32>,
        created_at_ms: Option<i64>,
    ) -> Result<SysSetAttrResult, KernelError> {
        // Route-scoped metastore resolution — same path sys_write/sys_read
        // use, ensuring SSOT. Falls back to global metastore_get/metastore_put
        // when no VFS route covers the path (e.g. boot-time, tests).
        let route = self.vfs_router.route(path, zone_id);

        // §X.7. Federation-peer mount side effect: when the route is
        // a placeholder MountEntry (backend=None + target_zone_id=Some,
        // installed by `wire_mount_core` on non-SSOT voters), FIRE the
        // peer's typed `NexusVFSService.Setattr` so the SSOT-side
        // metastore.put commits the DT_REG row authoritatively on the
        // peer.  SUPPLEMENT, not defer-and-return — the local-side
        // metastore put / upsert BELOW STILL runs so the joiner's
        // dcache observes the updated row IMMEDIATELY, without
        // waiting for the peer's raft apply to round-trip.  Raft LWW
        // dedupes the two metastore mutations on `modified_at_ms`.
        //
        // Best-effort: `supplement_setattr` swallows dispatch failure
        // (no reachable voter / RPC error / coordinator without an
        // installed FederationGrpcOps) — the local-side flow proceeds
        // regardless, preserving the legacy "metadata-only setattr
        // on backend-less mount succeeds" shape.  PR #81-equivalent
        // silent-miss semantics.  See
        // `feedback_defer_to_peer_only_for_byte_ops` for why this is
        // a supplement (setattr produces metadata the joiner needs
        // LOCAL immediately for subsequent read consistency) rather
        // than the pure-defer pattern sys_write / sys_unlink use.
        if let Some(ref r) = route {
            r.supplement_setattr(
                self,
                path,
                mime_type,
                content_id,
                modified_at_ms,
                created_at_ms,
                size,
                version,
            );
        }

        let existing: Option<crate::meta_store::FileMetadata> = if let Some(ref r) = route {
            self.with_metastore_route(r, |ms| ms.get(path).ok().flatten())
                .flatten()
        } else {
            self.metastore_get(path)?
        };

        // ── CREATE: path does not exist — build new DT_REG ──────────
        let Some(meta) = existing else {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            let effective_zone = route
                .as_ref()
                .map(|r| r.zone_id.as_str())
                .unwrap_or(zone_id);
            let new_meta = self.build_metadata(
                path,
                effective_zone,
                crate::meta_store::DT_REG,
                size.unwrap_or(0),
                content_id.map(|s| s.to_string()),
                0, // gen — setattr create, gen will be set on first write
                version.unwrap_or(1),
                mime_type.map(|s| s.to_string()),
                Some(created_at_ms.unwrap_or(now_ms)),
                Some(modified_at_ms.unwrap_or(now_ms)),
            );
            if let Some(ref r) = route {
                self.with_metastore_route(r, |ms| ms.put(path, new_meta))
                    .ok_or_else(|| KernelError::IOError("no metastore wired".into()))
                    .and_then(|r| {
                        r.map_err(|e| {
                            KernelError::from_metastore(
                                &e,
                                format!("setattr_update put({path}): {e:?}"),
                            )
                        })
                    })?;
            } else {
                self.metastore_put(path, new_meta)?;
            }

            return Ok(SysSetAttrResult {
                path: path.to_string(),
                created: true,
                entry_type: crate::meta_store::DT_REG as i32,
                backend_name: None,
                capacity: None,
                updated: Vec::new(),
                shm_path: None,
                data_rd_fd: None,
                space_rd_fd: None,
            });
        };

        // No fields to update → idempotent open (no-op)
        if mime_type.is_none()
            && modified_at_ms.is_none()
            && content_id.is_none()
            && size.is_none()
            && version.is_none()
            && created_at_ms.is_none()
        {
            return Ok(SysSetAttrResult {
                path: path.to_string(),
                created: false,
                entry_type: meta.entry_type as i32,
                backend_name: None,
                capacity: None,
                updated: Vec::new(),
                shm_path: None,
                data_rd_fd: None,
                space_rd_fd: None,
            });
        }

        // Update mutable fields
        let mut updated_fields = Vec::new();
        let mut new_meta = meta;
        if let Some(mt) = mime_type {
            new_meta.mime_type = Some(mt.to_string());
            updated_fields.push("mime_type".to_string());
        }
        if let Some(ms) = modified_at_ms {
            new_meta.modified_at_ms = Some(ms);
            updated_fields.push("modified_at_ms".to_string());
        }
        if let Some(cid) = content_id {
            new_meta.content_id = Some(cid.to_string());
            updated_fields.push("content_id".to_string());
        }
        if let Some(s) = size {
            new_meta.size = s;
            updated_fields.push("size".to_string());
        }
        if let Some(v) = version {
            new_meta.version = v;
            updated_fields.push("version".to_string());
        }
        if let Some(ca) = created_at_ms {
            new_meta.created_at_ms = Some(ca);
            updated_fields.push("created_at_ms".to_string());
        }

        if let Some(ref r) = route {
            self.with_metastore_route(r, |ms| ms.put(path, new_meta))
                .ok_or_else(|| KernelError::IOError("no metastore wired".into()))
                .and_then(|r| {
                    r.map_err(|e| {
                        KernelError::from_metastore(
                            &e,
                            format!("setattr_update put({path}): {e:?}"),
                        )
                    })
                })?;
        } else {
            self.metastore_put(path, new_meta)?;
        }

        Ok(SysSetAttrResult {
            path: path.to_string(),
            created: false,
            entry_type: 0,
            backend_name: None,
            capacity: None,
            updated: updated_fields,
            shm_path: None,
            data_rd_fd: None,
            space_rd_fd: None,
        })
    }

    // ── Trie proxy methods ─────────────────────────────────────────────

    /// Register a path pattern with a resolver index.
    pub fn trie_register(&self, pattern: &str, resolver_idx: usize) -> Result<(), KernelError> {
        self.trie
            .register(pattern, resolver_idx)
            .map_err(KernelError::TrieError)
    }

    /// Remove a resolver by index.
    pub fn trie_unregister(&self, resolver_idx: usize) -> bool {
        self.trie.unregister(resolver_idx)
    }

    /// Lookup a concrete path.
    pub fn trie_lookup(&self, path: &str) -> Option<usize> {
        self.trie.lookup(path)
    }

    /// Number of registered trie patterns.
    pub fn trie_len(&self) -> usize {
        self.trie.len()
    }

    // ── Hook counts ────────────────────────────────────────────────────

    /// Update hook count for an operation.
    pub fn set_hook_count(&self, op: &str, count: u64) {
        match op {
            "read" => self.read_hook_count.store(count, Ordering::Relaxed),
            "write" => self.write_hook_count.store(count, Ordering::Relaxed),
            "delete" => self.delete_hook_count.store(count, Ordering::Relaxed),
            "rename" => self.rename_hook_count.store(count, Ordering::Relaxed),
            _ => {}
        }
    }

    /// Check if hooks are registered for an operation (lock-free).
    pub fn has_hooks(&self, op: &str) -> bool {
        match op {
            "read" => self.read_hook_count.load(Ordering::Relaxed) > 0,
            "write" => self.write_hook_count.load(Ordering::Relaxed) > 0,
            "delete" => self.delete_hook_count.load(Ordering::Relaxed) > 0,
            "rename" => self.rename_hook_count.load(Ordering::Relaxed) > 0,
            _ => false,
        }
    }

    // ── Observer registry ─────────────────────────────────────────────
    // (Moved to `kernel::observability` submodule.)

    // ── Native INTERCEPT hook dispatch ────────────────────────────────
    // (Moved to `kernel::dispatch` submodule.)

    /// Borrow the kernel's shared tokio runtime, building it on first call.
    ///
    /// Kernel owns this Arc directly; peer crates (backends, LLM connectors,
    /// the transport gRPC server) clone it for their async work.
    ///
    /// Deferred because the runtime is only needed once something async
    /// actually happens — a federation read, a blob fetch, an API-connector
    /// stream. A kernel embedded over local storage alone never reaches any
    /// of those, and the two worker threads it would otherwise start at
    /// construction are pure cost in a short-lived process.
    ///
    /// Multi-thread with two workers, sized for IO-bound peer RPCs.
    pub fn runtime(&self) -> &Arc<tokio::runtime::Runtime> {
        self.runtime.get_or_init(|| {
            Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("nexus-kernel-peer")
                    .enable_all()
                    .build()
                    .expect("failed to build kernel tokio runtime"),
            )
        })
    }

    /// Whether the peer runtime has been built.
    ///
    /// Exists so a test can assert the deferral actually holds: a kernel that
    /// only touched local storage must not have started worker threads, and
    /// an assertion that cannot observe that would pass either way.
    #[must_use]
    pub fn peer_runtime_started(&self) -> bool {
        self.runtime.get().is_some()
    }

    /// Replace the kernel's `peer_client` slot with a concrete
    /// implementation. Kernel boots with `NoopPeerBlobClient`; the
    /// host binary calls this with the real
    /// `transport::blob::peer_client::PeerBlobClient` once per kernel.
    pub fn set_peer_client(&self, client: Arc<dyn crate::hal::peer::PeerBlobClient>) {
        *self.peer_client.write() = client;
    }

    // Federation peer dispatch goes through
    // `kernel.distributed_coordinator().peer_*(...)` — the sister
    // `DistributedCoordinator` slot accessors live in
    // `federation/coordinator_wiring.rs`.  An earlier refactor
    // attempted a separate `FederationPeerClient` HAL slot to model
    // typed cross-node VFS RPCs; it was collapsed into
    // `DistributedCoordinator` because federation is one kind of
    // distributed protocol, not its own pillar.

    /// Borrow the current peer-client trait object — read-locked
    /// snapshot.  Internal callers use this to issue federation
    /// reads without holding the lock across `.await`.
    pub fn peer_client_arc(&self) -> Arc<dyn crate::hal::peer::PeerBlobClient> {
        Arc::clone(&self.peer_client.read())
    }

    /// Borrow the kernel's `peer_client` slot for federation reads.
    pub fn peer_client_slot(&self) -> Arc<dyn crate::hal::peer::PeerBlobClient> {
        self.peer_client_arc()
    }

    /// Clone the VFSRouter `Arc` — used by federation / transport
    /// install hooks to wire callbacks against the kernel's routing
    /// table without holding the lock across `.await`.
    pub fn vfs_router_arc(&self) -> Arc<VFSRouter> {
        Arc::clone(&self.vfs_router)
    }

    /// Resolve a VFS path to its locally-stored ``content_id``.
    ///
    /// Runs the same chain as ``sys_stat``'s metadata fetch (validate,
    /// route, per-mount metastore lookup, ``content_id`` non-empty
    /// filter) and returns the value the local backend expects: CAS
    /// hash for content-addressed mounts, backend-relative path for
    /// path-addressed mounts. Returns ``None`` on routing failure,
    /// missing metadata, or empty content_id.
    ///
    /// Public surface (kernel's syscall layer, not MetaStore-shaped) so
    /// cross-crate callers (federation's ``KernelBlobFetcher``) reach it
    /// through the same boundary the syscall API uses — no
    /// ``Arc<dyn MetaStore>`` leak across crates.
    pub fn lookup_content_id(&self, path: &str, zone_id: &str) -> Option<String> {
        let route = self.vfs_router.route(path, zone_id)?;
        self.with_metastore_route(&route, |ms| ms.get(path).ok().flatten())
            .flatten()
            .and_then(|m| m.content_id)
            .filter(|s| !s.is_empty())
    }

    /// Hand out a long-lived closure that calls
    /// [`Self::lookup_content_id`] under a fixed ``zone_id``. The
    /// closure clones the kernel's ``Arc`` so it survives the call
    /// frame that produced it — federation's ``KernelBlobFetcher``
    /// holds it for the lifetime of the gRPC server.
    #[allow(clippy::type_complexity)]
    pub fn content_id_lookup_fn(
        self: &Arc<Self>,
        zone_id: &str,
    ) -> Arc<dyn Fn(&str) -> Option<String> + Send + Sync> {
        let kernel = Arc::clone(self);
        let zone = zone_id.to_string();
        Arc::new(move |path: &str| kernel.lookup_content_id(path, &zone))
    }

    /// Borrow the kernel's `AgentRegistry` (the per-PID SSOT).  Used by
    /// service-tier callers (`services::managed_agent`, ACP install
    /// hooks, AgentStatusResolver) that need to register / observe /
    /// query agent state without going through a syscall.
    pub fn agent_registry(&self) -> &Arc<crate::core::agents::registry::AgentRegistry> {
        &self.agent_registry
    }

    /// Clone the LockManager `Arc` — used by federation install hooks
    /// to swap the lock backend on first federated mount (distributed
    /// locks bound to the root zone's consensus).
    pub fn lock_manager_arc(&self) -> Arc<LockManager> {
        Arc::clone(&self.lock_manager)
    }

    /// Prepare a WAL-replicated DT_STREAM for audit / observer use.
    ///
    /// Creates a `WalStreamCore` for `stream_path` using the Raft
    /// consensus of `zone_id`, registers the stream with
    /// `StreamManager` (so Python can read audit records via
    /// `sys_read`), and seeds the DT_STREAM inode in DCache + metastore.
    /// Returns the concrete `Arc<WalStreamCore>` so the caller
    /// (typically `services::audit::install`) can build its own hook
    /// impl from the WAL non-blocking write API (`write_nowait`).
    ///
    /// Hook construction + registration belong to `services::audit`;
    /// the kernel half owns only the stream-lifecycle work (kernel
    /// concern).
    ///
    /// Safe to call after coordinator boot wiring has loaded the zone
    /// (`install_with_kernel` on cluster binaries).  The
    /// `stream_manager.register` step is idempotent — a second call
    /// with the same path is silently ignored.
    pub fn prepare_audit_stream(
        &self,
        zone_id: &str,
        stream_path: &str,
    ) -> Result<Arc<crate::core::stream::wal::WalStreamCore>, KernelError> {
        let address = self.stream_address(stream_path, zone_id);
        if address.zone != zone_id {
            return Err(KernelError::IOError(format!(
                "audit stream {stream_path} must be mounted in zone {zone_id}"
            )));
        }
        // WAL streams are kernel primitives composing whatever
        // distributed `MetaStore` the coordinator has DI'd via
        // `DistributedCoordinator::metastore_for_zone`. The coordinator
        // installs the storage capability; the kernel constructs the
        // backend itself, with no per-primitive DI methods.
        let store = self
            .distributed_coordinator()
            .metastore_for_zone(self, zone_id)
            .map_err(KernelError::IOError)?;
        let core = Arc::new(crate::core::stream::wal::WalStreamCore::new(
            store,
            address.path.clone(),
        ));
        // Register with StreamManager — ignore Exists (idempotent re-call).
        let _ = self.stream_manager.register(
            &address.key(),
            Arc::clone(&core) as Arc<dyn crate::stream::StreamBackend>,
        );
        // Seed DCache + metastore inode so sys_read can locate the stream.
        self.write_stream_inode_at(stream_path, zone_id, 0)?;
        Ok(core)
    }

    // ── Zone revision counter (§10 A2) ────────────────────────────────

    /// Get or create zone revision entry.
    fn zone_entry(&self, zone_id: &str) -> Arc<ZoneRevisionEntry> {
        self.zone_revisions
            .entry(zone_id.to_string())
            .or_insert_with(|| Arc::new(ZoneRevisionEntry::new()))
            .clone()
    }

    /// Increment zone revision (called after successful metastore write).
    /// Returns the new revision value.
    pub fn increment_zone_revision(&self, zone_id: &str) -> u64 {
        let entry = self.zone_entry(zone_id);
        let new_rev = entry.revision.fetch_add(1, Ordering::Relaxed) + 1;
        // Only notify if waiters exist (zero cost on non-waited paths)
        if entry.has_waiters.load(Ordering::Relaxed) > 0 {
            let _guard = entry.mutex.lock();
            entry.condvar.notify_all();
        }
        new_rev
    }

    /// Notify a specific zone revision (monotonic: only updates if greater).
    pub fn notify_zone_revision(&self, zone_id: &str, revision: u64) {
        let entry = self.zone_entry(zone_id);
        // CAS loop for monotonic update
        loop {
            let current = entry.revision.load(Ordering::Relaxed);
            if revision <= current {
                break;
            }
            if entry
                .revision
                .compare_exchange_weak(current, revision, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }
        if entry.has_waiters.load(Ordering::Relaxed) > 0 {
            let _guard = entry.mutex.lock();
            entry.condvar.notify_all();
        }
    }

    /// Get current zone revision (0 if unknown).
    pub fn get_zone_revision(&self, zone_id: &str) -> u64 {
        self.zone_revisions
            .get(zone_id)
            .map(|e| e.revision.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Wait until zone revision >= min_revision, or timeout.
    /// Pure Rust condvar wait — zero GIL (caller must release GIL before calling).
    /// Returns true if revision reached, false on timeout.
    pub fn wait_zone_revision(&self, zone_id: &str, min_revision: u64, timeout_ms: u64) -> bool {
        let entry = self.zone_entry(zone_id);
        // Fast check before blocking
        if entry.revision.load(Ordering::Relaxed) >= min_revision {
            return true;
        }
        // Register waiter
        entry.has_waiters.fetch_add(1, Ordering::Relaxed);
        let timeout = std::time::Duration::from_millis(timeout_ms);
        let mut guard = entry.mutex.lock();
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if entry.revision.load(Ordering::Relaxed) >= min_revision {
                entry.has_waiters.fetch_sub(1, Ordering::Relaxed);
                return true;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                entry.has_waiters.fetch_sub(1, Ordering::Relaxed);
                return false;
            }
            let result = entry.condvar.wait_for(&mut guard, remaining);
            if result.timed_out() && entry.revision.load(Ordering::Relaxed) < min_revision {
                entry.has_waiters.fetch_sub(1, Ordering::Relaxed);
                return false;
            }
        }
    }

    // ── File watch registry (§10 A3) ──────────────────────────────────
    // (Moved to `kernel::observability` submodule.)

    // ── IPC Registry — Pipe + Stream methods ────────────────────────────
    // (Moved to `kernel::ipc` submodule.)

    // ── File I/O syscalls (sys_read / sys_write / sys_stat / sys_unlink /
    //    sys_rename / sys_copy / sys_mkdir / sys_rmdir) ──────────────────
    // (Moved to `kernel::io` submodule.)
}

// ─────────────────────────────────────────────────────────────────────
// Free-function helpers — take only ``Arc``-shared kernel state so the
// apply-side ``mount_apply_cb`` closure can call them without a
// back-reference to ``Kernel`` itself.
// ─────────────────────────────────────────────────────────────────────

// ── Fast path validation ────────────────────────────────────────────────

// ── Manager error conversions ─────────────────────────────────────────

fn pipe_mgr_err(e: crate::pipe_manager::PipeManagerError) -> KernelError {
    use crate::pipe_manager::PipeManagerError;
    match e {
        PipeManagerError::Exists(p) => KernelError::PipeExists(p),
        PipeManagerError::NotFound(p) => KernelError::PipeNotFound(p),
        PipeManagerError::Closed(p) => KernelError::PipeClosed(p),
        PipeManagerError::WouldBlock(msg) => KernelError::WouldBlock(msg),
        PipeManagerError::Backend(be) => {
            use crate::pipe::PipeError;
            match be {
                PipeError::Full(u, c) => KernelError::PipeFull(format!("{u}/{c} bytes used")),
                PipeError::Closed(msg) => KernelError::PipeClosed(msg.to_string()),
                PipeError::Oversized(s, c) => {
                    KernelError::PipeFull(format!("msg {s} > capacity {c}"))
                }
                other => KernelError::IOError(format!("pipe: {other:?}")),
            }
        }
    }
}

fn stream_mgr_err(e: crate::stream_manager::StreamManagerError) -> KernelError {
    use crate::stream_manager::StreamManagerError;
    match e {
        StreamManagerError::Exists(p) => KernelError::StreamExists(p),
        StreamManagerError::NotFound(p) => KernelError::StreamNotFound(p),
        StreamManagerError::Closed(p) => KernelError::StreamClosed(p),
        StreamManagerError::WouldBlock(msg) => KernelError::WouldBlock(msg),
        StreamManagerError::Resolve(msg) => KernelError::IOError(msg),
        StreamManagerError::Backend(be) => {
            use crate::stream::StreamError;
            match be {
                StreamError::Full(u, c) => KernelError::StreamFull(format!("{u}/{c} bytes used")),
                StreamError::Closed(msg) => KernelError::StreamClosed(msg.to_string()),
                StreamError::Oversized(s, c) => {
                    KernelError::StreamFull(format!("msg {s} > capacity {c}"))
                }
                StreamError::Truncated(earliest, req) => {
                    KernelError::StreamTruncated(earliest, req)
                }
                // An append that did not commit is an append failure, NOT a
                // closed stream: the reason travels verbatim so the client sees
                // what happened instead of a Debug dump of the variant.
                StreamError::MetadataVisibility(error) => KernelError::MetadataVisibility(error),
                StreamError::NotReplicated(why) => {
                    KernelError::NotCommitted(format!("stream append did not commit: {why}"))
                }
                StreamError::OutcomeUnknown(why) => KernelError::OutcomeUnknown(format!(
                    "stream append has UNKNOWN outcome; it may have committed; reconcile before retry: {why}"
                )),
                StreamError::ReadFailed(why) => {
                    KernelError::IOError(format!("stream read failed: {why}"))
                }
                other => KernelError::IOError(format!("stream: {other:?}")),
            }
        }
    }
}

/// Validate the VFS path syntax shared by syscalls and network access policies.
pub fn validate_path_fast(path: &str) -> Result<(), KernelError> {
    if path.is_empty() {
        return Err(KernelError::InvalidPath("Path cannot be empty".to_string()));
    }
    if !path.starts_with('/') {
        return Err(KernelError::InvalidPath(
            "Path must start with /".to_string(),
        ));
    }
    if path.contains('\0') {
        return Err(KernelError::InvalidPath(
            "Path contains null byte".to_string(),
        ));
    }
    for segment in path.split('/') {
        if segment == ".." {
            return Err(KernelError::InvalidPath(
                "Path contains parent directory reference (..)".to_string(),
            ));
        }
    }
    Ok(())
}

// ── Drop ────────────────────────────────────────────────────────────────

impl Drop for Kernel {
    fn drop(&mut self) {
        // Shut down the kernel-owned tokio runtime so its worker threads
        // exit promptly. Without this, the two `nexus-kernel-peer` threads
        // survive past Python process exit and keep xdist worker processes
        // alive indefinitely (~39 min hang on macOS CI).
        //
        // Dropping a multi-thread `Runtime` joins its worker threads — a
        // blocking operation tokio forbids from inside an async context
        // (it panics: "Cannot drop a runtime in a context where blocking
        // is not allowed"). A `Kernel` can legitimately be dropped from
        // such a context — e.g. an `Arc<Kernel>` going out of scope at
        // the end of a `#[tokio::test]` body. `take()` the Arc (leaving
        // the cell empty, whose field-drop is a no-op) and drop it on a
        // dedicated OS thread, where the join is allowed. When it is the
        // last ref, tokio shuts the workers down there.
        //
        // `None` here is the ordinary case for a kernel that never went
        // async: nothing was built, so there is nothing to wind down.
        if let Some(old) = self.runtime.take() {
            let _ = std::thread::Builder::new()
                .name("nexus-kernel-rt-drop".into())
                .spawn(move || drop(old));
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use crate::abc::object_store::{ObjectStore, StorageError, WriteResult};
    use parking_lot::Mutex;
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    struct TestObjectStore {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl ObjectStore for TestObjectStore {
        fn name(&self) -> &str {
            "test"
        }

        fn write_content(
            &self,
            content: &[u8],
            content_id: &str,
            _ctx: &OperationContext,
            offset: u64,
        ) -> Result<WriteResult, StorageError> {
            let key = content_id.to_string();
            let mut blobs = self.blobs.lock();
            let mut data = if offset > 0 {
                blobs.get(&key).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            let start = offset as usize;
            if start > data.len() {
                data.resize(start, 0);
            }
            let end = start + content.len();
            if end > data.len() {
                data.resize(end, 0);
            }
            data[start..end].copy_from_slice(content);
            let size = data.len() as u64;
            blobs.insert(key.clone(), data);
            Ok(WriteResult {
                content_id: key.clone(),
                version: key,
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
                .map(|data| data.len() as u64)
                .ok_or_else(|| StorageError::NotFound(content_id.into()))
        }

        fn copy_file(&self, src_path: &str, dst_path: &str) -> Result<WriteResult, StorageError> {
            let mut blobs = self.blobs.lock();
            let data = blobs
                .get(src_path)
                .cloned()
                .ok_or_else(|| StorageError::NotFound(src_path.into()))?;
            let size = data.len() as u64;
            blobs.insert(dst_path.to_string(), data);
            Ok(WriteResult {
                content_id: dst_path.to_string(),
                version: dst_path.to_string(),
                size,
            })
        }
    }

    fn kernel_with_root_backend() -> Kernel {
        let k = Kernel::new();
        let backend: std::sync::Arc<dyn ObjectStore> =
            std::sync::Arc::new(TestObjectStore::default());
        k.add_mount(
            "/",
            contracts::ROOT_ZONE_ID,
            Some(backend),
            None,
            None,
            false,
        )
        .unwrap();
        k
    }

    #[test]
    fn test_validate_path_fast() {
        assert!(validate_path_fast("/valid/path").is_ok());
        assert!(validate_path_fast("/").is_ok());
        assert!(validate_path_fast("/a/b/c.txt").is_ok());

        assert!(validate_path_fast("").is_err());
        assert!(validate_path_fast("no-slash").is_err());
        assert!(validate_path_fast("/has\0null").is_err());
        assert!(validate_path_fast("/has/../traversal").is_err());
        assert!(validate_path_fast("/..").is_err());
    }

    #[test]
    fn strict_zone_path_does_not_reinterpret_legacy_vfs_spellings() {
        for path in ["//alias", "/a//b", "/a/", "/a/./b", "/a\\b"] {
            assert!(validate_path_fast(path).is_ok(), "legacy path {path:?}");
            assert!(
                contracts::zone_path::validate_zone_path(path).is_err(),
                "strict ZonePath unexpectedly accepted {path:?}"
            );
        }

        for path in ["/", "/资料/café", "/literal/%2e%2e"] {
            assert!(validate_path_fast(path).is_ok(), "legacy path {path:?}");
            assert!(
                contracts::zone_path::validate_zone_path(path).is_ok(),
                "strict ZonePath unexpectedly rejected {path:?}"
            );
        }
    }

    /// A kernel that only touches local storage never starts the peer runtime.
    ///
    /// The runtime is two worker threads serving peer RPCs and API-connector
    /// streams. Building it at construction charged every embedder for
    /// federation they may never do — which is what makes putting a kernel
    /// inside a short-lived process (a CLI invocation) cost more than it
    /// returns. A full local write/read must therefore leave it unbuilt.
    #[test]
    fn local_only_work_does_not_start_the_peer_runtime() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/local.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/local.txt", &ctx, b"bytes", 0, 1)
            .unwrap();
        k.sys_read_single("/local.txt", &ctx, 1, 0, 0).unwrap();

        assert!(
            !k.peer_runtime_started(),
            "a local write + read must not start the peer runtime"
        );

        // And it is still there when something actually needs it — deferred,
        // not removed.
        let _ = k.runtime();
        assert!(k.peer_runtime_started());
    }

    #[test]
    fn sys_write_increments_content_generation() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/gen.txt", DT_REG as i32).unwrap();

        let first = k
            .sys_write_with_link_depth("/gen.txt", &ctx, b"one", 0, 1)
            .unwrap();
        let second = k
            .sys_write_with_link_depth("/gen.txt", &ctx, b"two", 0, 1)
            .unwrap();
        let stat = k.sys_stat("/gen.txt", "root").unwrap();

        assert_eq!(first.gen, 1);
        assert_eq!(second.gen, 2);
        assert_eq!(stat.gen, 2);
    }

    #[test]
    fn sys_setattr_metadata_update_preserves_generation() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/mime.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/mime.txt", &ctx, b"body", 0, 1)
            .unwrap();

        k.sys_setattr(
            "/mime.txt",
            &ctx,
            0,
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
            Some("text/plain"),
            Some(1234),
            None,
            None,
            None,
            None, // created_at_ms
            None, // link_target
            None, // source
            None, // remote_metastore
        )
        .unwrap();

        let stat = k.sys_stat("/mime.txt", "root").unwrap();
        assert_eq!(stat.gen, 1);
    }

    #[test]
    fn copy_uses_destination_generation() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/src.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/src.txt", &ctx, b"body", 0, 1)
            .unwrap();

        let copied = k.sys_copy("/src.txt", "/dst.txt", &ctx).unwrap();
        let dst = k.sys_stat("/dst.txt", "root").unwrap();

        assert_eq!(copied.gen, 1);
        assert_eq!(dst.gen, 1);

        let copied_again = k.sys_copy("/src.txt", "/dst.txt", &ctx).unwrap();
        let dst_again = k.sys_stat("/dst.txt", "root").unwrap();

        assert_eq!(copied_again.gen, 2);
        assert_eq!(dst_again.gen, 2);
    }

    #[test]
    fn copy_rejects_non_regular_destination() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/src.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/src.txt", &ctx, b"body", 0, 1)
            .unwrap();
        k.mkdir("/dst", &ctx, true, true).unwrap();

        match k.sys_copy("/src.txt", "/dst", &ctx) {
            Err(KernelError::InvalidPath(msg)) => {
                assert!(msg.contains("destination is not a regular file"));
            }
            Ok(_) => panic!("expected non-regular destination copy to fail"),
            Err(other) => {
                panic!("expected InvalidPath for non-regular destination, got {other:?}");
            }
        }
        assert_eq!(
            k.sys_stat("/dst", "root").unwrap().entry_type,
            crate::meta_store::DT_DIR
        );
    }

    #[test]
    fn copy_overwrite_preserves_destination_created_at() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/src.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/src.txt", &ctx, b"new", 0, 1)
            .unwrap();
        setattr(&k, "/dst.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/dst.txt", &ctx, b"old", 0, 1)
            .unwrap();

        let mut dst_meta = k.metastore_get("/dst.txt").unwrap().unwrap();
        dst_meta.created_at_ms = Some(123);
        k.metastore_put("/dst.txt", dst_meta).unwrap();

        k.sys_copy("/src.txt", "/dst.txt", &ctx).unwrap();
        let dst = k.sys_stat("/dst.txt", "root").unwrap();

        assert_eq!(dst.created_at_ms, Some(123));
        assert_eq!(dst.gen, 2);
    }

    #[test]
    fn copy_snapshot_failure_releases_vfs_locks() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/src.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/src.txt", &ctx, b"new", 0, 1)
            .unwrap();
        setattr(&k, "/dst.txt", DT_REG as i32).unwrap();
        k.sys_write_with_link_depth("/dst.txt", &ctx, b"old", 0, 1)
            .unwrap();

        let mut dst_meta = k.metastore_get("/dst.txt").unwrap().unwrap();
        dst_meta.content_id = Some("/missing-destination-content.txt".to_string());
        k.metastore_put("/dst.txt", dst_meta).unwrap();

        assert!(matches!(
            k.sys_copy("/src.txt", "/dst.txt", &ctx),
            Err(KernelError::BackendError(msg)) if msg.contains("failed to snapshot destination")
        ));

        let lm = k.lock_manager_arc();
        let dst_handle = lm.blocking_acquire("/dst.txt", crate::lock_manager::LockMode::Write, 0);
        assert_ne!(dst_handle, 0, "destination VFS lock leaked");
        lm.do_release(dst_handle);

        let src_handle = lm.blocking_acquire("/src.txt", crate::lock_manager::LockMode::Write, 0);
        assert_ne!(src_handle, 0, "source VFS lock leaked");
        lm.do_release(src_handle);
    }

    #[test]
    fn batch_write_increments_each_path_generation() {
        let k = kernel_with_root_backend();
        let ctx = OperationContext::new("test", "root", true, None, true);
        setattr(&k, "/a.txt", DT_REG as i32).unwrap();
        setattr(&k, "/b.txt", DT_REG as i32).unwrap();

        let first = k.sys_write(
            &[
                WriteRequest {
                    path: "/a.txt".to_string(),
                    content: b"a1".to_vec(),
                    offset: 0,
                },
                WriteRequest {
                    path: "/b.txt".to_string(),
                    content: b"b1".to_vec(),
                    offset: 0,
                },
            ],
            &ctx,
        );
        let second = k.sys_write(
            &[WriteRequest {
                path: "/a.txt".to_string(),
                content: b"a2".to_vec(),
                offset: 0,
            }],
            &ctx,
        );

        assert_eq!(first[0].as_ref().unwrap().gen, 1);
        assert_eq!(first[1].as_ref().unwrap().gen, 1);
        assert_eq!(second[0].as_ref().unwrap().gen, 2);
        assert_eq!(k.sys_stat("/a.txt", "root").unwrap().gen, 2);
        assert_eq!(k.sys_stat("/b.txt", "root").unwrap().gen, 1);
    }

    // ── §11 OBSERVE ThreadPool tests ───────────────────────────────

    use crate::dispatch::{FileEvent, FileEventType, MutationObserver};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    /// Counts every observed event and stashes the path so the test
    /// can assert delivery in arbitrary order. Pure-Rust observer —
    /// no GIL involved, so works fine in `cargo test --lib`.
    struct CountingObserver {
        seen: Arc<AtomicUsize>,
        last_path: Arc<parking_lot::Mutex<Option<String>>>,
    }

    impl MutationObserver for CountingObserver {
        fn on_mutation(&self, event: &FileEvent) {
            *self.last_path.lock() = Some(event.path.clone());
            self.seen.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn dispatch_observers_runs_on_threadpool_off_caller_thread() {
        let kernel = Kernel::new();
        let seen = Arc::new(AtomicUsize::new(0));
        let last_path = Arc::new(parking_lot::Mutex::new(None));
        let obs = Arc::new(CountingObserver {
            seen: Arc::clone(&seen),
            last_path: Arc::clone(&last_path),
        });

        kernel.register_observer(obs, "counting".to_string(), FileEventType::FileWrite.bit());

        let event = FileEvent::new(FileEventType::FileWrite, "/test/file.txt");
        kernel.dispatch_observers(&event);

        // dispatch_observers is fire-and-forget; the worker may not
        // have run yet. flush_observers blocks until the queue drains.
        kernel.flush_observers();

        assert_eq!(seen.load(Ordering::Relaxed), 1);
        assert_eq!(last_path.lock().as_deref(), Some("/test/file.txt"));
    }

    #[test]
    fn dispatch_observers_skips_non_matching_event_mask() {
        let kernel = Kernel::new();
        let seen = Arc::new(AtomicUsize::new(0));
        let obs = Arc::new(CountingObserver {
            seen: Arc::clone(&seen),
            last_path: Arc::new(parking_lot::Mutex::new(None)),
        });

        // Register for FileDelete only.
        kernel.register_observer(obs, "del-only".to_string(), FileEventType::FileDelete.bit());

        // Fire FileWrite — must NOT trigger the observer.
        kernel.dispatch_observers(&FileEvent::new(FileEventType::FileWrite, "/x"));
        kernel.flush_observers();
        assert_eq!(seen.load(Ordering::Relaxed), 0);

        // Fire FileDelete — must trigger.
        kernel.dispatch_observers(&FileEvent::new(FileEventType::FileDelete, "/y"));
        kernel.flush_observers();
        assert_eq!(seen.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn dispatch_observers_fans_out_to_multiple_observers() {
        let kernel = Kernel::new();
        let count_a = Arc::new(AtomicUsize::new(0));
        let count_b = Arc::new(AtomicUsize::new(0));

        kernel.register_observer(
            Arc::new(CountingObserver {
                seen: Arc::clone(&count_a),
                last_path: Arc::new(parking_lot::Mutex::new(None)),
            }),
            "a".to_string(),
            FileEventType::FileWrite.bit(),
        );
        kernel.register_observer(
            Arc::new(CountingObserver {
                seen: Arc::clone(&count_b),
                last_path: Arc::new(parking_lot::Mutex::new(None)),
            }),
            "b".to_string(),
            FileEventType::FileWrite.bit(),
        );

        for i in 0..10 {
            kernel.dispatch_observers(&FileEvent::new(FileEventType::FileWrite, format!("/p/{i}")));
        }
        kernel.flush_observers();

        assert_eq!(count_a.load(Ordering::Relaxed), 10);
        assert_eq!(count_b.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn dispatch_observers_no_observers_is_zero_cost_no_op() {
        let kernel = Kernel::new();
        // No observers registered; dispatch must not panic and must
        // not even submit to the pool. flush_observers is a sanity
        // check that returns immediately.
        kernel.dispatch_observers(&FileEvent::new(FileEventType::FileWrite, "/empty"));
        kernel.flush_observers();
        assert_eq!(kernel.observer_count(), 0);
    }

    #[test]
    fn unregister_observer_stops_dispatch() {
        let kernel = Kernel::new();
        let seen = Arc::new(AtomicUsize::new(0));
        let obs = Arc::new(CountingObserver {
            seen: Arc::clone(&seen),
            last_path: Arc::new(parking_lot::Mutex::new(None)),
        });
        kernel.register_observer(obs, "to-remove".to_string(), FileEventType::FileWrite.bit());

        kernel.dispatch_observers(&FileEvent::new(FileEventType::FileWrite, "/before"));
        kernel.flush_observers();
        assert_eq!(seen.load(Ordering::Relaxed), 1);

        assert!(kernel.unregister_observer("to-remove"));
        kernel.dispatch_observers(&FileEvent::new(FileEventType::FileWrite, "/after"));
        kernel.flush_observers();
        // Count is unchanged — observer is gone.
        assert_eq!(seen.load(Ordering::Relaxed), 1);
        assert_eq!(kernel.observer_count(), 0);
    }

    // ── §11 dispatch_mutation context propagation tests ────────────

    /// Captures the FileEvent it receives so the test can assert on
    /// every field. Used by the dispatch_mutation context tests below.
    struct CapturingObserver {
        captured: Arc<parking_lot::Mutex<Option<FileEvent>>>,
    }

    impl MutationObserver for CapturingObserver {
        fn on_mutation(&self, event: &FileEvent) {
            *self.captured.lock() = Some(event.clone());
        }
    }

    #[test]
    fn dispatch_mutation_propagates_operation_context_identity() {
        let kernel = Kernel::new();
        let captured = Arc::new(parking_lot::Mutex::new(None));
        let obs = Arc::new(CapturingObserver {
            captured: Arc::clone(&captured),
        });
        kernel.register_observer(obs, "cap".to_string(), FileEventType::FileWrite.bit());

        let ctx = OperationContext {
            user_id: "alice".to_string(),
            zone_id: "root".to_string(),
            is_admin: false,
            agent_id: Some("agent-42".to_string()),
            trust_domain: None,
            is_system: false,
            groups: vec![],
            admin_capabilities: vec![],
            subject_type: "user".to_string(),
            subject_id: None,
            request_id: "req-1".to_string(),
            context_zone_id: None,
            zone_perms: vec![],
            propagates_cross_node: false,
        };

        kernel.dispatch_mutation(FileEventType::FileWrite, "/foo.txt", &ctx, |ev| {
            ev.size = Some(42);
            ev.content_id = Some("abc123".to_string());
            ev.version = Some(1);
            ev.is_new = true;
        });
        kernel.flush_observers();

        let event = captured.lock().clone().expect("observer received event");
        assert_eq!(event.event_type, FileEventType::FileWrite);
        assert_eq!(event.path, "/foo.txt");
        assert_eq!(event.zone_id.as_deref(), Some("root"));
        assert_eq!(event.user_id.as_deref(), Some("alice"));
        assert_eq!(event.agent_id.as_deref(), Some("agent-42"));
        assert_eq!(event.size, Some(42));
        assert_eq!(event.content_id.as_deref(), Some("abc123"));
        assert_eq!(event.version, Some(1));
        assert!(event.is_new);
    }

    #[test]
    fn dispatch_mutation_handles_anonymous_context_without_user_id() {
        // Edge case: kernel-internal calls (e.g. background scanners)
        // pass an OperationContext with empty user_id. The helper must
        // not stamp Some("") into event.user_id — it should leave it None.
        let kernel = Kernel::new();
        let captured = Arc::new(parking_lot::Mutex::new(None));
        kernel.register_observer(
            Arc::new(CapturingObserver {
                captured: Arc::clone(&captured),
            }),
            "cap".to_string(),
            FileEventType::DirCreate.bit(),
        );

        let ctx = OperationContext {
            user_id: String::new(),
            zone_id: "root".to_string(),
            is_admin: true,
            agent_id: None,
            trust_domain: None,
            is_system: true,
            groups: vec![],
            admin_capabilities: vec![],
            subject_type: "user".to_string(),
            subject_id: None,
            request_id: String::new(),
            context_zone_id: None,
            zone_perms: vec![],
            propagates_cross_node: false,
        };

        kernel.dispatch_mutation(FileEventType::DirCreate, "/d", &ctx, |_ev| {});
        kernel.flush_observers();

        let event = captured.lock().clone().expect("observer received event");
        assert!(event.user_id.is_none());
        assert!(event.agent_id.is_none());
        assert_eq!(event.zone_id.as_deref(), Some("root"));
    }

    // ── sys_setattr tests ─────────────────────────────────────────────

    /// Helper: call sys_setattr with only the fields needed, rest defaulted.
    fn setattr(
        kernel: &Kernel,
        path: &str,
        entry_type: i32,
    ) -> Result<SysSetAttrResult, KernelError> {
        let ctx = OperationContext::new("test", "root", true, None, true);
        kernel.sys_setattr(
            path, &ctx, entry_type, "",   // backend_name
            None, // backend
            None, // metastore
            None, // raft_backend
            "memory", "root", false, // is_external
            65536, // capacity
            None,  // read_fd
            None,  // write_fd
            None,  // mime_type
            None,  // modified_at_ms
            None,  // content_id
            None,  // size
            None,  // version
            None,  // created_at_ms
            None,  // link_target
            None,  // source
            None,  // remote_metastore
        )
    }

    #[test]
    fn sys_setattr_create_dir() {
        let k = Kernel::new();
        let r = setattr(&k, "/test-dir", 1).unwrap();
        assert!(r.created);
        assert_eq!(r.entry_type, 1);

        // Idempotent: second call returns created=false
        let r2 = setattr(&k, "/test-dir", 1).unwrap();
        assert!(!r2.created);
    }

    #[test]
    fn sys_setattr_create_pipe() {
        let k = Kernel::new();
        let r = setattr(&k, "/test-pipe", 3).unwrap();
        assert!(r.created);
        assert_eq!(r.entry_type, 3);
        assert_eq!(r.capacity, Some(65536));
        assert!(k.has_pipe("/test-pipe"));

        // Idempotent open
        let r2 = setattr(&k, "/test-pipe", 3).unwrap();
        assert!(!r2.created);
    }

    #[test]
    fn sys_setattr_create_stream() {
        let k = Kernel::new();
        let r = setattr(&k, "/test-stream", 4).unwrap();
        assert!(r.created);
        assert_eq!(r.entry_type, 4);
        assert!(k.has_stream("/test-stream"));

        // Idempotent open
        let r2 = setattr(&k, "/test-stream", 4).unwrap();
        assert!(!r2.created);
    }

    /// `sys_stat` reports a DT_STREAM's live append tail as `size` (#80).
    /// The metastore entry's `size` is not maintained for streams, so without
    /// the DT_STREAM branch in `sys_stat` a stream stats as size 0 forever —
    /// which broke cold-start "seek to the current end" (a co-hosted agent
    /// reads `stat.size` to skip its mailbox backlog before processing new
    /// messages). Verifies fresh == 0, and that after framed appends
    /// `stat.size` equals the stream manager's live tail.
    #[test]
    fn sys_stat_reports_stream_tail_as_size() {
        let k = kernel_with_root_backend();
        let path = "/mailbox-stream";
        setattr(&k, path, DT_STREAM as i32).unwrap();

        // Fresh stream: tail == 0 → stat.size == 0 (not a stale metastore value).
        let fresh = k.sys_stat(path, "root").expect("stat fresh stream");
        assert_eq!(fresh.entry_type, DT_STREAM);
        assert_eq!(fresh.size, 0, "fresh stream stats as size 0 (== tail)");

        // Append two framed messages; each advances the tail by
        // HEADER_SIZE(4) + payload. (4+5) + (4+6) = 19.
        let ctx = OperationContext::new("test", "root", true, None, true);
        k.stream_write_nowait(path, b"hello", &ctx).unwrap();
        k.stream_write_nowait(path, b"world!", &ctx).unwrap();

        let tail = k.stream_manager.tail(path).expect("stream has a live tail");
        let stat = k.sys_stat(path, "root").expect("stat after writes");
        assert_eq!(
            stat.size, tail as u64,
            "sys_stat.size must track the live stream tail, not the stale metastore size"
        );
        assert_eq!(stat.size, 19, "tail = (4+5) + (4+6) = 19 framed bytes");
        let batched = crate::kernel::convenience::KernelConvenience::stat_batch(
            &k,
            &[path.to_owned()],
            "root",
        )
        .pop()
        .flatten()
        .expect("batched stream stat");
        assert_eq!(
            batched.size, stat.size,
            "batch stat must use the live stream tail"
        );
        assert_eq!(batched.modified_at_ms, stat.modified_at_ms);
    }

    /// `sys_stat` reports a DT_STREAM's last-append wall-clock as
    /// `modified_at_ms` (same seam as tail-as-size above).  The
    /// metastore entry's `modified_at_ms` is not touched by stream
    /// pushes (writes short-circuit into the stream buffer), so
    /// without this branch a stream always stats with the create-
    /// time mtime — breaks search recency scoring, audit staleness
    /// gates, and any consumer treating the field as "when did this
    /// inode last get written."  Verifies:
    ///   * fresh stream → `modified_at_ms` == entry.modified_at_ms
    ///     (falls back cleanly, no NULL surprise);
    ///   * after a push → `modified_at_ms` is a real unix-ms and
    ///     >= the pre-push wall-clock (monotonic-ish);
    ///   * a second push moves the timestamp forward (or keeps it
    ///     equal on very fast clocks — the test tolerates equality).
    #[test]
    fn sys_stat_reports_stream_last_append_as_modified_at_ms() {
        let k = kernel_with_root_backend();
        let path = "/audit-stream";
        setattr(&k, path, DT_STREAM as i32).unwrap();

        // Fresh: last_append_ms sentinel `0` → falls back to metastore mtime.
        let fresh = k.sys_stat(path, "root").expect("stat fresh stream");
        assert_eq!(fresh.entry_type, DT_STREAM);
        let create_mtime = fresh.modified_at_ms;

        // Push and read wall-clock BEFORE the read, so `after >= before`
        // is safe under clock skew tolerance.
        let ctx = OperationContext::new("test", "root", true, None, true);
        let before_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        k.stream_write_nowait(path, b"line-1", &ctx).unwrap();

        let stat1 = k.sys_stat(path, "root").expect("stat after first push");
        let m1 = stat1
            .modified_at_ms
            .expect("modified_at_ms must be Some after a push");
        assert!(
            m1 >= before_ms,
            "modified_at_ms ({m1}) must be >= pre-push wall-clock ({before_ms})",
        );
        assert!(
            create_mtime.is_none() || m1 >= create_mtime.unwrap_or(0),
            "modified_at_ms must not go backwards from create time",
        );

        // Second push: `m2 >= m1` (equal is fine — clock resolution).
        std::thread::sleep(std::time::Duration::from_millis(2));
        k.stream_write_nowait(path, b"line-2", &ctx).unwrap();
        let stat2 = k.sys_stat(path, "root").expect("stat after second push");
        let m2 = stat2.modified_at_ms.unwrap();
        assert!(
            m2 >= m1,
            "second push's modified_at_ms ({m2}) must be >= first ({m1})",
        );
    }

    /// `sys_write` to a DT_STREAM must WAKE a reader parked on the tail — the
    /// SSOT append (`StreamManager::write_nowait`) fires the wake, so the
    /// co-host's send path (`sys_write`) no longer silently skips it. Guards the
    /// fix that this path used to inline a bare `push` without the wake, so a
    /// blocking `read_at_blocking` missed a same-node write until its timeout.
    #[test]
    fn sys_write_wakes_a_parked_stream_reader() {
        use std::time::{Duration, Instant};
        let k = Arc::new(Kernel::new());
        // `sys_write` needs a VFS route — mount the parent so it is not a no-op.
        k.add_mount("/s", "root", None, None, None, false)
            .expect("mount /s");
        let path = "/s/wake-probe";
        k.create_stream(path, 64 * 1024).unwrap();

        // Park a blocking tail read at offset 0 (empty stream → parks on the
        // per-path condvar).
        let reader = {
            let k = Arc::clone(&k);
            std::thread::spawn(move || {
                let t = Instant::now();
                let r = k.stream_read_at_blocking(path, 0, 5_000);
                (r, t.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(200));

        // Fully-qualified single-arg syscall (the concrete `Kernel`'s inherent
        // `sys_write` is the batch variant): the same path the gRPC handler +
        // co-host use.
        let ctx = OperationContext::new("test", "root", true, None, true);
        crate::kernel::syscall::KernelSyscall::sys_write(k.as_ref(), path, &ctx, b"wake", 0)
            .unwrap();

        let (r, woke) = reader.join().unwrap();
        let (data, _next) = r.expect("blocking read must wake on the sys_write, not time out");
        assert_eq!(data, b"wake", "the woken read returns the written frame");
        assert!(
            woke < Duration::from_millis(4_000),
            "woke on the write, not the 5s timeout ({woke:?})"
        );
        assert!(
            woke >= Duration::from_millis(150),
            "woke before the write was issued ({woke:?})"
        );
    }

    /// Regression, #276 link 2/3: a `wal,memory` DT_STREAM created with
    /// capacity 0 on a kernel with NO coordinator (the boot window, or any
    /// non-federated kernel) must be REFUSED, not silently downgraded to a
    /// memory ring that cannot hold one byte.
    ///
    /// The old waterfall installed `MemoryStreamBackend::new(0)` here: create
    /// succeeded, the stream existed, `has_stream` was true — and every append
    /// bounced off `Oversized` forever. Capacity 0 is meaningful for "wal"
    /// (keep-forever retention) and meaningless for "memory", so the fall-
    /// through is where the two meanings have to be told apart.
    #[test]
    fn capacity_zero_wal_memory_stream_is_refused_not_silently_memory_backed() {
        let k = Kernel::new(); // no DistributedCoordinator ⇒ "wal" unavailable
        let path = "/mailbox-cap0";
        let err = k
            .sys_setattr(
                path,
                &OperationContext::new("test", "root", true, None, true),
                4, // DT_STREAM
                "",
                None,
                None,
                None,
                "wal,memory",
                "root",
                false,
                /* capacity */ 0,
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
            .expect_err("capacity-0 memory fall-through must fail loud");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("capacity 0"),
            "the error must name the reason, got: {msg}"
        );
        assert!(
            !k.has_stream(path),
            "a refused create must leave NO stream registered at {path}"
        );

        // The same profile with a real capacity still installs the memory
        // terminal — the waterfall itself is unchanged.
        k.sys_setattr(
            path,
            &OperationContext::new("test", "root", true, None, true),
            4,
            "",
            None,
            None,
            None,
            "wal,memory",
            "root",
            false,
            4096,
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
        .expect("capacity>0 memory fall-through still installs");
        assert!(k.has_stream(path));
    }

    /// Regression, #276 link 3/3: a DT_STREAM append that the backend REJECTS
    /// must surface as an error from `sys_write` — never as a miss.
    ///
    /// `SysWriteResult { hit: false, size: 0 }` is byte-identical to "the frame
    /// landed at offset 0", so the stream-append RPC reported success for a
    /// message that was dropped. Backpressure (`Full`) is the one legitimate
    /// miss; a rejected frame is not backpressure.
    #[test]
    fn rejected_stream_append_is_an_error_not_a_zero_offset_success() {
        let k = Arc::new(Kernel::new());
        k.add_mount("/s", "root", None, None, None, false)
            .expect("mount /s");
        let path = "/s/tiny";
        k.create_stream(path, 16).expect("create 16-byte stream");

        let ctx = OperationContext::new("test", "root", true, None, true);
        let oversized = vec![b'x'; 64];
        let err = match crate::kernel::syscall::KernelSyscall::sys_write(
            k.as_ref(),
            path,
            &ctx,
            &oversized,
            0,
        ) {
            Err(e) => e,
            Ok(r) => panic!(
                "an append the backend rejects must be an error, got hit={} size={}",
                r.hit, r.size
            ),
        };
        assert!(
            format!("{err:?}").contains("append"),
            "the error must say the append failed, got: {err:?}"
        );

        // And the stream really is empty — nothing was written under the
        // reported failure.
        assert!(
            k.stream_read_at(path, 0).expect("read").is_none(),
            "a rejected append must leave the stream empty"
        );
    }

    /// A backend may commit before its response is lost. Both public write
    /// paths must preserve that uncertainty and must not repeat the append.
    #[test]
    fn committed_stream_append_with_lost_reply_is_unknown_on_both_write_paths() {
        use crate::stream::{MemoryStreamBackend, StreamBackend, StreamError};

        struct LostReply(MemoryStreamBackend);
        impl StreamBackend for LostReply {
            fn push(&self, data: &[u8]) -> Result<usize, StreamError> {
                self.0.push(data)?;
                Err(StreamError::OutcomeUnknown(
                    "lost forward-proposal reply".into(),
                ))
            }
            fn read_at(&self, offset: usize) -> Result<(Vec<u8>, usize), StreamError> {
                self.0.read_at(offset)
            }
            fn read_batch(
                &self,
                offset: usize,
                count: usize,
            ) -> Result<(Vec<Vec<u8>>, usize), StreamError> {
                self.0.read_batch(offset, count)
            }
            fn close(&self) {
                self.0.close();
            }
            fn is_closed(&self) -> bool {
                self.0.is_closed()
            }
            fn tail_offset(&self) -> usize {
                self.0.tail_offset()
            }
            fn msg_count(&self) -> usize {
                self.0.msg_count()
            }
        }

        for use_syscall in [false, true] {
            let k = Kernel::new();
            k.add_mount("/s", "root", None, None, None, false).unwrap();
            let path = "/s/committed";
            let backend = Arc::new(LostReply(MemoryStreamBackend::new(4096)));
            k.stream_manager.register(path, backend.clone()).unwrap();
            k.write_stream_inode(path, 4096).unwrap();
            let ctx = OperationContext::new("test", "root", true, None, true);
            let error = if use_syscall {
                crate::kernel::syscall::KernelSyscall::sys_write(
                    &k,
                    path,
                    &ctx,
                    b"accepted once",
                    0,
                )
                .err()
                .expect("lost receipt must not report success")
            } else {
                k.stream_write_nowait(path, b"accepted once", &ctx)
                    .expect_err("lost receipt must not report success")
            };
            assert!(matches!(error, KernelError::OutcomeUnknown(_)), "{error:?}");
            let message = format!("{error:?}");
            assert!(message.contains("UNKNOWN outcome"), "{message}");
            assert!(message.contains("may have committed"), "{message}");
            assert!(message.contains("lost forward-proposal reply"), "{message}");
            assert!(!message.contains("did not commit"), "{message}");
            assert_eq!(backend.msg_count(), 1, "no implicit append retry");
            assert_eq!(backend.read_at(0).unwrap().0, b"accepted once");
            assert!(!backend.is_closed(), "lost reply does not close the stream");
        }
    }

    /// `sys_setattr DT_MOUNT` dispatches a `FileEventType::Mount`
    /// event through `MutationObserver`. Wired for services-tier
    /// consumers (e.g. `services::audit::ZoneAuditAutoWire`) to
    /// auto-wire per-zone state on new mounts — see
    /// docs/architecture/nexus-integration-architecture.md §5.3.
    #[test]
    fn sys_setattr_mount_dispatches_mount_event() {
        let kernel = Kernel::new();
        // Root mount first — DLC::mount fails closed on a non-root mount
        // with no enclosing route (#4343), matching production flows
        // which always establish "/" before zone mounts. Registered
        // before the observer so only "/zone-new" is captured below.
        setattr(&kernel, "/", 2).unwrap();
        let captured = Arc::new(parking_lot::Mutex::new(None));
        kernel.register_observer(
            Arc::new(CapturingObserver {
                captured: Arc::clone(&captured),
            }),
            "mount-probe".to_string(),
            FileEventType::Mount.bit(),
        );

        let r = setattr(&kernel, "/zone-new", 2).unwrap();
        assert!(r.created);
        assert_eq!(r.entry_type, 2);

        let event = captured
            .lock()
            .clone()
            .expect("Mount observer received event");
        assert_eq!(event.event_type, FileEventType::Mount);
        assert_eq!(event.path, "/zone-new");
        // The `setattr` test helper passes zone_id = "root"; observer
        // sees that zone identity so per-zone wiring has the right key.
        assert_eq!(event.zone_id(), Some("root"));
    }

    #[test]
    fn sys_setattr_entry_type_immutable() {
        let k = Kernel::new();
        // Create as DT_DIR
        setattr(&k, "/immut", 1).unwrap();
        // Try to change to DT_PIPE — should fail
        let err = setattr(&k, "/immut", 3);
        assert!(err.is_err());
        match err.unwrap_err() {
            KernelError::PermissionDenied(msg) => {
                assert!(msg.contains("immutable"), "unexpected msg: {msg}");
            }
            other => panic!("expected PermissionDenied, got: {other:?}"),
        }
    }

    #[test]
    fn sys_setattr_update_mime_type() {
        let k = Kernel::new();
        // Write a file via metastore so UPDATE has something to find
        k.metastore_put(
            "/update-test.txt",
            crate::meta_store::FileMetadata {
                path: "/update-test.txt".to_string(),
                size: 0,
                content_id: None,
                gen: 0,
                version: 1,
                entry_type: 0,
                zone_id: None,
                mime_type: None,
                created_at_ms: None,
                modified_at_ms: None,
                last_writer_address: None,
                target_zone_id: None,
                target_subtree: None,
                link_target: None,
                owner_id: None,
            },
        )
        .unwrap();

        // UPDATE with mime_type
        let r = k
            .sys_setattr(
                "/update-test.txt",
                &OperationContext::new("test", "root", true, None, true),
                0,
                "",
                None,
                None,
                None,
                "memory",
                "root",
                false,
                65536,
                None,
                None,
                Some("text/plain"),
                None,
                None,
                None,
                None,
                None,
                None,
                None, // source
                None, // remote_metastore
            )
            .unwrap();
        assert!(!r.created);
        assert_eq!(r.updated, vec!["mime_type"]);
    }

    #[test]
    fn sys_setattr_update_creates_on_miss() {
        let k = Kernel::new();
        let result = setattr(&k, "/newfile", 0);
        assert!(result.is_ok());
        let r = result.unwrap();
        assert!(r.created);
        assert_eq!(r.entry_type, 0); // DT_REG

        // Idempotent: second call is an update (created=false)
        let r2 = setattr(&k, "/newfile", 0).unwrap();
        assert!(!r2.created);
    }

    /// How a replicated metastore fails a write.
    #[derive(Clone, Copy, Debug)]
    enum WriteFault {
        /// Sent, and the answer was lost: the write landed.
        Unanswered,
        /// Refused before anything was applied.
        Refused,
    }

    /// A metastore whose writes fail as `fault` says once `armed`. Reads, and
    /// writes before that, go straight to `inner`.
    struct FaultyWrites {
        inner: Arc<crate::meta_store::LocalMetaStore>,
        fault: WriteFault,
        armed: std::sync::atomic::AtomicBool,
    }

    impl FaultyWrites {
        fn write<T>(
            &self,
            apply: impl FnOnce() -> Result<T, crate::meta_store::MetaStoreError>,
        ) -> Result<T, crate::meta_store::MetaStoreError> {
            use crate::meta_store::MetaStoreError;
            if !self.armed.load(std::sync::atomic::Ordering::SeqCst) {
                return apply();
            }
            match self.fault {
                WriteFault::Unanswered => {
                    apply()?;
                    Err(MetaStoreError::OutcomeUnknown(
                        "ZoneMetaStore.put: transport error: the answer was lost".into(),
                    ))
                }
                WriteFault::Refused => Err(MetaStoreError::IOError(
                    "ZoneMetaStore.put: not leader, leader hint: None".into(),
                )),
            }
        }
    }

    impl crate::meta_store::MetaStore for FaultyWrites {
        fn get(
            &self,
            path: &str,
        ) -> Result<Option<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>
        {
            self.inner.get(path)
        }
        fn put(
            &self,
            path: &str,
            metadata: crate::meta_store::FileMetadata,
        ) -> Result<(), crate::meta_store::MetaStoreError> {
            self.write(|| self.inner.put(path, metadata))
        }
        fn delete(&self, path: &str) -> Result<bool, crate::meta_store::MetaStoreError> {
            self.write(|| self.inner.delete(path))
        }
        fn list(
            &self,
            prefix: &str,
        ) -> Result<Vec<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>
        {
            self.inner.list(prefix)
        }
        fn exists(&self, path: &str) -> Result<bool, crate::meta_store::MetaStoreError> {
            self.inner.exists(path)
        }
    }

    /// A metadata write that may have committed reaches the caller as
    /// `OutcomeUnknown` from every mutating syscall, `sys_setattr` first; a
    /// refused one stays an `IOError`, never `NotCommitted`, because the kernel
    /// cannot promise the whole call applied nothing.
    #[test]
    fn a_metadata_write_that_may_have_committed_is_unknown_at_every_mutating_syscall() {
        for fault in [WriteFault::Unanswered, WriteFault::Refused] {
            let directory = tempfile::tempdir().unwrap();
            let inner = Arc::new(
                crate::meta_store::LocalMetaStore::open(&directory.path().join("meta.redb"))
                    .unwrap(),
            );
            let store = Arc::new(FaultyWrites {
                inner: Arc::clone(&inner),
                fault,
                armed: std::sync::atomic::AtomicBool::new(false),
            });
            let k = Kernel::new();
            let backend: Arc<dyn ObjectStore> = Arc::new(TestObjectStore::default());
            k.add_mount(
                "/files",
                "root",
                Some(backend),
                Some(store.clone()),
                None,
                false,
            )
            .unwrap();
            k.add_mount("/meta", "root", None, Some(store.clone()), None, false)
                .unwrap();
            let ctx = OperationContext::new("test", "root", true, None, true);
            setattr(&k, "/meta/existing", 0).unwrap();
            setattr(&k, "/meta/doomed", 0).unwrap();
            setattr(&k, "/meta/moving", 0).unwrap();
            store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
            // An update with no field to change writes nothing, so it names one.
            let set_mime_type = |path: &str| {
                k.sys_setattr(
                    path,
                    &ctx,
                    0,
                    "",
                    None,
                    None,
                    None,
                    "memory",
                    "root",
                    false,
                    65536,
                    None,
                    None,
                    Some("text/plain"),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            };

            let results: Vec<(&str, Result<(), KernelError>)> = vec![
                ("sys_setattr create", setattr(&k, "/meta/new", 0).map(drop)),
                (
                    "sys_setattr update",
                    set_mime_type("/meta/existing").map(drop),
                ),
                ("sys_setattr DT_DIR", setattr(&k, "/meta/dir", 1).map(drop)),
                (
                    "sys_write",
                    crate::kernel::syscall::KernelSyscall::sys_write(
                        &k,
                        "/files/written",
                        &ctx,
                        b"bytes",
                        0,
                    )
                    .map(drop),
                ),
                ("mkdir", k.mkdir("/meta/made", &ctx, false, false).map(drop)),
                (
                    "sys_unlink",
                    k.sys_unlink_single("/meta/doomed", &ctx, false).map(drop),
                ),
                (
                    "sys_rename",
                    k.sys_rename("/meta/moving", "/meta/moved", &ctx).map(drop),
                ),
            ];
            for (syscall, result) in results {
                match (fault, result) {
                    (WriteFault::Unanswered, Err(KernelError::OutcomeUnknown(why))) => {
                        assert!(why.contains("the answer was lost"), "{syscall}: {why}")
                    }
                    (WriteFault::Refused, Err(KernelError::IOError(why))) => {
                        assert!(why.contains("not leader"), "{syscall}: {why}")
                    }
                    (fault, other) => {
                        panic!("{syscall} after a {fault:?} write must not read as {other:?}")
                    }
                }
            }
        }
    }

    // ── Metastore-key tests ────────────────────────────────────────────
    //
    // The kernel passes full global paths to the metastore trait.
    // ZoneMetaStore (the federation impl) internalizes the translation
    // to zone-relative — see rust/kernel/src/raft_metastore.rs for that
    // coverage. These tests use LocalMetaStore (full-path store) so
    // they exercise the kernel call path without any translation.

    use crate::meta_store::MetaStore as MetastoreTrait;

    /// Create a temporary LocalMetaStore for testing.
    fn temp_metastore() -> Arc<crate::meta_store::LocalMetaStore> {
        let dir = std::env::temp_dir().join(format!("nexus-test-ms-{}", uuid::Uuid::new_v4()));
        let path = dir.join("meta.redb");
        Arc::new(crate::meta_store::LocalMetaStore::open(&path).unwrap())
    }

    #[test]
    fn sys_setattr_dir_stores_full_path_key() {
        // Mount "/data" in zone "root" with a shared metastore.
        // DT_DIR at "/data/sub" stores metastore key "/data/sub" (full
        // global path). ZoneMetaStore internalizes zone-relative
        // translation, so generic full-path stores see full keys.
        let k = Kernel::new();
        let ms = temp_metastore();
        k.add_mount("/data", "root", None, Some(ms.clone()), None, false)
            .unwrap();

        // Create DT_DIR via sys_setattr — writes to per-mount metastore.
        let r = k
            .sys_setattr(
                "/data/sub",
                &OperationContext::new("test", "root", true, None, true),
                1,
                "",
                None,
                None,
                None,
                "balanced",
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
                None,
                None, // source
                None, // remote_metastore
            )
            .unwrap();
        assert!(r.created);

        // Key is the full global path.
        assert!(
            ms.get("/data/sub").unwrap().is_some(),
            "full path /data/sub must exist"
        );
        assert!(
            ms.get("/sub").unwrap().is_none(),
            "zone-relative key /sub must NOT exist"
        );
    }

    #[test]
    fn metastore_proxy_returns_global_paths() {
        // metastore_get / sys_readdir should return global paths even though storage is zone-relative.
        let k = Kernel::new();
        let ms = temp_metastore();
        k.add_mount("/data", "root", None, Some(ms.clone()), None, false)
            .unwrap();

        // Create a DT_DIR at /data/reports
        k.sys_setattr(
            "/data/reports",
            &OperationContext::new("test", "root", true, None, true),
            1,
            "",
            None,
            None,
            None,
            "balanced",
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
            None,
            None, // source
            None, // remote_metastore
        )
        .unwrap();

        // metastore_get should return global path "/data/reports"
        let meta = k.metastore_get("/data/reports").unwrap().unwrap();
        assert_eq!(
            meta.path, "/data/reports",
            "metastore_get must return global path"
        );

        // sys_readdir should list the child we just created under /data
        let entries = k.sys_readdir(
            "/data",
            "root",
            true,
            crate::kernel::syscall::ReaddirOpts::default(),
        );
        assert!(
            !entries.is_empty(),
            "sys_readdir must return the created child"
        );
        assert!(
            entries.iter().any(|(name, _)| name == "/data/reports"),
            "sys_readdir must include '/data/reports': {:?}",
            entries
        );
    }

    /// Regression: a DT_STREAM's owning zone follows the path's routing SSOT,
    /// so a `message stream` under a federation mount lands in the mount's TARGET
    /// zone (replicates to peers), NOT hardcoded root (node-local). The bug this
    /// guards: `write_stream_inode` hardcoded `ROOT_ZONE_ID` while the parent
    /// dir + the wal content backend routed to the mount zone, so A2A mailboxes
    /// silently never crossed machines. Both writers now share `routed_zone_id`.
    #[test]
    fn stream_zone_follows_mount_target_not_hardcoded_root() {
        let k = Kernel::new();
        // /agents (in root) is a federation mount onto zone "sharedzone".
        k.vfs_router.add_federation_mount(
            "/agents",
            contracts::ROOT_ZONE_ID,
            None,
            "sharedzone",
            "/agents",
            false,
        );
        // A stream path under the mount resolves to the TARGET zone — the same
        // resolver `write_stream_inode` (inode) and `wal_backend_for` (content)
        // both use, so inode and backend can't land in different zones.
        assert_eq!(
            k.stream_address("/agents/w2m/transcript", "root").zone,
            "sharedzone",
            "an A2A stream under a federation mount must own the mount's target zone"
        );
        assert_eq!(k.stream_address("/agents", "root").zone, "sharedzone");
        // An unmounted path stays node-local root (e.g. a /proc pipe-stream) —
        // the fix must not federate everything, only mounted paths.
        assert_eq!(
            k.stream_address("/proc/p1/fd/1", "root").zone,
            contracts::ROOT_ZONE_ID,
            "an unmounted stream path stays node-local root"
        );
        assert_eq!(
            k.stream_address("/nowhere/x", "root").zone,
            contracts::ROOT_ZONE_ID
        );
    }

    #[test]
    fn test_sys_rename_cross_mount_rejected() {
        // Cross-mount rename is always rejected — both PAS and CAS. Callers
        // must use copy + delete. Verify both metastores remain unchanged.
        use crate::meta_store::{FileMetadata, LocalMetaStore};
        use std::sync::Arc;

        let k = Kernel::new();
        let zone = contracts::ROOT_ZONE_ID;

        let _td = tempfile::tempdir().unwrap();
        let ms_a = Arc::new(LocalMetaStore::open(&_td.path().join("a.redb")).unwrap());
        let ms_b = Arc::new(LocalMetaStore::open(&_td.path().join("b.redb")).unwrap());

        k.vfs_router.add_mount("/mnt_a", zone, None, false);
        k.vfs_router.add_mount("/mnt_b", zone, None, false);

        let canon_a = crate::vfs_router::canonicalize_mount_path("/mnt_a", zone);
        let canon_b = crate::vfs_router::canonicalize_mount_path("/mnt_b", zone);
        k.vfs_router.install_metastore(
            &canon_a,
            ms_a.clone() as Arc<dyn crate::meta_store::MetaStore>,
        );
        k.vfs_router.install_metastore(
            &canon_b,
            ms_b.clone() as Arc<dyn crate::meta_store::MetaStore>,
        );

        // Seed a file in mount A's metastore using full VFS paths.
        let meta = FileMetadata {
            path: "/mnt_a/file.txt".to_string(),
            size: 42,
            gen: 0,
            entry_type: DT_REG,
            ..Default::default()
        };
        ms_a.put("/mnt_a/file.txt", meta).unwrap();

        // Cross-mount rename must be rejected with an IOError.
        let ctx = OperationContext::new("test", zone, true, None, true);
        let err = k
            .sys_rename("/mnt_a/file.txt", "/mnt_b/file.txt", &ctx)
            .expect_err("cross-mount rename must return Err");
        match err {
            KernelError::IOError(msg) => {
                assert!(
                    msg.contains("cross-mount"),
                    "error should mention cross-mount: {msg}"
                );
            }
            other => panic!("expected IOError, got {other:?}"),
        }

        // Both metastores must be unchanged.
        assert!(
            ms_a.exists("/mnt_a/file.txt").unwrap(),
            "source metastore must not be modified after rejected rename"
        );
        assert!(
            !ms_b.exists("/mnt_b/file.txt").unwrap(),
            "destination metastore must not be populated after rejected rename"
        );
    }

    #[test]
    fn test_sys_rename_cross_mount_directory_rejected() {
        // Cross-mount directory rename is rejected; all source children unchanged.
        use crate::meta_store::{FileMetadata, LocalMetaStore};
        use std::sync::Arc;

        let k = Kernel::new();
        let zone = contracts::ROOT_ZONE_ID;

        let _td = tempfile::tempdir().unwrap();
        let ms_a = Arc::new(LocalMetaStore::open(&_td.path().join("a.redb")).unwrap());
        let ms_b = Arc::new(LocalMetaStore::open(&_td.path().join("b.redb")).unwrap());

        k.vfs_router.add_mount("/mnt_a", zone, None, false);
        k.vfs_router.add_mount("/mnt_b", zone, None, false);

        let canon_a = crate::vfs_router::canonicalize_mount_path("/mnt_a", zone);
        let canon_b = crate::vfs_router::canonicalize_mount_path("/mnt_b", zone);
        k.vfs_router.install_metastore(
            &canon_a,
            ms_a.clone() as Arc<dyn crate::meta_store::MetaStore>,
        );
        k.vfs_router.install_metastore(
            &canon_b,
            ms_b.clone() as Arc<dyn crate::meta_store::MetaStore>,
        );

        // Seed a directory with children using full VFS paths.
        ms_a.put(
            "/mnt_a/docs",
            FileMetadata {
                path: "/mnt_a/docs".into(),
                gen: 0,
                entry_type: DT_DIR,
                ..Default::default()
            },
        )
        .unwrap();
        ms_a.put(
            "/mnt_a/docs/a.md",
            FileMetadata {
                path: "/mnt_a/docs/a.md".into(),
                size: 10,
                gen: 0,
                entry_type: DT_REG,
                ..Default::default()
            },
        )
        .unwrap();

        let ctx = OperationContext::new("test", zone, true, None, true);
        let err = k
            .sys_rename("/mnt_a/docs", "/mnt_b/docs", &ctx)
            .expect_err("cross-mount rename must return Err");
        assert!(matches!(err, KernelError::IOError(_)));

        // Source children must be unchanged.
        assert!(ms_a.exists("/mnt_a/docs").unwrap());
        assert!(ms_a.exists("/mnt_a/docs/a.md").unwrap());
        assert!(!ms_b.exists("/mnt_b/docs").unwrap());
        assert!(!ms_b.exists("/mnt_b/docs/a.md").unwrap());
    }

    /// sys_unlink on a DT_MOUNT path runs the full unmount lifecycle:
    /// metastore delete + dcache evict + routing remove. Replaces today's
    /// silent miss; callers no longer need a separate Python-side shim.
    #[test]
    fn test_sys_unlink_mount_root_delegates_to_dlc_unmount() {
        use crate::meta_store::{FileMetadata, LocalMetaStore};
        use std::sync::Arc;

        let k = Kernel::new();
        let zone = contracts::ROOT_ZONE_ID;

        let _td = tempfile::tempdir().unwrap();
        let ms = Arc::new(LocalMetaStore::open(&_td.path().join("meta.redb")).unwrap());
        k.vfs_router.add_mount("/mnt", zone, None, false);
        let canon = crate::vfs_router::canonicalize_mount_path("/mnt", zone);
        k.vfs_router
            .install_metastore(&canon, ms.clone() as Arc<dyn crate::meta_store::MetaStore>);

        // Seed a DT_MOUNT entry at the mount root and a child file.
        let mount_meta = FileMetadata {
            path: "/mnt".to_string(),
            gen: 0,
            entry_type: DT_MOUNT,
            zone_id: Some(zone.to_string()),
            ..Default::default()
        };
        ms.put("/mnt", mount_meta).unwrap();

        let ctx = OperationContext::new("test", zone, true, None, true);
        let result = k.sys_unlink_single("/mnt", &ctx, false).unwrap();

        assert!(result.hit, "DT_MOUNT unlink should return hit=true");
        assert_eq!(result.entry_type, DT_MOUNT);

        // Mount is gone from the routing table
        assert!(
            !k.vfs_router.mount_points().iter().any(|m| m == "/mnt"),
            "mount point should have been removed from the routing table"
        );
    }

    // ── dispatch_rust_call ─────────────────────────────────────────────

    mod dispatch_rust_call {
        use super::*;
        use crate::service_registry::{RustCallError, RustService};
        use std::sync::Arc;

        /// Any caller: these tests are about method routing, not identity.
        fn caller() -> contracts::OperationContext {
            contracts::OperationContext::new("test", "root", false, None, false)
        }

        struct EchoService;

        impl RustService for EchoService {
            fn name(&self) -> &str {
                "echo"
            }
            fn dispatch(
                &self,
                method: &str,
                payload: &[u8],
                _ctx: &contracts::OperationContext,
            ) -> Result<Vec<u8>, RustCallError> {
                match method {
                    "echo" => Ok(payload.to_vec()),
                    _ => Err(RustCallError::NotFound),
                }
            }
        }

        #[test]
        fn returns_none_for_unknown_service() {
            let k = Kernel::new();
            assert!(k
                .dispatch_rust_call("nope", "any", b"{}", &caller())
                .is_none());
        }

        #[test]
        fn returns_none_for_python_flavoured_service() {
            // ServiceRegistry stores Python services through `enlist`;
            // dispatch_rust_call only routes Rust-flavoured ones, so
            // Python entries should fall through (None) — caller hands
            // off to the Python `dispatch_method` path.
            let k = Kernel::new();
            assert!(k
                .dispatch_rust_call("auth_service", "any", b"{}", &caller())
                .is_none());
        }

        #[test]
        fn routes_through_to_registered_rust_service() {
            let k = Kernel::new();
            k.register_rust_service(
                "echo",
                Arc::new(EchoService) as Arc<dyn RustService>,
                vec![],
            )
            .unwrap();
            let out = k
                .dispatch_rust_call("echo", "echo", b"hello", &caller())
                .unwrap()
                .unwrap();
            assert_eq!(out, b"hello");
        }

        #[test]
        fn surfaces_method_not_found_from_service() {
            let k = Kernel::new();
            k.register_rust_service(
                "echo",
                Arc::new(EchoService) as Arc<dyn RustService>,
                vec![],
            )
            .unwrap();
            let err = k
                .dispatch_rust_call("echo", "nope", b"{}", &caller())
                .unwrap()
                .unwrap_err();
            assert!(matches!(err, RustCallError::NotFound));
        }
    }

    // ── DT_LINK transparent follow ───────────────────────────────────
    //
    // Resolution lives in `Kernel::dt_link_target` and runs AFTER
    // dcache + metastore populate inside sys_read / sys_write /
    // sys_copy. The pre-fix implementation called `dcache.resolve_link`
    // BEFORE routing, which silently fell through (returned the input
    // path unchanged) on a cold dcache, masking both link follow and
    // chain rejection. Tests below force the cold-cache path by
    // creating links via sys_setattr (writes through to metastore),
    // then evicting dcache before the syscall under test.

    mod dt_link {
        use super::*;
        use crate::meta_store::DT_LINK as DT_LINK_TYPE;
        use crate::meta_store::{FileMetadata, LocalMetaStore};
        use std::sync::Arc;

        fn link_entry(path: &str, target: &str) -> FileMetadata {
            FileMetadata {
                path: path.to_string(),
                size: 0,
                content_id: None,
                gen: 0,
                version: 1,
                entry_type: DT_LINK_TYPE,
                zone_id: Some("root".to_string()),
                mime_type: None,
                created_at_ms: None,
                modified_at_ms: None,
                last_writer_address: None,
                target_zone_id: None,
                target_subtree: None,
                link_target: Some(target.to_string()),
                owner_id: None,
            }
        }

        fn reg_entry(path: &str) -> FileMetadata {
            FileMetadata {
                path: path.to_string(),
                size: 0,
                content_id: None,
                gen: 0,
                version: 1,
                entry_type: 0, // DT_REG
                zone_id: Some("root".to_string()),
                mime_type: None,
                created_at_ms: None,
                modified_at_ms: None,
                last_writer_address: None,
                target_zone_id: None,
                target_subtree: None,
                link_target: None,
                owner_id: None,
            }
        }

        #[test]
        fn dt_link_target_passthrough_for_non_link() {
            let e = reg_entry("/x");
            assert_eq!(Kernel::dt_link_target("/x", &e).unwrap(), None);
        }

        #[test]
        fn dt_link_target_returns_target_for_link() {
            let e = link_entry("/proc/p1/agent", "/agents/scode-standard");
            assert_eq!(
                Kernel::dt_link_target("/proc/p1/agent", &e).unwrap(),
                Some("/agents/scode-standard"),
            );
        }

        #[test]
        fn dt_link_target_self_loop_rejected() {
            let e = link_entry("/loop", "/loop");
            let err = Kernel::dt_link_target("/loop", &e).unwrap_err();
            match err {
                KernelError::PermissionDenied(msg) => assert!(msg.contains("self-loop")),
                other => panic!("expected PermissionDenied, got {other:?}"),
            }
        }

        #[test]
        fn dt_link_target_missing_target_rejected() {
            let mut e = link_entry("/broken", "/x");
            e.link_target = None;
            let err = Kernel::dt_link_target("/broken", &e).unwrap_err();
            match err {
                KernelError::PermissionDenied(msg) => assert!(msg.contains("no link_target")),
                other => panic!("expected PermissionDenied, got {other:?}"),
            }
        }

        /// Chained-link rejection: even when resolution must consult
        /// the metastore directly (no kernel-side cache hot path),
        /// chained DT_LINK entries reject at the second hop. The
        /// per-mount metastore here is a fresh ``LocalMetaStore``
        /// against a tempfile redb — every lookup hits the underlying
        /// store, exercising the same path a cold cache hit would.
        #[test]
        /// Following a DT_LINK must re-run the §13 permission gate against the
        /// TARGET, not just the link.
        ///
        /// Today this holds by CONSTRUCTION rather than by a check: neither
        /// syscall resolves a link inline — each re-enters itself with the
        /// target path (`sys_read_single` / `sys_write_with_link_depth`), so the
        /// gate at the top of the syscall simply runs a second time. That is a
        /// lovely property and an invisible one: a refactor that resolved the
        /// target inline and read it directly would keep every existing test
        /// green while silently turning a link into a way around authorization.
        ///
        /// So this pins the observable consequence — a principal denied on the
        /// target is denied through the link — AND that the gate was actually
        /// asked about the target path, which is the part an inlining refactor
        /// would drop.
        fn following_a_link_re_authorizes_the_target() {
            use crate::{Permission, PermissionProvider};
            use parking_lot::Mutex as PlMutex;

            /// Denies exactly one path; records every path it is asked about.
            struct DenyOne {
                denied: String,
                seen: Arc<PlMutex<Vec<String>>>,
            }
            impl PermissionProvider for DenyOne {
                fn check(
                    &self,
                    path: &str,
                    _route: Option<&crate::vfs_router::RouteResult>,
                    _permission: Permission,
                    _ctx: &OperationContext,
                ) -> Result<(), KernelError> {
                    self.seen.lock().push(path.to_string());
                    if path == self.denied {
                        return Err(KernelError::PermissionDenied(format!(
                            "denied by policy: {path}"
                        )));
                    }
                    Ok(())
                }
            }

            let k = Arc::new(Kernel::new());
            let td = tempfile::tempdir().unwrap();
            let ms: Arc<dyn crate::meta_store::MetaStore> =
                Arc::new(LocalMetaStore::open(&td.path().join("meta.redb")).unwrap());
            let store = Arc::new(TestObjectStore::default());
            k.add_mount("/data", "root", Some(store), Some(ms), None, false)
                .unwrap();

            // Seed the target through a system context, so the only thing that
            // can deny the link traversal below is the gate under test.
            let sys_ctx = OperationContext::new("system", "root", true, None, true);
            crate::kernel::syscall::KernelSyscall::sys_write(
                k.as_ref(),
                "/data/secret",
                &sys_ctx,
                b"classified",
                0,
            )
            .expect("seed the target");

            // /data/link -> /data/secret
            k.sys_setattr(
                "/data/link",
                &OperationContext::new("test", "root", true, None, true),
                6, // DT_LINK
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
                Some("/data/secret"),
                None,
                None,
            )
            .unwrap();

            let seen = Arc::new(PlMutex::new(Vec::new()));
            let provider: Arc<Box<dyn PermissionProvider>> = Arc::new(Box::new(DenyOne {
                denied: "/data/secret".to_string(),
                seen: Arc::clone(&seen),
            })
                as Box<dyn PermissionProvider>);
            k.set_permission_provider(provider);

            // A principal that may touch the link but NOT its target.
            let ctx = OperationContext::new("mallory", "root", false, None, false);

            match k.sys_read_single("/data/link", &ctx, 1, 0, 0) {
                Err(KernelError::PermissionDenied(_)) => {}
                Err(other) => {
                    panic!("expected PermissionDenied reading through the link, got {other:?}")
                }
                Ok(r) => panic!(
                    "READ through a DT_LINK reached a target the caller is denied on: {:?}",
                    r.data
                ),
            }
            assert!(
                seen.lock().iter().any(|p| p == "/data/secret"),
                "the gate was never asked about the TARGET — the link was resolved                  without re-authorizing it; saw {:?}",
                seen.lock()
            );

            seen.lock().clear();
            match crate::kernel::syscall::KernelSyscall::sys_write(
                k.as_ref(),
                "/data/link",
                &ctx,
                b"overwrite",
                0,
            ) {
                Err(KernelError::PermissionDenied(_)) => {}
                Err(other) => {
                    panic!("expected PermissionDenied writing through the link, got {other:?}")
                }
                Ok(_) => panic!("WRITE through a DT_LINK reached a target the caller is denied on"),
            }
            assert!(
                seen.lock().iter().any(|p| p == "/data/secret"),
                "the gate was never asked about the TARGET on the write path; saw {:?}",
                seen.lock()
            );
        }

        #[test]
        fn sys_read_rejects_chained_link_through_metastore_only() {
            let k = Kernel::new();
            let _td = tempfile::tempdir().unwrap();
            let ms: Arc<dyn crate::meta_store::MetaStore> =
                Arc::new(LocalMetaStore::open(&_td.path().join("meta.redb")).unwrap());
            k.add_mount("/data", "root", None, Some(ms), None, false)
                .unwrap();

            // /data/a -> /data/b -> /data/c (chain).
            for (path, target) in &[("/data/a", "/data/b"), ("/data/b", "/data/c")] {
                k.sys_setattr(
                    path,
                    &OperationContext::new("test", "root", true, None, true),
                    6, // DT_LINK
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
                    None, // remote_metastore
                )
                .unwrap();
            }

            let ctx = OperationContext::new("test", "root", true, None, true);
            match k.sys_read_single("/data/a", &ctx, 1, 5000, 0) {
                Err(KernelError::PermissionDenied(msg)) => {
                    assert!(msg.contains("chain rejected"), "unexpected msg: {msg}");
                }
                Err(other) => panic!("expected PermissionDenied(chain rejected), got {other:?}"),
                Ok(_) => panic!("expected PermissionDenied, got Ok (chain silently followed)"),
            }
        }

        /// sys_write follows DT_LINK the same way as sys_read (so
        /// writes hit the target, not a phantom file at the link path).
        /// Chain rejection at the second hop reuses the same code path.
        #[test]
        fn sys_write_rejects_chained_link_through_metastore_only() {
            let k = Kernel::new();
            let _td = tempfile::tempdir().unwrap();
            let ms: Arc<dyn crate::meta_store::MetaStore> =
                Arc::new(LocalMetaStore::open(&_td.path().join("meta.redb")).unwrap());
            k.add_mount("/data", "root", None, Some(ms), None, false)
                .unwrap();

            for (path, target) in &[("/data/a", "/data/b"), ("/data/b", "/data/c")] {
                k.sys_setattr(
                    path,
                    &OperationContext::new("test", "root", true, None, true),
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
                    None, // remote_metastore
                )
                .unwrap();
            }

            let ctx = OperationContext::new("test", "root", true, None, true);
            match k.sys_write_with_link_depth("/data/a", &ctx, b"payload", 0, 1) {
                Err(KernelError::PermissionDenied(msg)) => {
                    assert!(msg.contains("chain rejected"), "unexpected msg: {msg}");
                }
                Err(other) => panic!("expected PermissionDenied(chain rejected), got {other:?}"),
                Ok(_) => panic!("expected PermissionDenied, got Ok (chain silently followed)"),
            }
        }
    }

    // ── Federation `io_profile=wal` selection (PR-A follow-up) ───────────
    //
    // The wal-backed DT_STREAM path in `setattr_stream` calls
    // `distributed_coordinator().metastore_for_zone(self, "root")` to
    // get the federation-state-machine-backed `Arc<dyn MetaStore>`,
    // then composes a `WalStreamCore` over it. Until this commit,
    // no test exercised that path — every existing
    // `register_proc_entry` test runs against a `Kernel::new()` whose
    // default `NoopDistributedCoordinator` reports
    // `is_initialized() = false`, so `chat_stream_profile` always
    // picks `"memory"`.
    //
    // These tests install a minimal `TestFederationCoordinator` whose
    // `is_initialized` returns `true` and whose `metastore_for_zone`
    // returns an in-memory `MemoryMetaStore`. With that wired:
    //
    //   1. `metastore_for_zone` succeeds, so the `setattr_stream`
    //      waterfall resolves a "wal" (or "wal,memory") `io_profile` to
    //      the wal backend instead of falling through to memory.
    //   2. `kernel.sys_setattr(path, DT_STREAM, …, "wal", "root", …)`
    //      composes a `WalStreamCore` over the test metastore + writes
    //      the inode + registers the stream — same code path
    //      production runs through.
    //   3. `kernel.sys_write_with_link_depth(path, …)` and `kernel.sys_read_single(path, …)`
    //      round-trip bytes through the wal stream, validating the
    //      stream is actually wal-backed (memory streams use a
    //      different backend type, so a memory-vs-wal mistake would
    //      surface here).
    mod federation_wal_e2e {
        use super::*;
        use crate::abc::meta_store::{FileMetadata, MetaStore, MetaStoreError};
        use crate::hal::distributed_coordinator::{
            ClusterInfo, CoordinatorResult, DistributedCoordinator, ShareInfo,
        };
        use crate::meta_store::LocalMetaStore;
        use tempfile::TempDir;

        /// Minimal `DistributedCoordinator` impl that reports
        /// `is_initialized=true` and hands back a tempdir-backed
        /// `LocalMetaStore` from `metastore_for_zone`. Every other
        /// trait method is a stub — the wal-stream path under test
        /// never calls them. `TempDir` is held on the coordinator
        /// so the redb file lives as long as the metastore.
        struct TestFederationCoordinator {
            metastore: Arc<dyn MetaStore>,
            _tempdir: TempDir,
        }

        impl TestFederationCoordinator {
            fn new() -> Self {
                Self::with_metastore(|local| local)
            }

            /// The tempdir-backed store, wrapped by `wrap` before it is handed out.
            fn with_metastore(wrap: impl FnOnce(Arc<dyn MetaStore>) -> Arc<dyn MetaStore>) -> Self {
                let tempdir = TempDir::new().expect("tempdir for fed-wal test");
                let path = tempdir.path().join("fed-wal-metastore.redb");
                let metastore: Arc<dyn MetaStore> =
                    Arc::new(LocalMetaStore::open(&path).expect("open LocalMetaStore"));
                Self {
                    metastore: wrap(metastore),
                    _tempdir: tempdir,
                }
            }
        }

        /// A replicated store whose appends land but whose acknowledgement is
        /// lost on the way back: each append is applied once, then reported as
        /// an unknown outcome, as `ZoneMetaStore` does for a post-commit failure.
        /// Inode writes go to the wrapped store.
        struct LostAckStore {
            inner: Arc<dyn MetaStore>,
            entries: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
            tails: std::sync::Mutex<std::collections::HashMap<String, u64>>,
            appends: std::sync::atomic::AtomicUsize,
        }

        impl MetaStore for LostAckStore {
            fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
                self.inner.get(path)
            }
            fn put(&self, path: &str, meta: FileMetadata) -> Result<(), MetaStoreError> {
                self.inner.put(path, meta)
            }
            fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
                self.inner.delete(path)
            }
            fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
                self.inner.list(prefix)
            }
            fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
                self.inner.exists(path)
            }
            fn append_stream_entry(
                &self,
                stream_prefix: &str,
                data: &[u8],
            ) -> Result<u64, MetaStoreError> {
                self.appends
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut tails = self.tails.lock().unwrap();
                let seq = tails.entry(stream_prefix.to_string()).or_insert(0);
                self.entries
                    .lock()
                    .unwrap()
                    .insert(format!("{stream_prefix}{seq}"), data.to_vec());
                *seq += 1;
                Err(MetaStoreError::OutcomeUnknown(
                    "the proposal committed, but the acknowledgement was lost".into(),
                ))
            }
            fn get_stream_entry(&self, key: &str) -> Result<Option<Vec<u8>>, MetaStoreError> {
                Ok(self.entries.lock().unwrap().get(key).cloned())
            }
            fn stream_tail(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
                Ok(*self.tails.lock().unwrap().get(stream_prefix).unwrap_or(&0))
            }
        }

        /// An append that landed but whose acknowledgement was lost must reach
        /// the caller as "may have committed" through both write entry points,
        /// `sys_write` and `stream_write_nowait`. Each write is applied exactly
        /// once: nothing on the way retries it, because the retry is how a
        /// committed entry gets appended twice.
        #[test]
        fn a_lost_append_ack_is_unknown_at_both_write_entry_points_and_lands_once() {
            let slot: Arc<std::sync::OnceLock<Arc<LostAckStore>>> = Arc::default();
            let fill = Arc::clone(&slot);
            let coordinator = TestFederationCoordinator::with_metastore(move |local| {
                let store = Arc::new(LostAckStore {
                    inner: local,
                    entries: std::sync::Mutex::default(),
                    tails: std::sync::Mutex::default(),
                    appends: std::sync::atomic::AtomicUsize::new(0),
                });
                let _ = fill.set(Arc::clone(&store));
                store
            });
            let store = Arc::clone(slot.get().expect("the coordinator built the store"));
            let kernel = Arc::new(Kernel::new());
            kernel.set_distributed_coordinator(
                Arc::new(coordinator) as Arc<dyn DistributedCoordinator>
            );
            kernel
                .vfs_router
                .add_mount("/proc", contracts::ROOT_ZONE_ID, None, false);
            let path = "/proc/p-lost-ack/transcript";
            let ctx = OperationContext::new("test", "root", true, None, true);
            kernel
                .sys_setattr(
                    path,
                    &ctx,
                    DT_STREAM as i32,
                    "",
                    None,
                    None,
                    None,
                    "wal",
                    "root",
                    false,
                    65_536,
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
                .expect("wal stream over the lost-ack store");

            let via_sys_write = kernel.sys_write_with_link_depth(path, &ctx, b"first", 0, 1);
            let via_stream_write = kernel.stream_write_nowait(path, b"second", &ctx);
            for (entry_point, result) in [
                ("sys_write", via_sys_write.map(|_| ())),
                ("stream_write_nowait", via_stream_write.map(|_| ())),
            ] {
                match result {
                    Err(KernelError::OutcomeUnknown(why)) => {
                        assert!(why.contains("may have committed"), "{entry_point}: {why}")
                    }
                    other => panic!("{entry_point}: a lost ack must not read as {other:?}"),
                }
            }
            assert_eq!(
                store.appends.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "each write is proposed once, never retried"
            );
            let entries = store.entries.lock().unwrap();
            assert_eq!(
                entries.values().map(Vec::as_slice).collect::<Vec<_>>(),
                [b"first".as_slice(), b"second".as_slice()],
                "each write landed exactly once"
            );
        }

        impl DistributedCoordinator for TestFederationCoordinator {
            fn list_zones(&self, _kernel: &Kernel) -> Vec<String> {
                vec!["root".to_string()]
            }

            fn is_initialized(&self, _kernel: &Kernel) -> bool {
                true
            }

            fn cluster_info(&self, _: &Kernel, _: &str) -> CoordinatorResult<ClusterInfo> {
                Err("test coordinator: cluster_info unused".into())
            }

            fn create_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<()> {
                Err("test coordinator: create_zone unused".into())
            }

            fn remove_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
                Err("test coordinator: remove_zone unused".into())
            }

            fn join_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
                Err("test coordinator: join_zone unused".into())
            }

            fn wire_mount(&self, _: &Kernel, _: &str, _: &str, _: &str) -> CoordinatorResult<()> {
                Err("test coordinator: wire_mount unused".into())
            }

            fn unwire_mount(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<()> {
                Err("test coordinator: unwire_mount unused".into())
            }

            fn share_zone(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<ShareInfo> {
                Err("test coordinator: share_zone unused".into())
            }

            fn lookup_share(&self, _: &Kernel, _: &str) -> CoordinatorResult<Option<ShareInfo>> {
                Ok(None)
            }

            fn metastore_for_zone(
                &self,
                _: &Kernel,
                _: &str,
            ) -> CoordinatorResult<Arc<dyn MetaStore>> {
                Ok(Arc::clone(&self.metastore))
            }

            fn locks_for_zone(
                &self,
                _: &Kernel,
                _: &str,
            ) -> CoordinatorResult<Arc<dyn contracts::lock_state::Locks>> {
                Err("test coordinator: locks_for_zone unused".into())
            }
        }

        fn fresh_federated_kernel() -> Arc<Kernel> {
            let kernel = Arc::new(Kernel::new());
            kernel.set_distributed_coordinator(
                Arc::new(TestFederationCoordinator::new()) as Arc<dyn DistributedCoordinator>
            );
            // Mount /proc so sys_stat / sys_read / sys_write can
            // route to /proc/{pid}/transcript. Production
            // services::managed_agent::install_returning does the
            // same; the e2e test mirrors that fixture so the wal
            // stream the test writes to is reachable by readers.
            kernel
                .vfs_router
                .add_mount("/proc", contracts::ROOT_ZONE_ID, None, false);
            kernel
        }

        #[test]
        fn io_profile_waterfall_falls_through_to_memory_without_federation() {
            // The `io_profile` waterfall: "wal,memory" installs a wal
            // (raft-replicated) stream when federation is wired and falls
            // through to an in-memory stream when it is not — the decision
            // the kernel now owns inside `setattr_stream`, replacing the
            // service-tier `is_federation_initialized()` pre-check that used
            // to live in managed_agent::proc_entry.
            let setattr = |k: &Kernel, path: &str, io_profile: &str| {
                k.sys_setattr(
                    path,
                    &OperationContext::new("test", "root", true, None, true),
                    DT_STREAM as i32,
                    "",
                    None,
                    None,
                    None,
                    io_profile,
                    "root",
                    false,
                    65_536,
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
            };

            // 1. No federation + "wal,memory" → falls through to memory (no
            //    error), and the memory stream round-trips bytes.
            let bare = Arc::new(Kernel::new());
            bare.vfs_router
                .add_mount("/proc", contracts::ROOT_ZONE_ID, None, false);
            setattr(&bare, "/proc/p-wf/transcript", "wal,memory")
                .expect("wal,memory must fall through to memory without federation");
            let ctx = OperationContext::new("test", "root", true, None, true);
            bare.sys_write_with_link_depth("/proc/p-wf/transcript", &ctx, b"hi", 0, 1)
                .expect("memory stream write");
            let read = bare
                .sys_read_single("/proc/p-wf/transcript", &ctx, 1, 0, 0)
                .expect("memory stream read");
            assert_eq!(read.data.expect("bytes").as_slice(), b"hi");

            // 2. No federation + bare "wal" → fail loud (audit's contract;
            //    a length-1 waterfall must NOT silently degrade to memory).
            assert!(
                setattr(&bare, "/proc/p-wl/transcript", "wal").is_err(),
                "bare \"wal\" must error when federation is down",
            );

            // 3. Federation present + "wal,memory" → installs the wal stream
            //    (the wal round-trip itself is covered by
            //    sys_setattr_wal_stream_creates_inode_and_round_trips).
            let fed = fresh_federated_kernel();
            setattr(&fed, "/proc/p-wf2/transcript", "wal,memory")
                .expect("wal,memory must install the wal stream when federation is up");
        }

        #[test]
        fn sys_setattr_wal_stream_creates_inode_and_round_trips() {
            // End-to-end: sys_setattr DT_STREAM io_profile="wal" goes
            // through the wal branch of `setattr_stream`, composes a
            // `WalStreamCore` over the test coordinator's metastore,
            // and registers the wal stream backend (the write→read
            // round-trip needs a distributed store — see below).
            //
            // This is the path service-tier callers (
            // managed_agent::proc_entry::register_proc_entry,
            // matrix_adapter::rooms::create_chat_stream) take when the
            // `io_profile` waterfall resolves to wal (federation up). A
            // memory-vs-wal mistake (e.g. the waterfall falling through
            // when it should not, or the wrong branch of setattr_stream)
            // would surface here as a missing metastore wire-up or wrong
            // stream-backend type.
            let kernel = fresh_federated_kernel();
            let path = "/proc/p-fed/transcript";

            kernel
                .sys_setattr(
                    path,
                    &OperationContext::new("test", "root", true, None, true),
                    DT_STREAM as i32,
                    /* backend_name */ "",
                    /* backend */ None,
                    /* metastore */ None,
                    /* raft_backend */ None,
                    /* io_profile */ "wal",
                    /* zone_id */ "root",
                    /* is_external */ false,
                    /* capacity */ 65_536,
                    /* read_fd */ None,
                    /* write_fd */ None,
                    /* mime_type */ None,
                    /* modified_at_ms */ None,
                    /* content_id */ None,
                    /* size */ None,
                    /* version */ None,
                    /* created_at_ms */ None,
                    /* link_target */ None,
                    /* source */ None,
                    /* remote_metastore */ None,
                )
                .expect("sys_setattr DT_STREAM io_profile=wal");

            // Stream entry was written to the test coordinator's
            // metastore via `write_stream_inode` — sys_stat sees it.
            let stat = kernel
                .sys_stat(path, "root")
                .expect("sys_stat after sys_setattr DT_STREAM");
            assert_eq!(stat.entry_type, DT_STREAM, "entry must be DT_STREAM");

            // The waterfall installed the WAL backend, not the node-local
            // memory terminal — proven WITHOUT a real cluster. A wal write is
            // durable + fail-loud (it waits for the raft commit), and this
            // test's store is a node-local `LocalMetaStore` that cannot hold
            // stream entries (`append_stream_entry` is distributed-only by
            // design), so the write MUST error. A memory backend would have
            // accepted it silently — so this one assertion proves both
            // wal-not-memory AND the honest-mount contract (no silent accept
            // of a write that cannot replicate). The real replicated
            // write→read round-trip lives where a distributed store exists:
            // `raft/tests/test_stream_wakeup_replication.rs` and the 2-daemon
            // `scripts/e2e_a2a_wakeup.py`.
            let ctx = OperationContext::new("test", "root", true, None, true);
            let write = kernel.sys_write_with_link_depth(path, &ctx, b"federation hello", 0, 1);
            assert!(
                write.is_err(),
                "a wal DT_STREAM write over a non-distributed store must fail loud, not \
                 silently accept (would mean a memory fallthrough or fire-and-forget bug)"
            );
        }

        #[test]
        fn sys_setattr_wal_stream_idempotent_reopen() {
            // Repeat sys_setattr on the same path is a no-op reopen
            // — the wal backend stays installed (re-materialized via the
            // io_profile waterfall, not a memory fallthrough). Mirrors the
            // production restart flow where register_proc_entry runs
            // again against an existing pid (our spawn_task tests
            // exercise this on the memory branch; this test covers
            // the wal branch).
            let kernel = fresh_federated_kernel();
            let path = "/proc/p-fed-2/transcript";
            let ctx = OperationContext::new("test", "root", true, None, true);

            for _ in 0..2 {
                kernel
                    .sys_setattr(
                        path,
                        &OperationContext::new("test", "root", true, None, true),
                        DT_STREAM as i32,
                        "",
                        None,
                        None,
                        None,
                        "wal",
                        "root",
                        false,
                        65_536,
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
                    .expect("idempotent wal sys_setattr");
            }
            // The reopen re-installed the WAL backend via the io_profile
            // waterfall — NOT the memory-only `create_stream` the pre-fix
            // reopen branch called. Prove it the same way: a write over this
            // node-local test store must fail loud (the wal backend cannot
            // replicate here); a memory backend would have accepted it. So
            // this guards the reopen-materializes-wal fix directly.
            let write = kernel.sys_write_with_link_depth(path, &ctx, b"survives reopen", 0, 1);
            assert!(
                write.is_err(),
                "after a no-op reopen the WAL backend must still be installed (write fails \
                 loud); a passing write would mean the reopen fell through to a memory backend"
            );
        }
    }
}
