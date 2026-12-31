//! KernelDispatch — pure Rust dispatch traits + PathTrie.
//!
//! Contains:
//!   - PathResolver: virtual path short-circuit (PRE-DISPATCH phase)
//!   - MutationObserver: fire-and-forget event notification (OBSERVE phase, fsnotify-style)
//!   - FileEvent / FileEventType: kernel I/O event types
//!   - NativeInterceptHook: INTERCEPT hook trait (pre/post syscall interception)
//!   - PathTrie: O(path_depth) lookup (~50ns) for virtual path resolvers

use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;

// ── FileEvent / FileEventType ────────────────────────────────────────
//
// Rust mirror of `nexus.core.file_events.FileEvent` (Python frozen
// dataclass). The struct is constructed by Rust kernel sys_* methods and
// passed to `MutationObserver::on_mutation`. Fields and bitmask positions
// MUST match the Python definitions exactly — see file_events.py and the
// `FILE_EVENT_BIT` table in the same module.
//
// `FileEventType` is `repr(u32)` and the discriminants are exactly the
// bit positions used by `ObserverRegistry::event_mask`. This lets the
// dispatch loop do `(event_type as u32) & mask != 0` directly without a
// lookup table.
//
// Linux analogue: `fsnotify_event` carries a single event-type tag plus
// path metadata; consumers extract what they need.

/// Kernel file-system event type.
///
/// Bit positions are the source of truth — Python's `FILE_EVENT_BIT` table
/// is generated from the same positions. Adding a new variant requires
/// updating both this enum and `nexus.core.file_events.FILE_EVENT_BIT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FileEventType {
    FileWrite = 1 << 0,
    FileDelete = 1 << 1,
    FileRename = 1 << 2,
    MetadataChange = 1 << 3,
    DirCreate = 1 << 4,
    DirDelete = 1 << 5,
    ConflictDetected = 1 << 6,
    FileCopy = 1 << 7,
    Mount = 1 << 8,
    Unmount = 1 << 9,
    /// Distributed-VFS event: kernel received bytes from a non-local
    /// origin during `sys_read` (via `try_remote_fetch`).  The event's
    /// `remote_addr` field carries the opaque origin identifier — kernel
    /// does not interpret it beyond a stable label.  Consumer services
    /// (transport observers, audit, forensics) enrich it with substrate
    /// semantics they own (e.g. Tailscale transport-path, S3 bucket,
    /// IPFS multihash).  See `docs/README §1` on distributed-VFS remote
    /// as a first-class kernel concept.
    RemoteFetch = 1 << 10,
}

impl FileEventType {
    /// Event-type bitmask matching `ObserverRegistry::event_mask` filters.
    #[inline]
    #[allow(dead_code)] // forward-declared for observer mask filtering
    pub(crate) fn bit(self) -> u32 {
        self as u32
    }

    /// Stable string identifier matching the Python `FileEventType` StrEnum
    /// (`FileEventType.FILE_WRITE.value == "file_write"`). The boundary
    /// adapter passes this to Python so reconstructed `FileEvent` objects
    /// have the right `type` field.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            FileEventType::FileWrite => "file_write",
            FileEventType::FileDelete => "file_delete",
            FileEventType::FileRename => "file_rename",
            FileEventType::MetadataChange => "metadata_change",
            FileEventType::DirCreate => "dir_create",
            FileEventType::DirDelete => "dir_delete",
            FileEventType::ConflictDetected => "conflict_detected",
            FileEventType::FileCopy => "file_copy",
            FileEventType::Mount => "mount",
            FileEventType::Unmount => "unmount",
            FileEventType::RemoteFetch => "remote_fetch",
        }
    }
}

/// Bitmask matching `nexus.core.file_events.ALL_FILE_EVENTS`.
///
/// Computed as `(1 << N) - 1` where N is the number of variants. Adding
/// a new variant requires bumping the shift here and in Python.
#[allow(dead_code)]
pub(crate) const ALL_FILE_EVENTS: u32 = (1 << 11) - 1;

/// Kernel file-system event — Rust mirror of `nexus.core.file_events.FileEvent`.
///
/// Constructed by sys_* methods after a successful mutation, then passed
/// to `MutationObserver::on_mutation`.  The struct is `Clone` so that
/// callers who need to retain the event past the observer callback (rare)
/// can own a copy independently of the borrow the dispatcher passes.
///
/// Fields mirror the Python frozen dataclass field-by-field; see
/// `file_events.py`. Optional Python fields map to `Option<T>`. Strings
/// (`event_id`, `timestamp` ISO 8601) are stored as owned `String` so the
/// boundary adapter can clone cheaply.
#[derive(Clone, Debug)]
pub struct FileEvent {
    /// Event type — strongly typed; the boundary adapter converts to the
    /// Python `FileEventType` StrEnum.
    pub event_type: FileEventType,
    /// Primary path (for `file_rename`, this is the *old* path; the new
    /// path lives in `new_path`, mirroring the Python field naming).
    pub path: String,
    /// Kernel namespace partition; `None` for Layer 1 local events.
    pub(crate) zone_id: Option<String>,
    /// ISO 8601 timestamp (kept as string to match Python serialization).
    /// Generated at construction site if not provided.
    pub(crate) timestamp: String,
    /// UUID v4 string — generated at construction site.
    pub(crate) event_id: String,
    /// For renames: the source path is in `path`, destination in `new_path`.
    /// Some test/event consumers also stash a previous path here.
    /// Wired by StreamEventObserver (not yet registered at boot).
    #[allow(dead_code)]
    pub(crate) old_path: Option<String>,
    pub(crate) size: Option<u64>,
    pub(crate) content_id: Option<String>,
    pub(crate) agent_id: Option<String>,
    pub(crate) user_id: Option<String>,
    /// Populated when `event_type == RemoteFetch`: opaque identifier of
    /// the non-local origin the bytes crossed from.  Kernel does NOT
    /// interpret this beyond a stable label — remote substrate layers
    /// (raft peer, S3, IPFS, …) stamp their own address format.
    pub(crate) remote_addr: Option<String>,
    /// Write-specific: file version counter.
    pub(crate) version: Option<u32>,
    /// Write-specific: content generation counter.
    pub(crate) gen: Option<u64>,
    /// Write-specific: True if file was newly created (not overwritten).
    pub(crate) is_new: bool,
    /// Rename-specific: destination path.
    pub(crate) new_path: Option<String>,
    /// Write-specific: previous content hash (for overwrite detection).
    pub(crate) old_content_id: Option<String>,
}

impl FileEvent {
    /// Primary path of the event (rename: old path).  Public accessor
    /// because peer crates (`transport::ipc`) consume `sys_watch`
    /// results without `crate::` access to the raw field.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Kernel namespace partition. Public accessor for the same reason
    /// as `path()` — peer crates (services-tier MutationObservers like
    /// `services::audit::ZoneAuditAutoWire`) need to read the zone an
    /// event belongs to without `crate::` access to the raw field.
    pub fn zone_id(&self) -> Option<&str> {
        self.zone_id.as_deref()
    }

    /// Opaque remote origin for [`FileEventType::RemoteFetch`] events.
    /// Public accessor for peer-crate observer services (e.g.
    /// `services::transport_observer`) that classify substrate-specific
    /// transport semantics per remote address — same accessor pattern
    /// as [`path`](Self::path) / [`zone_id`](Self::zone_id).  `None`
    /// for every other event type.
    pub fn remote_addr(&self) -> Option<&str> {
        self.remote_addr.as_deref()
    }

    /// Byte count for events that carry one (RemoteFetch, FileWrite,
    /// FileCopy, …).  Public accessor for observer services that need
    /// to record throughput metrics from RemoteFetch events without
    /// `crate::` access.
    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Construct a `FileEvent` carrying a zone id. Public helper for
    /// peer-crate observer tests (services-tier MutationObservers
    /// fire `on_mutation` against a constructed event when exercising
    /// the observer body without going through the kernel's full
    /// sys_setattr dispatch path). Production callers go through
    /// `Kernel::dispatch_mutation` which builds the event from an
    /// `OperationContext`.
    pub fn with_zone(event_type: FileEventType, path: impl Into<String>, zone_id: &str) -> Self {
        let mut event = Self::new(event_type, path);
        event.zone_id = Some(zone_id.to_string());
        event
    }

    /// Construct a [`FileEventType::RemoteFetch`] event carrying the
    /// opaque origin identifier + byte count.  Public helper for
    /// peer-crate observer tests (services-tier MutationObservers like
    /// `services::transport_observer`) to synthesize events without
    /// going through the kernel's `try_remote_fetch` code path.  Same
    /// visibility rationale as [`with_zone`](Self::with_zone).
    pub fn remote_fetch(
        path: impl Into<String>,
        remote_addr: impl Into<String>,
        size: u64,
    ) -> Self {
        let mut event = Self::new(FileEventType::RemoteFetch, path);
        event.remote_addr = Some(remote_addr.into());
        event.size = Some(size);
        event
    }

    /// Serialize to compact JSON for DT_STREAM / audit trail.
    ///
    /// Uses `serde_json` so arbitrary control characters in path/new_path
    /// (e.g. `\n`, `\0`) produce valid JSON (§ review fix #6). Unset
    /// `Option` fields are omitted to match the previous wire shape; scalar
    /// fields continue to use the compact ordering the Python parsers expect.
    ///
    /// Called by StreamEventObserver (not yet registered at boot).
    #[allow(dead_code)]
    pub(crate) fn to_json(&self) -> String {
        let mut map = serde_json::Map::with_capacity(12);
        map.insert(
            "type".to_string(),
            serde_json::Value::String(self.event_type.as_str().to_string()),
        );
        map.insert(
            "path".to_string(),
            serde_json::Value::String(self.path.clone()),
        );
        map.insert(
            "event_id".to_string(),
            serde_json::Value::String(self.event_id.clone()),
        );
        map.insert(
            "timestamp".to_string(),
            serde_json::Value::String(self.timestamp.clone()),
        );
        if let Some(ref v) = self.zone_id {
            map.insert("zone_id".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.agent_id {
            map.insert("agent_id".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.user_id {
            map.insert("user_id".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.content_id {
            map.insert(
                "content_id".to_string(),
                serde_json::Value::String(v.clone()),
            );
        }
        if let Some(v) = self.size {
            map.insert("size".to_string(), serde_json::Value::from(v));
        }
        if let Some(v) = self.version {
            map.insert("version".to_string(), serde_json::Value::from(v));
        }
        if let Some(v) = self.gen {
            map.insert("gen".to_string(), serde_json::Value::from(v));
        }
        if self.is_new {
            map.insert("is_new".to_string(), serde_json::Value::Bool(true));
        }
        if let Some(ref v) = self.old_path {
            map.insert("old_path".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.new_path {
            map.insert("new_path".to_string(), serde_json::Value::String(v.clone()));
        }
        if let Some(ref v) = self.remote_addr {
            map.insert(
                "remote_addr".to_string(),
                serde_json::Value::String(v.clone()),
            );
        }
        serde_json::to_string(&serde_json::Value::Object(map))
            .unwrap_or_else(|_| String::from("{\"error\":\"serialization failed\"}"))
    }

    /// Minimal-constructor convenience for sys_* call sites that only
    /// know `(type, path, zone_id)`. Auto-generates `event_id` and
    /// `timestamp`. Other fields default to None / false.
    pub(crate) fn new(event_type: FileEventType, path: impl Into<String>) -> Self {
        Self {
            event_type,
            path: path.into(),
            zone_id: None,
            timestamp: now_iso8601(),
            event_id: new_event_id(),
            old_path: None,
            size: None,
            content_id: None,
            agent_id: None,
            user_id: None,
            remote_addr: None,
            version: None,
            gen: None,
            is_new: false,
            new_path: None,
            old_content_id: None,
        }
    }
}

/// Generate a UUID v4 string matching Python `str(uuid.uuid4())`.
///
/// Uses `uuid` crate (already a transitive dep via redb). Kept private to
/// the dispatch module so callers always go through `FileEvent::new`.
fn new_event_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// ISO 8601 timestamp with `+00:00` UTC suffix matching Python
/// `datetime.now(UTC).isoformat()` exactly.
///
/// Note: we pass `use_z=false` to chrono so the suffix is `+00:00`, not
/// `Z`. Python's `datetime.isoformat()` always uses the `+HH:MM` form;
/// the boundary adapter passes this string directly to Python where it
/// must round-trip through `datetime.fromisoformat()`.
fn now_iso8601() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

/// PRE-DISPATCH resolver — virtual path short-circuit.
///
/// Rust equivalent of Python `VFSPathResolver`.
/// Returns Some(content) to claim the path, None to pass through.
///
/// Visibility is `pub` so peer crates (e.g.
/// `services::agents::status_resolver`) can impl this trait. Same
/// in-tree Rust API model as `NativeInterceptHook` — not an ABI, just
/// a kernel API surface for in-tree services.
pub trait PathResolver: Send + Sync {
    fn try_read(&self, path: &str) -> Option<Vec<u8>>;
    fn try_write(&self, path: &str, content: &[u8]) -> Option<()>;
    fn try_delete(&self, path: &str) -> Option<()>;
}

/// OBSERVE mutation observer — fire-and-forget event notification.
///
/// Rust equivalent of Python `VFSObserver`. Receives a frozen
/// `FileEvent` after every successful mutation. Never aborts: the
/// dispatcher catches and logs any panic.
///
/// Contract: OBSERVE is fire-and-forget in error semantics — a panic
/// or Err from `on_mutation` is caught + logged by
/// [`Kernel::dispatch_observers`] and never aborts the caller's
/// syscall.  **Dispatch is INLINE on the caller thread** (see
/// `kernel/observability.rs::dispatch_observers` — the historical
/// ThreadPool has been retired; `flush_observers` is a no-op kept only
/// for test-side API compat).  Implementations MUST therefore stay
/// fast (atomic ops, lock-free reads, no I/O) — anything the observer
/// does adds directly to the syscall hot-path latency.  Observers
/// needing causal ordering or sync blocking on the syscall return
/// path belong in INTERCEPT POST, not OBSERVE.
pub trait MutationObserver: Send + Sync {
    fn on_mutation(&self, event: &FileEvent);
}

// ── Permission types (§13) ───────────────────────────────────────────
//
// `Permission` is the enum a `PermissionProvider::check` implementation
// reads to decide the requested operation kind.  The kernel gate
// (`Kernel::check_permission` / `check_permission_with_route`) forwards
// this to whichever provider is installed in the kernel's slot; the
// kernel itself holds zero authorization logic.
//
// Impls of `PermissionProvider` live in the `permission` crate (rlib,
// composition-root wired).  See the `permission` crate's top-level
// docstring for the 1-slot + composition contract.

/// Permission type — Read, Write, or Traverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Read,
    Write,
    Traverse,
}

impl Permission {
    /// String representation matching Python `Permission.READ.value`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "READ",
            Self::Write => "WRITE",
            Self::Traverse => "TRAVERSE",
        }
    }
}

/// Authorization policy the kernel gate consults on every `sys_*` call.
///
/// The kernel holds ONE `Arc<dyn PermissionProvider>` slot (see
/// `Kernel::set_permission_provider`).  Multi-policy stacks (zone
/// perms with ReBAC and role added, etc.) are composed as a single
/// impl that fans out to sub-policies internally — the kernel does not
/// maintain a multi-provider registry.  See the `permission` crate's
/// top-level docstring for the composition model.
///
/// Contract:
///
/// * Return `Ok(())` for allow, `Err(KernelError::PermissionDenied(_))`
///   for deny.  Any other error is treated as an internal policy
///   failure and equally denies.
/// * `route` is the mount that owns `path`, and `route.zone_id` the zone
///   whose policy decides. The gate (`check_permission_with_route`) takes
///   it from the syscall body or selects it, so `None` says that no mount
///   covers the path and an impl never selects a route of its own.
/// * Runs on every syscall on gate-armed profiles. Checks must use the
///   current identity, grants, owning zone and requested permission;
///   the hot-path budget is on the order of hundreds of nanoseconds.
pub trait PermissionProvider: Send + Sync {
    fn check(
        &self,
        path: &str,
        route: Option<&crate::core::vfs_router::RouteResult>,
        permission: Permission,
        ctx: &crate::kernel::OperationContext,
    ) -> Result<(), crate::kernel::KernelError>;

    /// Authorize a read whose terminal storage route belongs to a different member.
    /// Only a provider which can decide from the confirmed owning zone may allow it.
    fn check_published_read(
        &self,
        path: &str,
        _owner_zone: &str,
        _ctx: &crate::kernel::OperationContext,
    ) -> Result<(), crate::kernel::KernelError> {
        Err(crate::kernel::KernelError::PermissionDenied(format!(
            "policy requires a local storage route for {path}"
        )))
    }
}

// ── INTERCEPT hook context structs (§11) ─────────────────────────────
//
// Pure Rust hook context structs used by the NativeInterceptHook trait.

/// Caller identity extracted from OperationContext.
#[derive(Debug, Clone, Default)]
pub struct HookIdentity {
    pub user_id: String,
    pub zone_id: String,
    pub agent_id: String,
    pub is_admin: bool,
}

impl From<&crate::kernel::OperationContext> for HookIdentity {
    fn from(ctx: &crate::kernel::OperationContext) -> Self {
        Self {
            user_id: ctx.user_id.clone(),
            zone_id: ctx.zone_id.clone(),
            agent_id: ctx.agent_id.clone().unwrap_or_default(),
            is_admin: ctx.is_admin,
        }
    }
}

/// ReadHookContext — pre/post read intercept.
#[derive(Debug, Clone)]
pub struct ReadHookCtx {
    pub path: String,
    pub identity: HookIdentity,
    pub content: Option<Vec<u8>>,
    pub content_id: Option<String>,
}

/// WriteHookContext — pre/post write intercept.
#[derive(Debug, Clone)]
pub struct WriteHookCtx {
    pub path: String,
    pub identity: HookIdentity,
    /// Both pre- and post-hook: empty vec. Hooks that inspect write content
    /// (e.g. DLP) must opt in explicitly — no content is ever cloned here.
    /// Use `size_bytes` for byte-count metadata in post-hook context.
    pub content: Vec<u8>,
    pub is_new_file: bool,
    pub content_id: Option<String>,
    pub new_version: u64,
    /// Populated in post-hook context; None in pre-hook.
    pub size_bytes: Option<u64>,
}

/// DeleteHookContext — pre/post delete intercept.
#[derive(Debug, Clone)]
pub struct DeleteHookCtx {
    pub path: String,
    pub identity: HookIdentity,
}

/// RenameHookContext — pre/post rename intercept.
#[derive(Debug, Clone)]
pub struct RenameHookCtx {
    pub old_path: String,
    pub new_path: String,
    pub identity: HookIdentity,
    pub is_directory: bool,
}

/// Enum dispatching all hook context types for the InterceptHook trait.
///
/// Only the syscalls that actually construct a `HookContext` carry a
/// variant — `sys_read` / `sys_write` / `sys_unlink` / `sys_rename`.
/// mkdir / rmdir / copy / stat / access / write_batch never dispatched
/// native hooks, so their context variants were removed (YAGNI).
#[derive(Debug, Clone)]
pub enum HookContext {
    Read(ReadHookCtx),
    Write(WriteHookCtx),
    Delete(DeleteHookCtx),
    Rename(RenameHookCtx),
}

impl HookContext {
    /// Extract the path from any context variant.
    pub fn path(&self) -> &str {
        match self {
            Self::Read(c) => &c.path,
            Self::Write(c) => &c.path,
            Self::Delete(c) => &c.path,
            Self::Rename(c) => &c.old_path,
        }
    }

    /// Extract identity from any context variant.
    pub fn identity(&self) -> &HookIdentity {
        match self {
            Self::Read(c) => &c.identity,
            Self::Write(c) => &c.identity,
            Self::Delete(c) => &c.identity,
            Self::Rename(c) => &c.identity,
        }
    }
}

// ── INTERCEPT hook trait (§11) ───────────────────────────────────────

/// Outcome of a pre-intercept call. `Pass` lets the operation proceed
/// unchanged; `Replace(bytes)` substitutes the bytes for the original
/// write content before the backend sees it. Replacement is only
/// meaningful for write contexts — read / delete / rename ignore the
/// replacement bytes (the caller dispatching those ops drops the
/// result).
#[derive(Debug, Clone)]
pub enum HookOutcome {
    Pass,
    Replace(Vec<u8>),
}

/// Final input to a WAL append. A hook may refuse these bytes, never
/// rewrite them. The request ID is borrowed only for the local decision.
pub struct WalAppend<'a> {
    pub path: &'a str,
    pub retention: u64,
    pub agent: Option<&'a str>,
    pub data: &'a [u8],
    pub request_id: Option<&'a [u8]>,
}

/// INTERCEPT hook — called before/after each syscall.
///
/// Pre-hooks can abort by returning Err (message becomes PermissionError).
/// Post-hooks are fire-and-forget (errors logged, never abort).
///
/// Default implementation: no-op for all operations.
///
/// `pub` so peer crates (services::audit, services::permission, …)
/// implement this trait and register their concrete hooks via
/// [`Kernel::register_native_hook`]. Same in-tree Rust API model as
/// Linux LSM's `security_add_hooks` — a kernel API surface for
/// in-tree kernel modules.
///
/// ## Contract — `/__sys__/` self-exclusion
///
/// `register_native_hook` is global (LSM-style — no path filter at
/// registration time), so every implementor's `on_pre` / `on_post`
/// receives every path the kernel sees. Hooks whose body does any
/// `sys_read` / `sys_write` (e.g. AuditHook writing to its audit
/// stream, PermissionHook reloading its ReBAC namespace) MUST
/// short-circuit at the top of `on_pre` / `on_post` for paths under
/// [`contracts::SYSTEM_PATH_PREFIX`] (`/__sys__/`):
///
/// ```ignore
/// fn on_pre(&self, ctx: &HookContext) -> Result<HookOutcome, String> {
///     if contracts::is_system_path(ctx.path()) {
///         return Ok(HookOutcome::Pass);
///     }
///     // ... real hook logic
/// }
/// ```
///
/// Mirrors the Python `PermissionHook._is_system_path()` contract
/// (10+ callsites, introduced after the PR #3890 CI hang
/// investigation). Without the guard, a hook reading its own
/// `/__sys__/...` config inside `on_pre` re-enters the same hook,
/// re-reads, re-enters … unbounded recursion.
///
/// Path-pattern-bound hooks that don't touch `/__sys__/` paths
/// logic-wise (e.g. `MailboxStampingHook` keying off
/// `/transcript`, `WorkspaceBoundaryHook` keying off
/// `/proc/{pid}/workspace/`) still add the explicit check —
/// defense-in-depth and uniform contract enforcement.
pub trait NativeInterceptHook: Send + Sync {
    fn name(&self) -> &str;

    /// Pre-intercept: return `Err` to abort, `Ok(HookOutcome::Pass)`
    /// to proceed unchanged, or `Ok(HookOutcome::Replace(bytes))` to
    /// substitute the write content.
    ///
    /// `Replace` is honoured on EVERY write path, not just `sys_write`:
    /// all of them funnel through
    /// [`Kernel::apply_mutating_write_hooks`](crate::kernel::Kernel::apply_mutating_write_hooks)
    /// and each applies `replacement.as_deref().unwrap_or(data)` —
    /// `sys_write` and `write_batch` (DT_FILE), `stream_write_nowait`
    /// (DT_STREAM), `pipe_write_nowait` (DT_PIPE). A rewrite therefore
    /// cannot be bypassed by picking a different write RPC, which is the
    /// property a content gate needs; in particular a rewrite DOES apply
    /// to the replicated A2A transcript, which is a DT_STREAM.
    ///
    /// When several hooks rewrite the same path they compose in
    /// registration order — see [`NativeHookRegistry::dispatch_pre`].
    fn on_pre(&self, _ctx: &HookContext) -> Result<HookOutcome, String> {
        Ok(HookOutcome::Pass)
    }

    /// Check a nonempty append after authorization and all content hooks.
    /// The path and retention belong to the backend receiving the bytes.
    /// Use only the supplied facts. No I/O or reentry under the registry lock.
    fn check_wal_append(&self, _append: &WalAppend<'_>) -> Result<(), &'static str> {
        Ok(())
    }

    /// Post-intercept: fire-and-forget after operation completes.
    fn on_post(&self, _ctx: &HookContext) {}

    /// Path-suffixes this hook rewrites write content for. Empty
    /// (default) means the hook is accept/reject only — the
    /// dispatcher will pass `WriteHookCtx::content = vec![]` and
    /// never honour `Replace`. A non-empty slice opts the hook in to
    /// content rewriting; the dispatcher clones the real bytes into
    /// the context only when at least one registered hook declares a
    /// suffix that matches the write path.
    ///
    /// A SLICE rather than one suffix because a rename of a hooked
    /// path is necessarily a migration window, not an instant: the
    /// writers live in another repo and pin this one by revision, so
    /// the old and the new leaf must both be honoured until the
    /// release chain has carried the new one everywhere. With a
    /// single suffix that window is inexpressible, and the tempting
    /// workarounds are both wrong: registering the same hook twice
    /// gives two entries the same `name()`, so `unregister` removes
    /// only one and silently leaves the other armed, while reaching
    /// for a shorter common suffix widens the clone gate to
    /// unrelated paths.
    fn mutating_path_suffixes(&self) -> &'static [&'static str] {
        &[]
    }
}

// ── TrieNode ──────────────────────────────────────────────────────────

/// Internal trie node — one per path segment.
struct TrieNode {
    /// Literal segment children.
    children: HashMap<String, TrieNode>,
    /// Wildcard child (`{}` matches any single segment).
    wildcard: Option<Box<TrieNode>>,
    /// Resolver index if this node terminates a pattern.
    resolver_idx: Option<usize>,
}

impl TrieNode {
    fn new() -> Self {
        Self {
            children: HashMap::new(),
            wildcard: None,
            resolver_idx: None,
        }
    }

    fn is_empty(&self) -> bool {
        self.children.is_empty() && self.wildcard.is_none() && self.resolver_idx.is_none()
    }

    /// Recursive lookup — literal match takes priority over wildcard.
    fn lookup(&self, segments: &[&str]) -> Option<usize> {
        if segments.is_empty() {
            return self.resolver_idx;
        }
        let seg = segments[0];
        let rest = &segments[1..];

        // Literal first (more specific)
        if let Some(child) = self.children.get(seg) {
            if let Some(idx) = child.lookup(rest) {
                return Some(idx);
            }
        }
        // Wildcard fallback
        if let Some(ref wc) = self.wildcard {
            if let Some(idx) = wc.lookup(rest) {
                return Some(idx);
            }
        }
        None
    }

    /// Insert a pattern.  Segments consumed left-to-right.
    fn insert(&mut self, segments: &[&str], resolver_idx: usize) {
        if segments.is_empty() {
            self.resolver_idx = Some(resolver_idx);
            return;
        }
        let seg = segments[0];
        let rest = &segments[1..];

        if seg == "{}" {
            if self.wildcard.is_none() {
                self.wildcard = Some(Box::new(TrieNode::new()));
            }
            self.wildcard
                .as_deref_mut()
                .unwrap()
                .insert(rest, resolver_idx);
        } else {
            self.children
                .entry(seg.to_string())
                .or_insert_with(TrieNode::new)
                .insert(rest, resolver_idx);
        }
    }

    /// Remove a pattern.  Returns `true` if this node is now empty (prune hint).
    fn remove(&mut self, segments: &[&str]) -> bool {
        if segments.is_empty() {
            self.resolver_idx = None;
            return self.is_empty();
        }
        let seg = segments[0];
        let rest = &segments[1..];

        if seg == "{}" {
            let child_empty = self
                .wildcard
                .as_deref_mut()
                .map(|wc| wc.remove(rest))
                .unwrap_or(false);
            if child_empty {
                self.wildcard = None;
            }
        } else {
            let child_empty = self
                .children
                .get_mut(seg)
                .map(|child| child.remove(rest))
                .unwrap_or(false);
            if child_empty {
                self.children.remove(seg);
            }
        }
        self.is_empty()
    }
}

// ── Trie (owned directly by Kernel) ─────────────────────────────────

pub(crate) struct Trie {
    root: RwLock<TrieNode>,
    patterns: RwLock<HashMap<usize, String>>,
}

impl Trie {
    pub(crate) fn new() -> Self {
        Self {
            root: RwLock::new(TrieNode::new()),
            patterns: RwLock::new(HashMap::new()),
        }
    }

    /// Lookup a concrete path.  Returns resolver index or None.
    pub(crate) fn lookup(&self, path: &str) -> Option<usize> {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        self.root.read().lookup(&segments)
    }

    /// Register a path pattern with a resolver index.
    pub(crate) fn register(&self, pattern: &str, resolver_idx: usize) -> Result<(), String> {
        let mut patterns = self.patterns.write();
        if patterns.contains_key(&resolver_idx) {
            return Err(format!("resolver_idx {} already registered", resolver_idx));
        }
        let segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
        self.root.write().insert(&segments, resolver_idx);
        patterns.insert(resolver_idx, pattern.to_string());
        Ok(())
    }

    /// Remove a resolver by index.  Returns true if found.
    pub(crate) fn unregister(&self, resolver_idx: usize) -> bool {
        let pattern = match self.patterns.write().remove(&resolver_idx) {
            Some(p) => p,
            None => return false,
        };
        let segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
        self.root.write().remove(&segments);
        true
    }

    /// Number of registered patterns. SSOT is `patterns` — `trie_len()` is
    /// diagnostics-only (Kernel accessor for tests/introspection), not on
    /// any hot path, so reading the HashMap length directly avoids
    /// keeping a parallel atomic in sync.
    pub(crate) fn len(&self) -> usize {
        self.patterns.read().len()
    }
}

// ── ObserverRegistry — pure Rust observer dispatch ─────────────────────

/// Observer entry.
///
/// Stores `Arc<dyn MutationObserver>` so the dispatcher can hand each
/// matching observer a cheap trait-object clone.  `event_mask` bitmask
/// matching happens without external dependency.
struct ObserverEntry {
    observer: Arc<dyn MutationObserver>,
    name: String,
    event_mask: u32,
}

/// Pure Rust observer registry — event-type bitmask filtering lock-free.
///
/// Single dispatch path for all OBSERVE-phase observers. The trait
/// `MutationObserver` takes `&FileEvent`.
///
/// OBSERVE is fire-and-forget by definition — observers needing causal
/// ordering or sync blocking belong in INTERCEPT POST, not OBSERVE.
pub(crate) struct ObserverRegistry {
    observers: Vec<ObserverEntry>,
}

impl ObserverRegistry {
    pub(crate) fn new() -> Self {
        Self {
            observers: Vec::new(),
        }
    }

    /// Register an observer with its event-type bitmask.
    pub(crate) fn register(
        &mut self,
        observer: Arc<dyn MutationObserver>,
        name: String,
        event_mask: u32,
    ) {
        self.observers.push(ObserverEntry {
            observer,
            name,
            event_mask,
        });
    }

    /// Unregister by name (identity is not available for trait objects).
    /// Returns true if a registration with that name was removed.
    pub(crate) fn unregister(&mut self, name: &str) -> bool {
        if let Some(pos) = self.observers.iter().position(|e| e.name == name) {
            self.observers.remove(pos);
            return true;
        }
        false
    }

    /// Return clones of all observers whose event_mask matches `event.event_type`.
    ///
    /// The dispatch loop (`Kernel::dispatch_observers`) submits each
    /// clone to the OBSERVE ThreadPool. Returning Arc clones lets the
    /// pool borrow the registry lock for the minimum possible time —
    /// the caller releases the lock before doing any per-observer work.
    pub(crate) fn matching(&self, event_type_bit: u32) -> Vec<Arc<dyn MutationObserver>> {
        self.observers
            .iter()
            .filter(|e| e.event_mask & event_type_bit != 0)
            .map(|e| Arc::clone(&e.observer))
            .collect()
    }

    pub(crate) fn count(&self) -> usize {
        self.observers.len()
    }
}

// ── NativeHookRegistry ────────────────────────────────────────────────
//
// Pure Rust hook dispatch for in-process Rust services. Stores
// `Box<dyn NativeInterceptHook>` in a Vec so the dispatch loop fans
// out without any allocation in the steady state.

struct NativeHookEntry {
    hook: Box<dyn NativeInterceptHook>,
}

pub(crate) struct NativeHookRegistry {
    hooks: Vec<NativeHookEntry>,
    /// Suffixes declared by registered mutating hooks (via
    /// `NativeInterceptHook::mutating_path_suffixes`). Populated on
    /// register; consulted by `has_mutating_match` so the kernel can
    /// decide whether to clone write content into `WriteHookCtx`. An
    /// empty Vec is the steady state today (no mutating hooks
    /// registered) — the call site short-circuits before any path
    /// comparison.
    mutating_suffixes: Vec<&'static str>,
}

impl NativeHookRegistry {
    pub(crate) fn new() -> Self {
        Self {
            hooks: Vec::new(),
            mutating_suffixes: Vec::new(),
        }
    }

    pub(crate) fn register(&mut self, hook: Box<dyn NativeInterceptHook>) {
        self.mutating_suffixes
            .extend_from_slice(hook.mutating_path_suffixes());
        self.hooks.push(NativeHookEntry { hook });
    }

    /// Unregister a hook by name. Returns true if found.
    /// Also rebuilds the `mutating_suffixes` cache.
    pub(crate) fn unregister(&mut self, name: &str) -> bool {
        if let Some(pos) = self.hooks.iter().position(|e| e.hook.name() == name) {
            self.hooks.remove(pos);
            // Rebuild mutating_suffixes from remaining hooks
            self.mutating_suffixes = self
                .hooks
                .iter()
                .flat_map(|e| e.hook.mutating_path_suffixes())
                .copied()
                .collect();
            return true;
        }
        false
    }

    /// Dispatch pre-hooks. Returns Err on first abort, otherwise the
    /// content the hook chain produced (`None` = nobody rewrote).
    ///
    /// Mutating hooks **compose**: each hook sees the bytes the previous
    /// one produced, not the caller's original. Without that threading
    /// the chain is last-writer-wins, and the loss is silent — two hooks
    /// claiming the same suffix each return `Replace` against the same
    /// input, the second overwrites the first, and no error surfaces
    /// anywhere. That is a correctness trap for exactly the pairing this
    /// seam exists to allow: the A2A `from` stamp and a content gate both
    /// key off `*/transcript`, so an unthreaded chain would drop the
    /// identity guarantee or the gate's rewrite depending only on
    /// registration order.
    ///
    /// The rebuild is confined to the mutating case. A hook that returns
    /// `Pass` leaves `replacement` `None` and costs nothing, and a path no
    /// mutating hook claimed never produces a `Replace` at all — the
    /// `has_mutating_match` clone gate left `content` empty, so hooks
    /// short-circuit on it.
    pub(crate) fn dispatch_pre(&self, ctx: &HookContext) -> Result<Option<Vec<u8>>, String> {
        let mut replacement: Option<Vec<u8>> = None;
        for entry in &self.hooks {
            // Hand this hook the chain's current bytes. Only a write
            // context carries content, so nothing else is ever rebuilt.
            let chained = match (&replacement, ctx) {
                (Some(bytes), HookContext::Write(c)) => {
                    let mut c = c.clone();
                    c.content = bytes.clone();
                    Some(HookContext::Write(c))
                }
                _ => None,
            };
            match entry.hook.on_pre(chained.as_ref().unwrap_or(ctx))? {
                HookOutcome::Pass => {}
                HookOutcome::Replace(bytes) => replacement = Some(bytes),
            }
        }
        Ok(replacement)
    }

    pub(crate) fn check_wal_append(&self, append: &WalAppend<'_>) -> Result<(), &'static str> {
        self.hooks
            .iter()
            .try_for_each(|entry| entry.hook.check_wal_append(append))
    }

    /// Dispatch post-hooks (fire-and-forget).
    pub(crate) fn dispatch_post(&self, ctx: &HookContext) {
        for entry in &self.hooks {
            entry.hook.on_post(ctx);
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.hooks.len()
    }

    /// Returns true when at least one registered hook declared a
    /// mutating path suffix that matches `path`. Cheap (linear scan
    /// over a Vec that today has at most a handful of entries); the
    /// steady state (no mutating hooks) returns false on the
    /// empty-Vec check before any string comparison.
    pub(crate) fn has_mutating_match(&self, path: &str) -> bool {
        self.mutating_suffixes
            .iter()
            .any(|suffix| path.ends_with(suffix))
    }
}

// ── Tests (TrieNode only) ────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: parse pattern into segments and insert into root node.
    fn insert(root: &mut TrieNode, pattern: &str, idx: usize) {
        let segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
        root.insert(&segs, idx);
    }

    /// Helper: parse path into segments and lookup in root node.
    fn find(root: &TrieNode, path: &str) -> Option<usize> {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        root.lookup(&segs)
    }

    /// Helper: parse pattern into segments and remove from root node.
    fn del(root: &mut TrieNode, pattern: &str) {
        let segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
        root.remove(&segs);
    }

    #[test]
    fn test_basic_literal_pattern() {
        let mut root = TrieNode::new();
        insert(&mut root, "/.tasks/status", 0);
        assert_eq!(find(&root, "/.tasks/status"), Some(0));
        assert_eq!(find(&root, "/.tasks/other"), None);
        assert_eq!(find(&root, "/foo"), None);
    }

    #[test]
    fn test_wildcard_pattern() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        assert_eq!(find(&root, "/myzone/proc/123/status"), Some(0));
        assert_eq!(find(&root, "/other/proc/abc/status"), Some(0));
        assert_eq!(find(&root, "/zone/proc/pid/other"), None);
        assert_eq!(find(&root, "/zone/notproc/pid/status"), None);
    }

    #[test]
    fn test_task_agent_pattern() {
        let mut root = TrieNode::new();
        insert(&mut root, "/.tasks/tasks/{}/agent/status", 1);
        assert_eq!(find(&root, "/.tasks/tasks/t42/agent/status"), Some(1));
        assert_eq!(find(&root, "/.tasks/tasks/abc-def/agent/status"), Some(1));
        assert_eq!(find(&root, "/.tasks/tasks/t42/agent/other"), None);
    }

    #[test]
    fn test_multiple_patterns() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        insert(&mut root, "/.tasks/tasks/{}/agent/status", 1);
        assert_eq!(find(&root, "/z/proc/p1/status"), Some(0));
        assert_eq!(find(&root, "/.tasks/tasks/t1/agent/status"), Some(1));
        assert_eq!(find(&root, "/random/path"), None);
    }

    #[test]
    fn test_literal_priority_over_wildcard() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        insert(&mut root, "/.tasks/proc/{}/status", 1);
        assert_eq!(find(&root, "/.tasks/proc/p1/status"), Some(1));
        assert_eq!(find(&root, "/zone/proc/p1/status"), Some(0));
    }

    #[test]
    fn test_unregister_existing() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        assert_eq!(find(&root, "/z/proc/p/status"), Some(0));
        del(&mut root, "/{}/proc/{}/status");
        assert_eq!(find(&root, "/z/proc/p/status"), None);
        assert!(root.is_empty());
    }

    #[test]
    fn test_unregister_preserves_other_patterns() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        insert(&mut root, "/.tasks/tasks/{}/agent/status", 1);
        del(&mut root, "/{}/proc/{}/status");
        assert_eq!(find(&root, "/z/proc/p/status"), None);
        assert_eq!(find(&root, "/.tasks/tasks/t1/agent/status"), Some(1));
    }

    #[test]
    fn test_re_insert_after_remove() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        del(&mut root, "/{}/proc/{}/status");
        insert(&mut root, "/{}/sysfs/{}/info", 7);
        assert_eq!(find(&root, "/z/sysfs/dev/info"), Some(7));
        assert_eq!(find(&root, "/z/proc/p/status"), None);
    }

    #[test]
    fn test_root_path() {
        let root = TrieNode::new();
        assert_eq!(find(&root, "/"), None);
    }

    #[test]
    fn test_empty_path() {
        let root = TrieNode::new();
        assert_eq!(find(&root, ""), None);
    }

    #[test]
    fn test_trailing_slash_ignored() {
        let mut root = TrieNode::new();
        insert(&mut root, "/a/b/c", 0);
        assert_eq!(find(&root, "/a/b/c/"), Some(0));
        assert_eq!(find(&root, "/a/b/c"), Some(0));
    }

    #[test]
    fn test_segment_count_mismatch() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        assert_eq!(find(&root, "/zone/proc"), None);
        assert_eq!(find(&root, "/zone/proc/pid/status/extra"), None);
    }

    #[test]
    fn test_unicode_segments() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/proc/{}/status", 0);
        assert_eq!(find(&root, "/日本語/proc/进程/status"), Some(0));
    }

    #[test]
    fn test_single_segment_pattern() {
        let mut root = TrieNode::new();
        insert(&mut root, "/health", 0);
        assert_eq!(find(&root, "/health"), Some(0));
        assert_eq!(find(&root, "/other"), None);
    }

    #[test]
    fn test_all_wildcards() {
        let mut root = TrieNode::new();
        insert(&mut root, "/{}/{}/{}", 0);
        assert_eq!(find(&root, "/a/b/c"), Some(0));
        assert_eq!(find(&root, "/a/b"), None);
        assert_eq!(find(&root, "/a/b/c/d"), None);
    }

    #[test]
    fn test_trie_register_and_lookup() {
        let trie = Trie::new();
        trie.register("/{}/proc/{}/status", 42).unwrap();
        assert_eq!(trie.lookup("/zone/proc/123/status"), Some(42));
        assert_eq!(trie.lookup("/missing"), None);
        assert_eq!(trie.len(), 1);
    }

    #[test]
    fn test_trie_unregister() {
        let trie = Trie::new();
        trie.register("/{}/proc/{}/status", 0).unwrap();
        assert!(trie.unregister(0));
        assert_eq!(trie.lookup("/z/proc/p/status"), None);
        assert_eq!(trie.len(), 0);
    }

    #[test]
    fn test_trie_duplicate_idx_error() {
        let trie = Trie::new();
        trie.register("/a", 0).unwrap();
        assert!(trie.register("/b", 0).is_err());
    }

    // ── FileEvent / FileEventType bit-position mirror tests ───────────
    //
    // These assertions are the load-bearing contract that Rust observers
    // see exactly the same event bits as the Python `FILE_EVENT_BIT`
    // table. If a new event type is added on either side, both tables
    // must be updated together — a mismatch will silently mis-route
    // events, so we pin the values explicitly here.

    #[test]
    fn test_file_event_type_bit_positions_match_python() {
        assert_eq!(FileEventType::FileWrite.bit(), 1 << 0);
        assert_eq!(FileEventType::FileDelete.bit(), 1 << 1);
        assert_eq!(FileEventType::FileRename.bit(), 1 << 2);
        assert_eq!(FileEventType::MetadataChange.bit(), 1 << 3);
        assert_eq!(FileEventType::DirCreate.bit(), 1 << 4);
        assert_eq!(FileEventType::DirDelete.bit(), 1 << 5);
        assert_eq!(FileEventType::ConflictDetected.bit(), 1 << 6);
        assert_eq!(FileEventType::FileCopy.bit(), 1 << 7);
        assert_eq!(FileEventType::Mount.bit(), 1 << 8);
        assert_eq!(FileEventType::Unmount.bit(), 1 << 9);
        assert_eq!(FileEventType::RemoteFetch.bit(), 1 << 10);
    }

    #[test]
    fn test_all_file_events_mask() {
        // Must equal `nexus.core.file_events.ALL_FILE_EVENTS == (1 << 11) - 1`.
        assert_eq!(ALL_FILE_EVENTS, 0x7FF);
        // Every variant bit must be present in the all-mask.
        let bits = [
            FileEventType::FileWrite.bit(),
            FileEventType::FileDelete.bit(),
            FileEventType::FileRename.bit(),
            FileEventType::MetadataChange.bit(),
            FileEventType::DirCreate.bit(),
            FileEventType::DirDelete.bit(),
            FileEventType::ConflictDetected.bit(),
            FileEventType::FileCopy.bit(),
            FileEventType::Mount.bit(),
            FileEventType::Unmount.bit(),
            FileEventType::RemoteFetch.bit(),
        ];
        let or_all: u32 = bits.iter().fold(0, |acc, b| acc | b);
        assert_eq!(or_all, ALL_FILE_EVENTS);
    }

    #[test]
    fn test_file_event_type_str_matches_python_strenum() {
        // String values must match Python `FileEventType(StrEnum)` `.value`
        // (`src/nexus/core/file_events.py`) — these strings cross the
        // gRPC boundary verbatim and feed into the reconstructed
        // Python `FileEvent`.
        assert_eq!(FileEventType::FileWrite.as_str(), "file_write");
        assert_eq!(FileEventType::FileDelete.as_str(), "file_delete");
        assert_eq!(FileEventType::FileRename.as_str(), "file_rename");
        assert_eq!(FileEventType::MetadataChange.as_str(), "metadata_change");
        assert_eq!(FileEventType::DirCreate.as_str(), "dir_create");
        assert_eq!(FileEventType::DirDelete.as_str(), "dir_delete");
        assert_eq!(
            FileEventType::ConflictDetected.as_str(),
            "conflict_detected"
        );
        assert_eq!(FileEventType::FileCopy.as_str(), "file_copy");
        assert_eq!(FileEventType::Mount.as_str(), "mount");
        assert_eq!(FileEventType::Unmount.as_str(), "unmount");
        assert_eq!(FileEventType::RemoteFetch.as_str(), "remote_fetch");
    }

    #[test]
    fn test_remote_fetch_event_carries_remote_addr_through_to_json() {
        // RemoteFetch events carry the opaque origin identifier in
        // `remote_addr`.  Ensure ctor defaults it None and to_json
        // includes it when populated.  Consumer services filter by
        // `event_type == RemoteFetch` and read `remote_addr` to
        // correlate with their own substrate-specific metadata
        // (e.g. Tailscale transport-path lookup by peer IP).
        let mut event = FileEvent::new(FileEventType::RemoteFetch, "/shared/x/y.json");
        assert!(
            event.remote_addr.is_none(),
            "ctor defaults remote_addr None"
        );
        event.remote_addr = Some("100.64.0.21:2126".to_string());
        event.size = Some(4096);
        event.content_id = Some("blake3:abc123".to_string());
        let json = event.to_json();
        assert!(
            json.contains("\"remote_addr\":\"100.64.0.21:2126\""),
            "remote_addr must serialize: {json}"
        );
        assert!(
            json.contains("\"type\":\"remote_fetch\""),
            "event_type string must be `remote_fetch`: {json}"
        );
    }

    // ── NativeHookRegistry unregister tests ────────────────────────────

    struct DummyHook {
        hook_name: &'static str,
        suffixes: &'static [&'static str],
    }

    impl NativeInterceptHook for DummyHook {
        fn name(&self) -> &str {
            self.hook_name
        }
        fn mutating_path_suffixes(&self) -> &'static [&'static str] {
            self.suffixes
        }
    }

    #[test]
    fn test_hook_registry_unregister_by_name() {
        let mut reg = NativeHookRegistry::new();
        reg.register(Box::new(DummyHook {
            hook_name: "audit",
            suffixes: &[],
        }));
        reg.register(Box::new(DummyHook {
            hook_name: "rebac",
            suffixes: &[],
        }));
        assert_eq!(reg.count(), 2);
        assert!(reg.unregister("audit"));
        assert_eq!(reg.count(), 1);
        assert!(!reg.unregister("audit")); // already removed
        assert!(reg.unregister("rebac"));
        assert_eq!(reg.count(), 0);
    }

    #[test]
    fn test_hook_registry_unregister_rebuilds_mutating_suffixes() {
        let mut reg = NativeHookRegistry::new();
        reg.register(Box::new(DummyHook {
            hook_name: "stamper",
            suffixes: &["/transcript"],
        }));
        reg.register(Box::new(DummyHook {
            hook_name: "audit",
            suffixes: &[],
        }));
        assert!(reg.has_mutating_match("/zone/transcript"));
        reg.unregister("stamper");
        assert!(!reg.has_mutating_match("/zone/transcript"));
        assert_eq!(reg.count(), 1); // audit remains
    }

    #[test]
    fn test_hook_registry_unregister_nonexistent() {
        let mut reg = NativeHookRegistry::new();
        assert!(!reg.unregister("nope"));
    }

    // ── Mutating-hook composition ──────────────────────────────────────
    //
    // Two hooks rewriting the same path is the shape this seam exists to
    // allow (the A2A `from` stamp plus a content gate, both on
    // `*/transcript`). Pinned here because the failure mode is silent:
    // an unthreaded chain returns only the last hook's bytes, so the
    // earlier rewrite vanishes with no error for anyone to notice.

    /// Appends a marker, so what a hook received is readable from what it
    /// returned. `Pass` when the content is empty, mirroring the real
    /// hooks' clone-gate contract.
    struct AppendHook {
        hook_name: &'static str,
        marker: &'static str,
    }

    impl NativeInterceptHook for AppendHook {
        fn name(&self) -> &str {
            self.hook_name
        }
        fn mutating_path_suffixes(&self) -> &'static [&'static str] {
            &["/transcript"]
        }
        fn on_pre(&self, ctx: &HookContext) -> Result<HookOutcome, String> {
            let HookContext::Write(c) = ctx else {
                return Ok(HookOutcome::Pass);
            };
            if c.content.is_empty() {
                return Ok(HookOutcome::Pass);
            }
            let mut out = c.content.clone();
            out.extend_from_slice(self.marker.as_bytes());
            Ok(HookOutcome::Replace(out))
        }
    }

    fn write_ctx(content: &[u8]) -> HookContext {
        HookContext::Write(WriteHookCtx {
            path: "/conversations/abc/transcript".to_string(),
            identity: HookIdentity::default(),
            content: content.to_vec(),
            is_new_file: false,
            content_id: None,
            new_version: 0,
            size_bytes: None,
        })
    }

    #[test]
    fn test_mutating_hooks_compose_rather_than_clobber() {
        let mut reg = NativeHookRegistry::new();
        reg.register(Box::new(AppendHook {
            hook_name: "first",
            marker: "|first",
        }));
        reg.register(Box::new(AppendHook {
            hook_name: "second",
            marker: "|second",
        }));
        let out = reg
            .dispatch_pre(&write_ctx(b"body"))
            .expect("chain accepts")
            .expect("chain rewrote");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "body|first|second",
            "second hook must see the first hook's output, and both rewrites must survive"
        );
    }

    #[test]
    fn test_pass_hook_preserves_earlier_replacement() {
        // An accept/reject hook registered after a rewriting one must not
        // erase the rewrite by returning `Pass`.
        let mut reg = NativeHookRegistry::new();
        reg.register(Box::new(AppendHook {
            hook_name: "rewriter",
            marker: "|stamped",
        }));
        reg.register(Box::new(DummyHook {
            hook_name: "audit",
            suffixes: &[],
        }));
        let out = reg
            .dispatch_pre(&write_ctx(b"body"))
            .expect("chain accepts")
            .expect("rewrite must survive a later Pass");
        assert_eq!(String::from_utf8(out).unwrap(), "body|stamped");
    }

    #[test]
    fn test_abort_after_replacement_still_aborts() {
        /// Rejects every write it is given content for — the fail-closed
        /// posture a content gate takes on a verdict it cannot redact.
        struct RejectHook;
        impl NativeInterceptHook for RejectHook {
            fn name(&self) -> &str {
                "rejector"
            }
            fn mutating_path_suffixes(&self) -> &'static [&'static str] {
                &["/transcript"]
            }
            fn on_pre(&self, _ctx: &HookContext) -> Result<HookOutcome, String> {
                Err("denied".to_string())
            }
        }
        let mut reg = NativeHookRegistry::new();
        reg.register(Box::new(AppendHook {
            hook_name: "rewriter",
            marker: "|stamped",
        }));
        reg.register(Box::new(RejectHook));
        assert!(
            reg.dispatch_pre(&write_ctx(b"body")).is_err(),
            "an abort downstream of a rewrite must still abort the write"
        );
    }

    #[test]
    fn test_non_write_context_passes_through_chain() {
        // Only a write context carries content; a read must traverse the
        // same chain without the rebuild path firing.
        let mut reg = NativeHookRegistry::new();
        reg.register(Box::new(AppendHook {
            hook_name: "rewriter",
            marker: "|stamped",
        }));
        let ctx = HookContext::Read(ReadHookCtx {
            path: "/conversations/abc/transcript".to_string(),
            identity: HookIdentity::default(),
            content: None,
            content_id: None,
        });
        assert!(reg.dispatch_pre(&ctx).expect("chain accepts").is_none());
    }

    #[test]
    fn test_file_event_new_minimal_constructor() {
        let ev = FileEvent::new(FileEventType::FileWrite, "/foo/bar.txt");
        assert_eq!(ev.event_type, FileEventType::FileWrite);
        assert_eq!(ev.path, "/foo/bar.txt");
        // event_id is a UUIDv4 (36 chars including dashes).
        assert_eq!(ev.event_id.len(), 36);
        // Timestamp must mirror Python `datetime.now(UTC).isoformat()` —
        // ends with `+00:00`, not `Z`.
        assert!(ev.timestamp.ends_with("+00:00"));
        assert!(ev.timestamp.contains('T'));
        // All optional fields default to None / false.
        assert!(ev.zone_id.is_none());
        assert!(ev.size.is_none());
        assert!(ev.content_id.is_none());
        assert!(!ev.is_new);
    }
}
