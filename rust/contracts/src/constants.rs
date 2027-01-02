//! Cross-tier constants — mirror of ``src/nexus/contracts/constants.py``.
//!
//! Single source of truth for magic values referenced by more than one
//! crate (``kernel``, ``raft``, ``transport``, …). Add new primitives
//! sparingly — the bar is "used by two or more crates/tiers".

/// JSON RPC error code for a file that the serving authority confirmed absent.
pub const RPC_FILE_NOT_FOUND: i32 = crate::RpcErrorCode::FileNotFound as i32;

/// Canonical root zone identifier.
///
/// Every path routed by the kernel carries an implicit zone; an
/// unmounted path routes here (it is the fallback of
/// `VFSRouter::try_route`). Mirrors ``nexus.contracts.constants.ROOT_ZONE_ID``.
///
/// ## What the root zone IS (SSOT — read before reasoning about it)
///
/// Root is the node's **own, per-node, node-local** raft group: **SOLO
/// (1 voter = this node)**, kernel-owned unconditionally. Roots are **not
/// shared or replicated across machines** — every node has its own. Its raft
/// is a **control plane** (DT_MOUNT table, advisory locks, the replicated
/// credential store `TREE_AUTH_KEYS`, the share registry); `/` **file data**
/// uses the node's local metastore, **not** consensus (see
/// `raft::bootstrap` — "the raft group is a control plane, not the data
/// plane"). Invariants already enforced elsewhere: root **cannot be deleted**
/// (`DeleteZone` refuses it) and is **always SOLO 1-voter** (the
/// distributed-coordinator SOLO guard).
///
/// ## Non-obvious nuance (hard-won — do not "fix" this away)
///
/// Root **legitimately hosts node-local durable (`wal`) DT_STREAMs**. The
/// managed-agent mailbox `/proc/{pid}/transcript` (a2a's
/// `NODE_LOCAL_MAILBOX_PREFIX`) is a `wal` stream over root **by design**:
/// durable + node-local, never meant to cross machines. So **"a `wal` stream
/// must never live on root" is FALSE** — banning wal-over-root breaks `/proc`
/// (kernel tests `sys_setattr_wal_stream_*` depend on it).
///
/// The property that actually matters for cross-machine delivery: a
/// **cross-machine A2A mailbox** (`*/transcript` **not** under `/proc/`)
/// must resolve to a **federation zone** (replicated), never root — a mailbox
/// on node-local root can never reach a peer. Because wal-over-root is
/// legitimate for `/proc`, this is **not** a generic kernel/root invariant
/// (banning wal-over-root would break `/proc`, above), so it is **not**
/// enforced here. It is upheld one layer up, at **federation boot**: the
/// founder re-asserts its declared `--cluster-init` zones + mounts on every
/// boot (see `profiles/cluster`'s `Resume` arm — load-bearing because
/// `plan_boot_action` returns `Resume` whenever `root` is already on disk,
/// e.g. an offline `auth mint` created it, SKIPPING the `StaticFounder` arm),
/// so `/agents` resolves to its replicated zone instead of silently falling
/// back to root. `a2a`'s `is_conversation_transcript_path` scopes only
/// `from`-stamping and the cross-org allow-list, NOT mount enforcement.
///
/// ## Deferred design option (note for a future, context-free reader)
///
/// Type-distinguishing zones (e.g. `RootZone` vs `FederationZone` newtypes)
/// to compile-time-enforce zone rules was considered and **deferred (YAGNI)**:
/// `zone_id` is stringly-typed across kernel + raft + transport + proto, so
/// the blast radius is large. If ever revisited: (a) do NOT frame it as "ban
/// wal-over-root" — that breaks `/proc` node-local mailboxes (see above);
/// (b) it must be a **zero-cost wrapper** with a hot-path bench, because
/// `RouteResult::zone_id` is on the file read/write path.
pub const ROOT_ZONE_ID: &str = "root";

/// The cluster-control raft zone: the single REPLICATED home for the
/// cluster-control store (the `CONTROL_NS_*` namespaces). Distinct from
/// [`ROOT_ZONE_ID`] on purpose — `root` is each node's LOCAL VFS namespace
/// (per-node SOLO in a federation), so binding cluster-wide auth to it silently
/// gives every node its own key space. The control zone is founder-founded with
/// the founder as sole voter (auth is founder-centric: the CA + api-key secret
/// originate there); every other member joins as a LEARNER, so a key minted on
/// the founder resolves on every node via that node's local replica, while auth
/// availability tracks the founder (which you need anyway to sign agent certs).
/// Headless — it carries no VFS mount, only the control store.
pub const CONTROL_ZONE_ID: &str = "__control__";

/// What the id of a node's home zone begins with; the owner's node id in
/// decimal follows ([`crate::home_zone_id`]). A node derives these ids, so
/// the zone-id contract admits none of that form where an id is chosen.
pub const HOME_ZONE_ID_PREFIX: &str = "home-";

/// Maximum signed lifetime of a user-runtime TLS credential.
pub const USER_RUNTIME_MAX_VALIDITY_SECS: u64 = 300;

/// Namespaces of the replicated cluster-control store — the one raft-backed
/// key space that carries ALL cluster-control state as opaque values behind a
/// single generic `PutControlState`/`DeleteControlState` command pair. Each
/// owner writes only under its own namespace; the state machine never parses
/// the values. Registry here is the SSOT so two owners can never collide.
///
/// `auth`               — API-key + agent-identity records (`raft::auth_key_store`).
/// `foreign-ca`         — cross-org trust anchors (cross-org substrate).
/// `session-mint-allow` — agents permitted to mint session credentials for an
///                        owner (`raft::session_mint_allow_store`).
/// `zone-ops`           — zone-mutation operation journal (`raft::zone_op_journal`).
/// `zone-registry`      — zone deletion epochs/tombstone registry (`raft::zone_deletion_registry`).
/// `member-address`     — zone member id → dial address (`raft::raft::member_address`).
pub const CONTROL_NS_AUTH: &str = "auth";
/// Terminal control grants scoped to the cluster credential authority.
pub const CONTROL_NS_RUNTIME_CONTROL: &str = "runtime-control";
/// Key prefix for a permanent certificate agent name in the auth namespace.
pub const REGISTERED_AGENT_KEY_PREFIX: &str = "agent:";
/// See [`CONTROL_NS_AUTH`].
pub const CONTROL_NS_FOREIGN_CA: &str = "foreign-ca";
/// Immutable collaboration-space bindings and irreversible revocations.
pub const CONTROL_NS_COLLABORATION: &str = "collaboration";
/// Native replica allocation bindings and their committed operation receipts.
pub const CONTROL_NS_REPLICA: &str = "replica-binding";
/// See [`CONTROL_NS_AUTH`].
pub const CONTROL_NS_SESSION_MINT_ALLOW: &str = "session-mint-allow";
/// See [`CONTROL_NS_AUTH`].
pub const CONTROL_NS_ZONE_OPS: &str = "zone-ops";
/// See [`CONTROL_NS_AUTH`].
pub const CONTROL_NS_ZONE_REGISTRY: &str = "zone-registry";
/// Every zone member's advertise address, keyed by its decimal Raft node id.
/// Single-crate owner (`raft`), admitted because the namespace registry's
/// collision-prevention SSOT requirement outranks the "used by two or more
/// crates" guideline at the top of this file — same trade-off as
/// `CONTROL_NS_ZONE_OPS`/`CONTROL_NS_ZONE_REGISTRY`.
pub const CONTROL_NS_MEMBER_ADDRESS: &str = "member-address";
/// Every node taken out of the cluster, keyed by its decimal node id
/// (`raft::removed_node_store`). Single-crate owner, admitted as
/// `CONTROL_NS_MEMBER_ADDRESS` is.
pub const CONTROL_NS_REMOVED_NODE: &str = "removed-node";

/// Zone IDs that can never be deleted — the replicated-control substrate
/// itself. Deletion guards (`ZoneManager::remove_zone`, the registry's
/// bottom-layer guard, and the `delete_zone` RPC) all share this list so a
/// reserved zone is refused at every layer, not just the outermost.
/// Values reference [`ROOT_ZONE_ID`] / [`CONTROL_ZONE_ID`] — one SSOT.
pub const RESERVED_ZONE_IDS: &[&str] = &[ROOT_ZONE_ID, CONTROL_ZONE_ID];

/// Canonical VFS root path.
///
/// Appears both as (a) the global filesystem root a user sees
/// (``sys_stat("/")``) and as (b) the zone-relative root key a
/// metastore stores the zone's own root-inode under — these happen
/// to be the same literal because every metastore namespace starts
/// at ``"/"``.
///
/// Use this constant at semantic sites (mount-point comparisons,
/// zone-key root detection, translation boundary in
/// ``ZoneMetaStore``). The literal ``"/"`` is still fine for
/// unambiguous string-splitting / delimiter uses where readers
/// aren't asked to disambiguate "which root?".
pub const VFS_ROOT: &str = "/";

/// BLAKE3 hash of the empty byte string — used as the canonical ETag
/// for zero-content inodes (DT_DIR, empty files). Mirrors the Python
/// ``nexus.core.hash_utils.BLAKE3_EMPTY`` constant.
pub const BLAKE3_EMPTY: &str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

/// Root of the flat, session-id-keyed session store (`/sessions/<sid>/`).
///
/// A session directory holds the transcript bytes and is keyed by session-id
/// ALONE — no workspace hash, no nesting under the owning agent. The per-agent
/// and per-repo ties are DT_LINK indexes plus an `owner` field, so isolation is
/// policy rather than path (the agent-context storage matrix records this as
/// the target shape, with `vfs_paths.py`'s agent-nested layout as the gap to
/// migrate off).
///
/// Lives in `contracts` because it genuinely has no single owner crate: the
/// bytes are written by the sudocode runtime (through its `FsBackend`'s
/// `managed_sessions_root()`), while the prefix must be MOUNTED by the
/// composition root at daemon boot for those bytes to replicate. Neither side
/// owns the other, and `managed_agent` is not the owner either — it has no
/// session-id concept at all (its AgentRegistry pid IS the session handle).
pub const SESSIONS_BASE: &str = "/sessions";

/// Logical subtree governed by the managed conditional-content revision policy.
pub const MANAGED_CONTENT_ROOT: &str = "/__managed_content_v1__";

/// True for the managed root and its slash-delimited descendants.
#[inline]
pub fn is_managed_content_path(path: &str) -> bool {
    path == MANAGED_CONTENT_ROOT
        || path
            .strip_prefix(MANAGED_CONTENT_ROOT)
            .is_some_and(|tail| tail.starts_with('/'))
}

/// Kernel-reserved path prefix for internal system entries
/// (mount table, ReBAC namespace store, ReBAC version store, zone
/// revisions, …).
///
/// Mirrors `nexus.contracts.constants.SYSTEM_PATH_PREFIX` on the
/// Python side. Stored in MetastoreABC like any other entry, but
/// filtered from user-visible operations and **must be skipped by
/// every dispatch hook**. Without that hook self-exclusion,
/// `sys_read` on a hook's own `/__sys__/...` config (e.g. ReBAC
/// namespace reload) re-enters the same hook, which re-reads the
/// config, which re-enters … unbounded recursion (PR #3890 CI
/// hang). Use [`is_system_path`] at every `on_pre` / `on_post`
/// entry that does not specifically target the system namespace.
pub const SYSTEM_PATH_PREFIX: &str = "/__sys__/";

/// `true` when `path` falls under the kernel-internal system
/// namespace [`SYSTEM_PATH_PREFIX`]. Hook implementations call this
/// at the top of their `on_pre` / `on_post` and short-circuit
/// (`Pass` / no-op) so kernel-internal sys_read/sys_write inside
/// hook bodies cannot recurse.
#[inline]
pub fn is_system_path(path: &str) -> bool {
    path.starts_with(SYSTEM_PATH_PREFIX)
}

/// Kernel-reserved virtual path prefix for advisory lock enumeration.
/// `readdir("/__sys__/locks")` enumerates active advisory locks via
/// `LockManager::list_locks` — admin-only, analogous to `/proc/locks`.
pub const LOCKS_PATH_PREFIX: &str = "/__sys__/locks";

/// Kernel-reserved virtual path prefix for zone enumeration.
/// `readdir("/__sys__/zones")` lists the zones this node belongs to and
/// `stat("/__sys__/zones/<id>")` synthesises that zone's raft cluster
/// status — analogous to a `/proc` topology view. Read-only: a zone is
/// created and joined through the control plane, never by writing here.
pub const ZONES_PATH_PREFIX: &str = "/__sys__/zones";

/// Kernel-reserved virtual path prefix for API-key enumeration.
/// `readdir("/__sys__/auth/keys")` lists the hashes of the replicated
/// credential records via the §3.B.3 `AuthKeyStore` slot — admin-only,
/// analogous to `/proc/keys`.
///
/// The view is read-only and lists hashes, never record bytes: records
/// live in their own raft tree, so this is a projection of them, not
/// their location. Writing a file at this path creates an ordinary
/// (inert) metadata entry — it cannot mint a credential.
pub const AUTH_KEYS_PATH_PREFIX: &str = "/__sys__/auth/keys";

/// Path prefix used in the root zone's state machine to hold the
/// federation share registry (SSOT for `origin_path → zone_id`).
///
/// `federation_share` writes one `FileMetadata` entry under this
/// prefix per shared subtree; `federation_join` looks it up to
/// discover the zone id advertised by a peer.  Because the registry
/// lives in root-zone raft state, every cluster member already has
/// the up-to-date mapping — no separate peer-discovery RPC needed.
///
/// Double-underscore convention matches the existing `/__sys__/`
/// synthetic-view reserved prefix.
pub const SHARE_REGISTRY_PREFIX: &str = "/__shares__";

/// Environment variable names — SSOT for env lookups crossing crate
/// boundaries. Anything referenced by two or more crates goes here;
/// crate-local env vars can stay inlined.
///
/// Aligned with Python: `src/nexus/cli/utils.py` mirrors the same
/// names. Rename = Python-side mirror update in the same PR.
pub mod env {
    /// Peer-reachable address this node publishes (host:port).
    ///
    /// SSOT for "where can other nodes reach me?". Raft transport uses
    /// it for cluster peering and the co-located `ReadBlob` RPC on the
    /// raft port. Follows the etcd
    /// `--initial-advertise-peer-urls` / CockroachDB `--advertise-addr`
    /// convention: inter-node services share one advertised address.
    pub const ADVERTISE_ADDR: &str = "NEXUS_ADVERTISE_ADDR";

    /// Socket this node binds its raft gRPC server on. Defaults to
    /// `0.0.0.0:2126`. Parsed to derive the default raft port when
    /// `ADVERTISE_ADDR` is unset.
    pub const BIND_ADDR: &str = "NEXUS_BIND_ADDR";

    /// Set in a process that re-founds zones the deletion registry records
    /// as deleted. `nexusd-cluster --force` sets it for itself; the zone
    /// runtime reads it wherever it founds or joins a zone.
    pub const FORCE_DELETED_ZONE_RECREATE: &str = "NEXUS_FORCE_DELETED_ZONE_RECREATE";
}

/// Maximum gRPC message size (bytes) on the data-plane port.
///
/// Applies to every client/server that talks to `NexusVFSService`:
/// Python server (`grpc.aio.server(options=...)`), Python client
/// (`nexus.grpc.defaults.build_channel_options`), and the Rust peer-
/// blob client (`tonic` `max_decoding/encoding_message_size`) — and to
/// the raft transport co-hosted on the same port, whose message, append
/// and entry bounds derive from it (`raft::message_bound`). Every endpoint
/// applying the same bound is what makes a message one node can send one
/// every other node accepts.
///
/// 64 MiB accommodates files above the 16 MiB CDC chunk threshold —
/// both single-blob content reads and scatter-gather `ReadBlob`
/// responses. Raising this value requires bumping both the Python
/// mirror (`nexus.contracts.constants.MAX_GRPC_MESSAGE_BYTES`) and
/// this constant in lockstep.
pub const MAX_GRPC_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

// ── gRPC server hardening defaults ─────────────────────────────────
//
// Conservative production defaults shared by every tonic gRPC server
// nexus runs (raft transport, witness, VFS). Sized for federation
// traffic patterns: dozens of concurrent peer streams + intermittent
// VFS client RPCs. Tune via runtime config when a workload demands
// otherwise; the defaults stay here to keep ad-hoc Server::builder
// sites from drifting apart.

/// Maximum concurrent HTTP/2 streams the server will accept per
/// connection. 1024 is comfortably above any expected per-peer
/// concurrency (raft heartbeat / append / snapshot share one
/// connection per peer); cap exists to fail closed under runaway
/// stream creation rather than exhausting the server allocator.
pub const GRPC_MAX_CONCURRENT_STREAMS: u32 = 1024;

/// HTTP/2 keepalive ping interval. Servers send a PING every
/// `GRPC_HTTP2_KEEPALIVE_INTERVAL_SECS` so an idle TCP connection
/// dropped by an intermediate NAT / load balancer is detected
/// quickly instead of hanging until the next RPC. 30s matches the
/// gRPC default-server recommendation.
pub const GRPC_HTTP2_KEEPALIVE_INTERVAL_SECS: u64 = 30;

/// HTTP/2 keepalive PING ack deadline. If no PONG arrives within
/// `GRPC_HTTP2_KEEPALIVE_TIMEOUT_SECS` of the PING, the connection
/// is considered dead and torn down. 10s gives a slow peer one
/// full retry window without holding a half-dead connection open
/// indefinitely.
pub const GRPC_HTTP2_KEEPALIVE_TIMEOUT_SECS: u64 = 10;

/// TCP-level keepalive on each accepted connection (sent at the
/// kernel socket layer). Catches half-open connections the HTTP/2
/// layer can't reach (e.g. when the peer process disappears
/// silently without RST). 60s aligns with common Linux defaults.
pub const GRPC_TCP_KEEPALIVE_SECS: u64 = 60;

// ── tokio runtime sizing ───────────────────────────────────────────

/// Floor on worker threads for a runtime that hosts a tonic gRPC
/// server alongside the raft transport loops.
///
/// The federation server multiplexes latency-sensitive work (the
/// accept loop + per-connection HTTP/2 handshakes) with blocking work
/// (each zone's `transport_loop` performs synchronous redb disk I/O in
/// `advance`). If the worker pool is too small, a burst of blocking
/// loop work — or a flood of inbound connection attempts — can starve
/// the accept/handshake path: new connections complete the TCP
/// handshake (kernel backlog) but never receive an HTTP/2 SETTINGS
/// frame, so clients time out while existing connections limp along.
/// Four workers keep the accept path live even on a 2-core host
/// running multiple zones.
pub const MIN_SERVER_RUNTIME_WORKERS: usize = 4;

/// Worker-thread count for a multi-threaded tokio runtime, sized to the
/// host's available parallelism with a floor of `min_workers`.
///
/// SSOT for "how many workers should this runtime get?" — every
/// `Builder::new_multi_thread()` site shares it so the daemon's outer
/// runtime and the federation server's inner runtime scale identically
/// instead of drifting to ad-hoc hardcoded counts. IO-bound gRPC + raft
/// work wants roughly one worker per logical core (cgroup / affinity
/// constrained), which `available_parallelism` reports.
#[must_use]
pub fn recommended_worker_threads(min_workers: usize) -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(min_workers)
        .max(min_workers)
}

// ── Privacy-critical logging targets ───────────────────────────────
//
// SSOT for "which `tracing` targets carry a signal the daemon must
// surface even when the operator never sets `RUST_LOG`". The daemon's
// default `EnvFilter` (targets with no directive → ERROR) would
// otherwise silently swallow these. Emit sites reference the target
// const so the string is declared once; the composition root folds the
// list below onto its operational-verbosity base instead of hardcoding
// a privacy directive in the filter literal.

/// `tracing` target for the transport-observer's relay data-privacy
/// caution. The observer emits a WARN under this target when a
/// cross-node fetch traverses a third-party relay; both the emit sites
/// (`transport::transport_observer`) and the daemon's filter assembly
/// (`profiles/cluster`) reference this const so the target string lives
/// in exactly one place.
pub const TRANSPORT_OBSERVER_LOG_TARGET: &str = "transport_observer";

/// A logging target whose events are load-bearing enough that the
/// daemon must admit them even under the default (no-`RUST_LOG`)
/// filter. `directive()` renders it as an `EnvFilter` directive the
/// composition root folds onto its base filter.
pub struct CriticalLogTarget {
    /// The `tracing` target string (must match the emit site's `target:`).
    pub target: &'static str,
    /// Minimum level to admit, e.g. `"warn"`.
    pub level: &'static str,
}

impl CriticalLogTarget {
    /// Render as an `EnvFilter` directive string (`"{target}={level}"`).
    #[must_use]
    pub fn directive(&self) -> String {
        format!("{}={}", self.target, self.level)
    }
}

/// The unified list of privacy-critical logging targets the daemon's
/// filter assembly folds on top of its operational-verbosity base. A
/// second critical target (e.g. a future `kernel::trust` audit WARN) is
/// added here as one entry — the composition root's filter code stays
/// untouched, so "which target is critical" never leaks back into
/// `main.rs`.
pub const PRIVACY_CRITICAL_LOG_TARGETS: &[CriticalLogTarget] = &[CriticalLogTarget {
    target: TRANSPORT_OBSERVER_LOG_TARGET,
    level: "warn",
}];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_log_target_directive_renders_target_equals_level() {
        let t = CriticalLogTarget {
            target: "kernel::trust",
            level: "warn",
        };
        assert_eq!(t.directive(), "kernel::trust=warn");
    }

    #[test]
    fn privacy_critical_list_admits_transport_observer_warn() {
        // The transport-observer relay caution must be represented so the
        // daemon's folded default filter surfaces it.
        assert!(PRIVACY_CRITICAL_LOG_TARGETS
            .iter()
            .any(|c| c.target == TRANSPORT_OBSERVER_LOG_TARGET && c.level == "warn"));
        assert_eq!(
            PRIVACY_CRITICAL_LOG_TARGETS
                .iter()
                .find(|c| c.target == TRANSPORT_OBSERVER_LOG_TARGET)
                .map(CriticalLogTarget::directive)
                .as_deref(),
            Some("transport_observer=warn"),
        );
    }
}
