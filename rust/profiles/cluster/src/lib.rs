//! Nexus cluster-profile runtime — `nexusd-cluster`.
//!
//! A self-contained ~5 MB Rust binary that brings up:
//!   * [`nexus_raft::ZoneManager`] (multi-zone Raft + gRPC server)
//!   * Day-1 TLS bootstrap (CA + node cert + join token) on first start
//!   * Static topology (founder `--cluster-init` / `--cluster-init-mount`)
//!   * Health-check loop that drives `apply_topology` to convergence
//!
//! Subcommands:
//!   * `nexusd-cluster`             — start the daemon (default)
//!   * `nexusd-cluster serve-local` — start a loopback-only trusted local backend
//!   * `nexusd-cluster share`       — detach a local subtree into a new zone
//!   * `nexusd-cluster join`        — mount a remote zone locally
//!
//! `share` / `join` open the data directory directly — they must run
//! while the daemon is stopped (redb holds an exclusive file lock).
//! Sudowork's primary deployment path is the static topology env vars
//! consumed at daemon startup; share/join are operator escape hatches.
// A discarded `Result` on this surface is how federation fails silently: the
// mount is committed but not wired, the zone is joined remotely but not
// locally, the trust set is refreshed into the void. Denying the discard here
// forces every site to say which it is — handled, or deliberately idempotent.
#![deny(clippy::let_underscore_must_use)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use backends::provider::DefaultObjectStoreProvider;
use backends::storage::path_local::PathLocalBackend;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

mod auth_posture;
mod authorization;
#[cfg(feature = "rebac")]
pub use authorization::CurrentResourceGrants;
#[cfg(feature = "experimental-managed-agent-csr")]
mod csr_cli;
mod doctor;
mod enrollment_handoff;
#[cfg(feature = "experimental-managed-agent-csr")]
mod managed_csr;
#[cfg(feature = "experimental-managed-agent-csr")]
mod managed_csr_binding;
mod node_renewal;
mod open_files;
#[cfg(feature = "operator-agent-enrollment")]
pub mod operator_enrollment;
mod plugin_loading;
pub mod replica_control;
mod replica_control_rpc;
pub mod replica_issuer;
mod replica_rpc;
mod runtime_backends;
mod search_capabilities;
pub mod stream_observers;
mod user_runtime;
#[cfg(feature = "driver-cas-local")]
pub mod zone_content;
use auth_posture::{AuthPosture, AuthPostureInputs};
use kernel::abc::object_store::ObjectStore;
use kernel::hal::object_store_provider::set_provider;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext};

use nexus_raft::distributed_coordinator::{
    bootstrap_or_join_zone, peers_excluding_self, read_or_mint_node_id,
};
// Founder topology is parsed from the `--cluster-init` flags via raft's
// env-agnostic `parse_zones_str` / `parse_mounts_str` (called fully-qualified).
use nexus_raft::transport::{bootstrap_tls, NodeAddress};
use nexus_raft::{TlsFiles, ZoneLoadPolicy, ZoneManager};

const DEFAULT_BIND: &str = "0.0.0.0:2126";
const TOPOLOGY_TICK: Duration = Duration::from_secs(10);

#[derive(Debug, Parser)]
#[command(
    name = "nexusd-cluster",
    // Same string `Ping` reports — one answer to "which build is this?",
    // whether you ask the CLI or the wire.
    version = daemon_version_string(),
    about = "Nexus cluster-profile daemon (pure Rust runtime)",
    long_about = None,
)]
struct Args {
    #[command(flatten)]
    common: CommonArgs,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Debug, Clone, clap::Args)]
struct CommonArgs {
    /// Enforce relationship grants from the replicated credential store.
    /// Requires a build with the `rebac` feature.
    #[arg(long, env = "NEXUS_REBAC_ENABLED", default_value_t = false)]
    enable_rebac: bool,

    /// Serve the HTTP API at this address. Requires `http-api` and
    /// --enable-rebac. Use a TLS reverse proxy for external HTTP clients.
    #[arg(long, env = "NEXUS_HTTP_ADDR")]
    http_addr: Option<std::net::SocketAddr>,
    /// This node's hostname. Falls back to NEXUS_HOSTNAME, then OS hostname.
    ///
    /// Display label only — used by ZoneManager for human-readable
    /// identification in logs and (when TLS bootstraps cert SANs).
    /// Peers learn this node's REACHABLE endpoint from
    /// `--advertise-addr` instead.
    ///
    /// Past behaviour overloaded hostname as both display label AND
    /// advertise identity, which silently broke cross-machine
    /// federation over Tailscale/VPN overlays where the OS hostname
    /// does not resolve through the overlay (peers would dial
    /// `http://win:2126` from a Mac and fail at the DNS layer).
    #[arg(long, env = "NEXUS_HOSTNAME", global = true)]
    hostname: Option<String>,

    /// Address this node advertises to peers as its reachable raft
    /// endpoint, in `host:port` form.
    ///
    /// Used as `StepMessage.sender_address` so peer-map runtime SSOT
    /// learns where to dial this node back. MUST be reachable from
    /// every peer that needs to talk to this node — for cross-machine
    /// federation over an overlay network (Tailscale, WireGuard,
    /// VPN), this MUST be that overlay's IP, not the OS hostname.
    ///
    /// Falls back to `{hostname}:{bind_port}` when unset, which is
    /// fine for single-node tests but breaks cross-machine setups
    /// where the OS hostname does not resolve through the overlay.
    /// Boot logs a warning if the fallback looks unreachable
    /// (`0.0.0.0:*`, loopback, or non-IP host with peers configured).
    #[arg(long, env = "NEXUS_ADVERTISE_ADDR", global = true)]
    advertise_addr: Option<String>,

    /// Bind address for the federation gRPC (mTLS data-plane) server.
    ///
    /// Usually left unset: it DERIVES from `--advertise-addr`'s port (bind all
    /// interfaces on the advertised port) so the operator states ONE address
    /// per node. Set it explicitly only for exotic multi-NIC binds. Falls back
    /// to `DEFAULT_BIND` when neither is given (single-node/loopback tests).
    /// See [`CommonArgs::effective_bind_addr`].
    #[arg(long, env = "NEXUS_BIND_ADDR", global = true)]
    bind_addr: Option<String>,

    /// Persistent data directory (TLS bundle + per-zone redb files).
    #[arg(
        long,
        env = "NEXUS_DATA_DIR",
        default_value = "./nexus-cluster-data",
        global = true
    )]
    data_dir: PathBuf,

    /// Escape hatch (R12/D9): allow a founder boot to re-found a zone the
    /// replicated registry records as DELETED. Without it, a stale
    /// `--cluster-init` declaration naming a deprovisioned zone is skipped
    /// with an ERROR and boot proceeds — deleted zones stay deleted.
    /// A `--force` re-found also stamps a fresh local creation epoch, so
    /// subsequent NORMAL boots resume the zone (the deletion record itself
    /// is never cleared; zone_status keeps reporting the zone as DELETED
    /// while it serves — the recorded-epoch semantics, documented trade).
    #[arg(long, global = true)]
    force: bool,

    /// Node-bound identity directory holding `identity.json`
    /// (schema-versioned peer address book).
    ///
    /// Unset (default): resolved via
    /// `nexus_raft::identity::default_identity_dir()` to the
    /// platform-native user-data location (`%LOCALAPPDATA%\Nexus`,
    /// `~/Library/Application Support/Nexus`, `$XDG_DATA_HOME/nexus`).
    /// Set explicitly for Docker E2E tests that need to redirect the
    /// identity file to a fixture path, or operators who want the
    /// identity under a specific management scope.  Persists ONLY the
    /// transport peer list — `node_id` stays at `<data_dir>/.node_id`
    /// with its rotate-on-wipe lifecycle, per the raft heartbeat
    /// invariant documented in `docs/federation-architecture.md`
    /// § 6.3.1.  SHOULD live outside `--data-dir` so cache-loss cleanup
    /// does not remove it — boot warns if `identity_dir` is a child of
    /// `data_dir`.
    #[arg(long, env = "NEXUS_IDENTITY_DIR", global = true)]
    identity_dir: Option<PathBuf>,

    /// Durable global metastore (redb) — the kernel's VFS namespace.
    /// File registrations survive restarts only if this lives on
    /// persistent storage. Defaults to `<data_dir>/metastore.redb`;
    /// relative values resolve against the data dir (a cwd-anchored
    /// store would silently re-anchor when a wrapper changes the
    /// working directory). The literal `ephemeral` opts into the
    /// non-durable boot tempfile store (debug escape hatch — the
    /// namespace then dies with the process); an explicitly EMPTY
    /// value refuses to boot.
    ///
    /// The env is deliberately `NEXUS_KERNEL_METASTORE_PATH` (the
    /// `NEXUS_KERNEL_*` subprocess-control namespace, like
    /// `NEXUS_KERNEL_BINARY`), NOT `NEXUS_METASTORE_PATH`: the Python
    /// server sets the latter for its own legacy metadata path and
    /// copies its environment into this subprocess — reusing it here
    /// would point the kernel at the Python-era redb file instead of
    /// this node's own store.
    #[arg(long, env = "NEXUS_KERNEL_METASTORE_PATH", global = true)]
    metastore_path: Option<PathBuf>,

    /// Comma-separated raft peers in `host:port` form (e.g.
    /// `nexus-2:2126,nexus-3:2126`).  Node IDs are opaque and learned
    /// from raft messages at runtime — operators never carry them in
    /// the address book (see `PeerAddress::parse` docstring for the
    /// `learn_peer_address` contract).
    #[arg(long, env = "NEXUS_PEERS", default_value = "", global = true)]
    peers: String,

    /// Accept new nodes enrolling into this cluster (founder side).
    ///
    /// The pre-mTLS BOOTSTRAP plane: a brand-new node has no cluster cert, so
    /// it cannot reach the strict-mTLS data-plane bind. This starts a dedicated
    /// PLAINTEXT listener serving ONLY `NodeEnrollmentService.JoinCluster` —
    /// the founder signs a joiner's cert after verifying its join token. Auth
    /// is the token; integrity is the CA fingerprint the joiner pins from the
    /// token; the channel rides the encrypted overlay (k3s/kubeadm model).
    ///
    /// The listener rides a fixed offset above the data-plane port
    /// ([`CommonArgs::effective_enroll_addr`]) so the operator never types a
    /// second address — the joiner derives the same port from `--peers`.
    /// Requires TLS on (the founder must own a CA).
    #[arg(
        long,
        env = "NEXUS_ACCEPT_ENROLLMENTS",
        default_value_t = false,
        global = true
    )]
    accept_enrollments: bool,

    /// Join token for one-shot self-enrollment at boot (joiner side).
    ///
    /// A certless node given a `--token` (from the founder's boot log /
    /// `tls/join-token`) plus `--peers` auto-enrolls BEFORE it joins: it dials
    /// the founder's enrollment port (derived from the first peer), obtains a
    /// CA-signed node cert, then joins over mTLS — the k3s `agent --server
    /// --token` one-command model. No separate `enroll` step. Ignored once this
    /// node already holds a cert (`tls/node.pem`).
    #[arg(long, env = "NEXUS_JOIN_TOKEN", global = true)]
    token: Option<String>,

    /// Found (initialize) these federation zones as this cluster's first
    /// member — the FOUNDER declaration. Repeatable; comma-separated via
    /// `NEXUS_CLUSTER_INIT`.
    ///
    /// This is etcd's `--initial-cluster-state new` / k3s's `--cluster-init`:
    /// it says "I am CREATING this cluster". Mutually exclusive with `--peers`
    /// (which says "I am JOINING an existing cluster") — passing both is a hard
    /// boot error, because two nodes each founding the same zone name produce a
    /// split-brain. A joiner NEVER sets this; it uses `--peers` (+ `--token`).
    #[arg(
        long = "cluster-init",
        env = "NEXUS_CLUSTER_INIT",
        value_delimiter = ',',
        global = true
    )]
    cluster_init: Vec<String>,

    /// Mount a founded zone into the VFS at boot, as `PATH=ZONE` (e.g.
    /// `/shared=sharedzone`). Repeatable; comma-separated via
    /// `NEXUS_CLUSTER_INIT_MOUNTS`. Founder-side, same mutual-exclusion with
    /// `--peers` as `--cluster-init`.
    #[arg(
        long = "cluster-init-mount",
        env = "NEXUS_CLUSTER_INIT_MOUNTS",
        value_delimiter = ',',
        global = true
    )]
    cluster_init_mount: Vec<String>,

    /// Disable TLS — plaintext gRPC for local testing only.
    ///
    /// A `--no-tls` start has its own credential plane: API keys live in this
    /// node's `root` zone and `NEXUS_API_KEY_SECRET` is the one source of the
    /// secret that keys them. With that variable unset the start serves
    /// without authentication on a loopback bind and refuses a reachable one
    /// (see `--insecure-no-auth`). The keys and the `tls/api-key-secret` of the
    /// TLS plane stay with the TLS starts of the same data dir.
    #[arg(long, env = "NEXUS_NO_TLS", default_value_t = false, global = true)]
    no_tls: bool,

    /// Serve without authenticating anyone: every caller, including one
    /// presenting no token at all, becomes a system admin on this node's VFS.
    ///
    /// You do NOT need this on loopback — a plaintext, tokenless daemon bound
    /// to 127.0.0.1 is a trusted local backend and starts without any flag.
    /// This exists for the case that would otherwise refuse to boot: an
    /// unauthenticated socket on a REACHABLE address. Appropriate for a CI or
    /// docker-compose cluster that is already wide open; never for anything
    /// holding real data.
    ///
    /// It is a flag rather than a default because "wide open" should be
    /// something a deployment says out loud, in a place a reader can grep for.
    #[arg(
        long,
        env = "NEXUS_INSECURE_NO_AUTH",
        default_value_t = false,
        global = true
    )]
    insecure_no_auth: bool,

    /// Host filesystem directory exposed as the cluster root mount.
    /// `nexusd-cluster` mounts this path at `/` via `PathLocalBackend`
    /// at boot so gRPC writes through DLC land on the host fs.
    /// Defaults to `<data_dir>/rootfs` for self-contained operation.
    ///
    /// It must not be a zone's storage directory. Zone storage lives at
    /// `<data_dir>/<zone_id>/{raft,sm}`, so pointing this at one publishes
    /// the consensus files into the namespace the daemon serves: `readdir /`
    /// answers `raft`, `sm`, and a write to those paths goes through
    /// `PathLocalBackend` to the real files. Boot refuses that rather than
    /// serving it.
    ///
    /// Spelled `--root-path` on the command line and `NEXUS_ROOT_FS` in the
    /// environment — both name this one directory.
    #[arg(long, env = "NEXUS_ROOT_FS", global = true)]
    root_path: Option<PathBuf>,

    /// Directory of plugin dylibs to auto-load at startup.
    /// All `.so` / `.dylib` files in this directory are loaded via
    /// `Kernel::load_plugin_dir` after the kernel is created.
    #[arg(long, env = "NEXUS_PLUGIN_DIR", global = true)]
    plugin_dir: Option<PathBuf>,

    /// Mount a driver plugin into the VFS at startup.  Repeatable.
    ///
    /// Syntax: `<plugin-name>:<zone-id>:<vfs-path>:<config-json>`
    ///
    /// Example (single-node, root zone):
    /// `--mount-driver local-connector:root:/tasks:{"local_root":"/home/me/.claude/tasks"}`
    ///
    /// Example (separate zone):
    /// `--mount-driver local-connector:my-docs:/files:{"local_root":"/home/me/docs"}`
    ///
    /// The plugin must already be loaded (drop its `.so` into
    /// `--plugin-dir` first).  `<vfs-path>` may live in any zone the
    /// operator chooses (root for node-local single-canonical
    /// routing, a separate raft zone when federation extends the
    /// mount); `<config-json>` is passed verbatim to
    /// `nexus_driver_create` and may contain its own colons (the
    /// 4-part split is left-anchored to the first three `:`).
    ///
    /// `<vfs-path>` must not be `/`.  The boot-time
    /// `PathLocalBackend` already owns that mount point, and
    /// `Kernel::add_mount`'s `rebind_missing_backends` branch keys
    /// on `(zone="root", mount_point="/")` — replacing that mount
    /// silently re-points every backend-less federation child mount
    /// at the operator's driver.
    ///
    /// Loaded-but-not-mounted is a no-op: `--plugin-dir` registers
    /// the dylib's name but does not mutate the VFS topology.  Only
    /// `--mount-driver` flips a driver into the routing table.
    #[arg(
        long = "mount-driver",
        value_name = "NAME:ZONE:PATH:CONFIG",
        global = true
    )]
    mount_drivers: Vec<String>,
}

/// Parsed `--mount-driver` argument.
///
/// 4-part syntax: `name:zone:vfs-path:config-json`.  The first three
/// `:` separators are fixed positions; everything after the third `:`
/// is the JSON config so embedded `:` in values (which JSON object
/// syntax always contains) survives the split.
///
/// `vfs-path` must not be the root path `/`.  The boot-time
/// `PathLocalBackend` already owns that mount point, and
/// `Kernel::add_mount`'s `rebind_missing_backends` branch keys
/// specifically on `(zone="root", mount_point="/")` — overwriting
/// that mount silently re-points every backend-less federation child
/// mount at the operator's driver.  Any non-root path is fine;
/// `zone` is operator-supplied with no kernel-imposed constraint
/// (root is the common single-node case, a separate raft zone is the
/// federated case).
#[derive(Debug, Clone)]
struct MountDriverSpec {
    name: String,
    zone_id: String,
    vfs_path: String,
    config_json: String,
}

/// Prefixes a subsystem has declared it needs raft-replicated.
///
/// Each subsystem owns its own list; this is the composition root's union of
/// them. `a2a` declares its addresses ([`a2a::REPLICATED_PREFIXES`]).
/// [`contracts::SESSIONS_BASE`] is carried here rather than by a crate because
/// it genuinely has no owner in this repo: the bytes are written by the
/// sudocode runtime in the OTHER repo, while the mount has to happen here at
/// boot. `managed_agent` is not its owner either — it has no session-id concept
/// at all (its AgentRegistry pid IS the session handle), so parking the prefix
/// there would be inventing an ownership that does not exist.
fn default_replicated_prefixes() -> impl Iterator<Item = &'static str> {
    a2a::REPLICATED_PREFIXES
        .iter()
        .copied()
        .chain(std::iter::once(contracts::SESSIONS_BASE))
}

/// Mount the subsystem-declared replicated prefixes onto the founder's zone,
/// unless the operator already said where they go.
///
/// # Why this exists
///
/// An unmounted prefix routes to this node's own SOLO `root` zone (the fallback
/// in `VFSRouter::route`), which is not replicated. A write there succeeds, a
/// local read returns it, and the peer never sees it — no error at any layer.
/// So "the operator forgot a `--cluster-init-mount` line" and "A2A is broken
/// cross-machine" are the same event, and it is silent. Requiring every
/// deployment to restate a list that belongs to the subsystems is how that
/// happens; deriving it is how it stops.
///
/// # The three arms, and why the first one is load-bearing
///
/// * **No declared zones ⇒ return unchanged.** This is the JOINER (`--peers`
///   only), and it is not merely "nothing to mount": injecting here would make
///   `federation_mounts` non-empty, which flips `zones_set` in
///   `plan_boot_action`, which trips its row-6 split-brain arm ("both `--peers`
///   AND founder intent") — every joiner would refuse to boot. A joiner must
///   not need this anyway: it re-derives the whole mount topology from its
///   peers' `DiscoverZones` on every boot (`reconcile_federation_from_peers`),
///   so a prefix the founder declares arrives on its own.
/// * **Exactly one declared zone ⇒ mount the missing prefixes there.** The
///   unambiguous and overwhelmingly common case: `--cluster-init sharedzone`
///   alone yields a working A2A.
/// * **Several declared zones ⇒ return unchanged.** There is no principled way
///   to pick, and guessing would silently put agent traffic in the wrong
///   tenant's zone — strictly worse than the operator writing it out.
///
/// An operator's explicit entry always wins: this only fills gaps, so
/// `--cluster-init-mount /agents=other` keeps `/agents` on `other`.
/// Refuse to boot when two mounts of ONE zone expose overlapping subtrees.
///
/// The injected prefixes are disjoint by construction and asserted
/// (`a_single_declared_zone_mounts_every_declared_prefix`), so this guards the
/// configuration an OPERATOR can still write: two `--cluster-init-mount` lines
/// naming the same zone both mean the whole zone, which is exactly the aliasing
/// nexi-lab/nexus-vfs#361 was about — `/x/win-ai` and `/y/win-ai` become one
/// key, and `readdir /x` answers with `/y`'s contents.
///
/// Refusing rather than warning, because the symptom contains no error: every
/// write succeeds, every read returns something, and the two namespaces are
/// quietly the same one. A line in a boot log is not proportionate to a cluster
/// storing two things in one place.
///
/// EQUALITY, not containment, and that boundary was drawn by a real
/// configuration. Containment is expressible on purpose: a `--cluster-init-mount
/// /shared=sharedzone` beside the injected `/agents` means "the whole zone here,
/// and its `/agents` subtree there too" — two paths to one object, which the
/// operator wrote both of. Refusing that rejected a working deployment. Two
/// EQUAL subtrees are different: the paths are then indistinguishable
/// namespaces, and `readdir` of either answers with the other's contents as
/// though they were its own, which is #361.
fn refuse_aliased_subtrees(
    mounts: &std::collections::BTreeMap<String, nexus_raft::zone_manager::MountDecl>,
) -> anyhow::Result<()> {
    let declared: Vec<_> = mounts.iter().collect();
    for (i, (path_a, decl_a)) in declared.iter().enumerate() {
        for (path_b, decl_b) in declared.iter().skip(i + 1) {
            if decl_a.zone == decl_b.zone && decl_a.subtree == decl_b.subtree {
                anyhow::bail!(
                    "mounts {path_a} and {path_b} both expose subtree {} of zone '{}', so \
                     the two paths are one key space under two names — a write under either \
                     is readable under the other, and `readdir` of either answers with \
                     both. Give them different subtrees, or point them at different zones.",
                    decl_a.subtree,
                    decl_a.zone,
                );
            }
        }
    }
    Ok(())
}

/// Which subtree of its target zone a mount at `path` exposes.
///
/// One rule, shared by the founder and the joiner: a mount at one of the
/// replicated prefixes exposes that prefix; anything else exposes the whole
/// zone, which is what `--cluster-init-mount <path>=<zone>` has always meant.
///
/// Derived from the PREFIX LIST rather than from the local mount path, and that
/// distinction is what makes it safe: `default_replicated_prefixes()` is a
/// compile-time constant every node shares, so a founder and a joiner reach the
/// same answer without an RPC. Deriving from a local path would not be safe —
/// `join <peer>:/<zone> <local-path>` lets two nodes mount one zone at
/// different paths, and they would then disagree about that zone's keys.
fn replicated_subtree_for(path: &str) -> String {
    if default_replicated_prefixes().any(|prefix| prefix == path) {
        path.to_string()
    } else {
        contracts::VFS_ROOT.to_string()
    }
}

fn with_default_replicated_mounts(
    declared: &std::collections::BTreeMap<String, String>,
    init_zones: &[String],
) -> std::collections::BTreeMap<String, nexus_raft::zone_manager::MountDecl> {
    use nexus_raft::zone_manager::MountDecl;

    // The subtree follows the PATH, not who wrote the line.
    //
    // A mount at one of the replicated prefixes exposes that prefix's subtree
    // whether this function injected it or an operator spelled it out — and the
    // documented duet recipe spells all three out
    // (`NEXUS_CLUSTER_INIT_MOUNTS='/agents=sharedzone,/conversations=sharedzone,…'`),
    // as do the federation integration tests. Treating an operator's line as
    // whole-zone made those configurations ALIAS exactly as before while the
    // injected ones were disjoint, which the boot guard then refused — correctly,
    // and it is how this was caught.
    //
    // Any other path is the whole zone, which is the meaning
    // `--cluster-init-mount <path>=<zone>` has always had.
    let mut resolved: std::collections::BTreeMap<String, MountDecl> = declared
        .iter()
        .map(|(path, zone)| {
            (
                path.clone(),
                MountDecl::subtree_of(zone, &replicated_subtree_for(path)),
            )
        })
        .collect();
    let [zone] = init_zones else {
        return resolved;
    };
    // Injected prefixes all land on the SAME zone, so each must say which
    // subtree of it to expose or they alias: `to_zone_key` strips the mount
    // prefix, and three mounts exposing the zone's root make `/agents/win-ai`
    // and `/conversations/win-ai` one key (nexi-lab/nexus-vfs#361 — `readdir
    // /agents` answered with conversation ids). Carried on the DT_MOUNT record
    // from here on, so a restart and a joiner re-apply it rather than re-guess.
    for prefix in default_replicated_prefixes() {
        resolved
            .entry(prefix.to_string())
            .or_insert_with(|| MountDecl::subtree_of(zone, prefix));
    }
    resolved
}

fn parse_mount_driver_spec(raw: &str) -> Result<MountDriverSpec, String> {
    let mut parts = raw.splitn(4, ':');
    let name = parts
        .next()
        .ok_or_else(|| format!("--mount-driver: missing name in '{raw}'"))?
        .trim();
    let zone_id = parts
        .next()
        .ok_or_else(|| format!("--mount-driver: missing zone in '{raw}'"))?
        .trim();
    let vfs_path = parts
        .next()
        .ok_or_else(|| format!("--mount-driver: missing vfs-path in '{raw}'"))?
        .trim();
    let config_json = parts
        .next()
        .ok_or_else(|| format!("--mount-driver: missing config-json in '{raw}'"))?
        .trim();
    if name.is_empty() || zone_id.is_empty() || vfs_path.is_empty() || config_json.is_empty() {
        return Err(format!(
            "--mount-driver: name / zone / vfs-path / config-json must all be non-empty in '{raw}'"
        ));
    }
    if !vfs_path.starts_with('/') {
        return Err(format!(
            "--mount-driver: vfs-path must start with '/' in '{raw}' (got '{vfs_path}')"
        ));
    }
    if vfs_path == "/" {
        return Err(
            "--mount-driver: vfs-path '/' is reserved for the boot-time \
             PathLocalBackend mount.  Operator-defined driver mounts must \
             use a non-root path (e.g. '/tasks', '/external/blobs')."
                .to_string(),
        );
    }
    Ok(MountDriverSpec {
        name: name.to_string(),
        zone_id: zone_id.to_string(),
        vfs_path: vfs_path.to_string(),
        config_json: config_json.to_string(),
    })
}

impl CommonArgs {
    /// The host directory served at `/`.
    ///
    /// `<data_dir>/rootfs` by default, NOT `<data_dir>/root`: the latter is where
    /// the ROOT ZONE's raft storage lives (`<data_dir>/<zone_id>/`, and that zone's
    /// id is `root`), so the old default served the daemon's own consensus files as
    /// the namespace. `readdir /` answered `raft` and `sm`, every mount point showed
    /// its target zone's storage dir, and a write to one of those paths went through
    /// to the real file.
    fn root_fs_path(&self) -> PathBuf {
        self.root_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("rootfs"))
    }

    /// Refuse a root mount that is a zone's storage directory.
    ///
    /// Checked for BOTH the default and an explicit `--root-path`, because the
    /// collision is a property of the path, not of who chose it. A legacy data dir
    /// whose `<data_dir>/root` predates the default move is named in the message
    /// with what to do, rather than silently serving raft files or silently
    /// switching directories under an operator who has files in there.
    fn refuse_root_fs_inside_zone_storage(&self) -> Result<()> {
        let root_fs = self.root_fs_path();
        // Asked of the type that lays the directory out, so this cannot drift from
        // where zone storage actually goes.
        if !nexus_raft::raft::ZonePersistence::looks_like_zone_dir(&root_fs) {
            return Ok(());
        }
        // Kept short on purpose: this crate has a release size budget, and prose in a
        // refusal is bytes in the shipped daemon. The facts an operator cannot recover
        // without are the path, what makes it a zone dir, and the way out.
        anyhow::bail!(
            "root mount (--root-path / NEXUS_ROOT_FS) is a zone's storage dir: {} \
             (holds raft/ + sm). Serving it at / puts the consensus files in the \
             namespace. Point --root-path elsewhere; the default moved to \
             <data-dir>/rootfs, so a pre-move data dir keeps its files by naming \
             them explicitly.",
            root_fs.display(),
        )
    }

    /// Effective raft data-plane bind. `--bind-addr` when given; otherwise
    /// DERIVES from `--advertise-addr`'s port (bind all interfaces on the
    /// advertised port), so the operator states ONE address per node. Falls
    /// back to `DEFAULT_BIND` when neither is set (single-node/loopback tests).
    fn effective_bind_addr(&self) -> String {
        if let Some(bind) = &self.bind_addr {
            return bind.clone();
        }
        if let Some(port) = self
            .advertise_addr
            .as_deref()
            .and_then(|a| a.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok())
        {
            return format!("0.0.0.0:{port}");
        }
        DEFAULT_BIND.to_string()
    }

    /// Founder-side node-enrollment listener bind. Convention: the data-plane
    /// port + 1, bound on all interfaces (plaintext, token-gated). The joiner
    /// derives the SAME port from `--peers` via [`enroll_port_addr`], so
    /// neither side ever types a second address.
    fn effective_enroll_addr(&self) -> Result<String> {
        enroll_port_addr(&self.effective_bind_addr())
    }
}

/// The node-enrollment endpoint for a data-plane `host:port` — the SINGLE
/// definition of the "enrollment rides one port above the data plane"
/// convention. The founder binds `enroll_port_addr(<its bind>)`; a joiner dials
/// `enroll_port_addr(<first --peer>)`. Keeping it one function is what lets the
/// two sides agree on the port without the operator ever stating it.
fn enroll_port_addr(host_port: &str) -> Result<String> {
    let (host, port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("address '{host_port}' is not host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|e| anyhow::anyhow!("address '{host_port}' has a non-numeric port: {e}"))?;
    let enroll_port = port.checked_add(1).ok_or_else(|| {
        anyhow::anyhow!("data-plane port {port} leaves no room for the +1 enrollment port")
    })?;
    Ok(format!("{host}:{enroll_port}"))
}

/// `auth` actions. Split out of [`Cmd`] so the feature gate lands on one
/// arm rather than three.
#[derive(Debug, Subcommand)]
enum AuthCmd {
    /// Experimental caller-owned Agent CSR operations through one live issuer.
    /// No offline signing, endpoint failover or automatic issuance retry.
    #[cfg(feature = "experimental-managed-agent-csr")]
    Csr {
        #[command(subcommand)]
        action: csr_cli::CsrCommand,
    },
    /// Mint a credential and print it. This is the only time it exists in the
    /// clear.
    ///
    /// `--subject-type agent` prints a DIRECTORY; the other subject types print
    /// an `sk-` token. That directory is the agent's whole credential: the client
    /// cert and key it presents, the CA it trusts, and the TLS server name to
    /// verify, described by a `credential.json` beside them. A client needs that
    /// one path plus an endpoint — an agent cert authenticates on its own, so
    /// there is no token to carry alongside it.
    Mint {
        /// What the credential authenticates: `user`, `agent`, or `service`.
        ///
        /// `agent` is the one that matters for A2A: an agent's subject becomes
        /// the context's `agent_id`, which is the identity the mailbox hook
        /// stamps into an envelope's `from`. Nothing else can author that
        /// agent's mail.
        #[arg(long, default_value = "agent")]
        subject_type: String,
        /// The principal — an agent name, a user id, a service name.
        #[arg(long)]
        subject_id: String,
        /// Zone grant, repeatable: `--zone sharedzone:rw --zone eng:r`.
        ///
        /// A key with no zone grants reaches nothing, and is refused at
        /// authentication time unless it is `--admin` — otherwise it would
        /// fall through to the root zone and hold the whole namespace.
        #[arg(long = "zone", value_name = "ZONE:PERMS")]
        zones: Vec<String>,
        /// Global admin. The only principal allowed to hold a zoneless key.
        #[arg(long)]
        admin: bool,
        /// Expire the key this many days from now. Omit for a key that
        /// never expires.
        #[arg(long)]
        expires_in_days: Option<u64>,
        /// Human label for the audit view ("mac-ai laptop", "ci runner").
        #[arg(long, default_value = "")]
        name: String,
        /// Add a second key for a subject that already holds one — key
        /// rotation, or an extra credential for the same agent. Without it,
        /// minting a subject that already has an active key is refused: an
        /// identity is unique cluster-wide, so two holders cannot claim one
        /// `agent_id` (the `from` guarantee).
        #[arg(long)]
        allow_existing: bool,
    },
    /// Revoke a credential — an `sk-` key (by key or hash), or an agent cert
    /// (by name).
    Revoke {
        /// The `sk-` key, if you hold it.
        #[arg(long, conflicts_with_all = ["key_hash", "agent"])]
        key: Option<String>,
        /// The key's hash, as shown by `auth list` — the shape an admin uses,
        /// working from the audit view rather than from a key they do not have.
        #[arg(long, conflicts_with_all = ["key", "agent"])]
        key_hash: Option<String>,
        /// The agent NAME, to revoke its cert instead of an `sk-` key. Reads the
        /// serial from the minted bundle and adds it to the cluster CRL (the CA
        /// plane), so it takes effect on every node after a CRL refresh. This
        /// path is file-based — no store lock — so it works while the daemon runs.
        #[arg(long, conflicts_with_all = ["key", "key_hash"])]
        agent: Option<String>,
    },
    /// List every credential: hash, subject, zones, expiry.
    List,
}

/// `foreign-ca` subcommand — cross-org CA-anchor administration. Registering a
/// foreign org's CA lets that org's agents authenticate over this cluster's mTLS
/// (their cert chains to the org CA, not the cluster CA). Routes through the live
/// daemon: the anchor is written to the control zone, replicates, and hot-swaps
/// the client-cert verifier on every node with no restart. Node-cert gated.
#[derive(Debug, Subcommand)]
enum ForeignCaCmd {
    /// Register a foreign org's CA anchor (the sudoedge triple: domain + CA PEM +
    /// fingerprint). The fingerprint is verified out-of-band against the CA bytes.
    Register {
        /// The foreign org's trust-domain id (the `{td}` in `{td}/agent/{name}`).
        #[arg(long)]
        domain: String,
        /// Path to the org's CA certificate (PEM).
        #[arg(long)]
        ca_pem: PathBuf,
        /// Expected `sha256:<hex>` fingerprint from the triple (anti-swap check).
        #[arg(long)]
        fingerprint: String,
    },
    /// Unregister a foreign CA anchor by fingerprint — the coarse per-org
    /// revocation (drops trust for every agent of that org).
    Unregister {
        /// The `sha256:<hex>` fingerprint of the anchor to drop.
        #[arg(long)]
        fingerprint: String,
    },
    /// List registered foreign-CA anchors (domain + fingerprint).
    List,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Detach a local subtree into a new federation zone.
    ///
    /// The subtree under `<path>` (in the parent zone) is copied into a
    /// new raft group identified by `--zone-id`, with paths rebased so
    /// that what was at `<parent>/<path>/foo` becomes `/foo` inside the
    /// new zone. After share, peers can join the new zone via
    /// `nexusd-cluster join`.
    ///
    /// Pass `--mount-at <path>` to also write a DT_MOUNT entry in the
    /// parent zone's metastore that routes that path to the new zone.
    /// The mount entry is raft-replicated, so every member of the parent
    /// zone (including future joiners) sees the same mount automatically
    /// — symmetric to what `join` does on the joiner side. Without
    /// `--mount-at` the new zone exists as a raft group but the sharer's
    /// own writes to `<path>` keep routing to the original (local)
    /// mount, which is the historical pitfall.
    ///
    /// Offline: this opens the data dir directly, so the daemon must be
    /// STOPPED. A running cluster publishes a zone at boot instead
    /// (`--cluster-init` + `--cluster-init-mount`), with no downtime.
    ///
    /// Sharing a path that holds nothing is refused unless
    /// `--allow-empty` says it was meant — a zero-entry share is
    /// otherwise a wrong path, and the most common wrong path is a shell
    /// that rewrote the argument (Git Bash turns `/conversations` into
    /// `C:/Program Files/Git/conversations`).
    Share {
        /// Subtree path in the parent zone (e.g. `/data/shared`).
        path: String,
        /// Zone id for the new federation zone.
        #[arg(long)]
        zone_id: String,
        /// Parent zone id; defaults to root.
        #[arg(long, default_value = "root")]
        parent_zone: String,
        /// Optional VFS path to mount the new zone at on this node (the
        /// sharer). Writes a DT_MOUNT entry via the parent zone's raft
        /// state machine, so the mount is visible on every member of
        /// the parent zone. Idempotent.
        #[arg(long)]
        mount_at: Option<String>,
        /// Share a path that holds nothing, deliberately — pre-creating an
        /// empty zone for later writes is the one legitimate case.
        ///
        /// Without it a zero-entry share is an error, because every other way
        /// to reach zero is a mistake: a typo, a path in the wrong zone, or a
        /// shell that rewrote the argument.
        #[arg(long)]
        allow_empty: bool,
    },
    /// Mint, revoke and list `sk-` API keys.
    ///
    /// The `useradd` / `passwd` of this system, and offline for the same
    /// reason: a key is a credential, not a network resource. The daemon must
    /// be STOPPED — this opens the same data directory it holds an exclusive
    /// lock on.
    ///
    /// A key exists in the clear exactly once, in the output of `mint`. What
    /// lands in the store is its HMAC, so a lost key is reissued, never
    /// recovered.
    ///
    /// A key belongs to the credential plane of the transport it is minted
    /// under and authenticates on that transport only. With TLS the key store
    /// is the cluster's control zone and the HMAC secret is the node's
    /// `tls/api-key-secret`; with `--no-tls` the store is this node's `root`
    /// zone and the secret is `NEXUS_API_KEY_SECRET`. Run `auth` with the
    /// transport setting the daemon starts with (and, under `--no-tls`, its
    /// `NEXUS_API_KEY_SECRET`), so the hashes line up. A deployment that
    /// changes transport mints its keys again under the new one.
    Auth {
        #[command(subcommand)]
        action: AuthCmd,
    },
    /// Manage cross-org trust — register/unregister/list foreign-org CA anchors.
    ///
    /// Routes through the live daemon (run in its environment); the anchor
    /// replicates and hot-swaps the mTLS client-cert verifier on every node with
    /// no restart. See [`ForeignCaCmd`].
    ForeignCa {
        #[command(subcommand)]
        action: ForeignCaCmd,
    },
    /// Health audit of a stopped daemon's data directory.
    ///
    /// Checks the Node certificate the way boot does — the Node it names
    /// against the persisted Node ID, its validity window and its CA — then
    /// reads each zone's persisted RaftState (ConfState + HardState) and last
    /// log index directly from disk. Prints a one-screen summary plus alarms
    /// for the failure modes that have historically wedged operators (e.g. a
    /// certificate naming another Node, or half-installed state after a
    /// crashed `nexusd-cluster join`).  Read-only — but redb requires
    /// exclusive access, so the daemon must be stopped first.
    ///
    /// Typical use:
    ///   pkill -f nexusd-cluster
    ///   nexusd-cluster doctor --data-dir /tmp/nexus-fed-data
    ///
    /// `--live` audits the RUNNING daemon instead: replication progress and
    /// replica lag exist only in its memory, so each zone is read through its
    /// `ZoneStatus` (run in the daemon's environment, as this node).
    Doctor {
        /// Path to the daemon's data directory (the one passed to
        /// `--data-dir` at boot).  The doctor walks its subdirectories
        /// looking for zones (presence of `<zone>/raft/raft.redb`).
        #[arg(long)]
        data_dir: PathBuf,
        /// Inspect this zone. A live audit queries its current status directly.
        /// Omitting the selector audits the zones discovered in the data directory.
        #[arg(long)]
        zone: Option<String>,
        /// Audit the running daemon's replication (peer progress, replica
        /// lag) instead of the stopped daemon's on-disk state.
        #[arg(long)]
        live: bool,
        /// With `--live`: how long a peer may hold Snapshot/Probe, or an
        /// index stand still behind the commit index, before it alarms.
        #[arg(long, default_value_t = nexus_raft::raft::REPLICATION_STALL.as_secs(), requires = "live")]
        stall_secs: u64,
    },
    /// Reset this node to a truly-fresh state: remove BOTH the data-dir and the
    /// identity file. A `rm -rf <data-dir>` alone is NOT a fresh node —
    /// `identity.json` (at the platform user-data path unless `--identity-dir`
    /// overrides) survives a data-dir wipe by design (it carries the seed
    /// addresses + per-zone role intent for auto-rejoin), so a data-only wipe
    /// leaves the node rejoining its OLD cluster with stale identity. Offline:
    /// run with the daemon stopped. Prints what it would remove unless `--yes`.
    Reset {
        /// The daemon's data directory (same value passed to `--data-dir`).
        #[arg(long)]
        data_dir: PathBuf,
        /// Identity directory holding `identity.json`. Defaults to the platform
        /// user-data path (`%LOCALAPPDATA%\Nexus` / `~/Library/Application
        /// Support/Nexus` / `$XDG_DATA_HOME/nexus`) — the same location the
        /// daemon uses when `--identity-dir` is unset at boot.
        #[arg(long)]
        identity_dir: Option<PathBuf>,
        /// Actually delete. Without it, `reset` only prints what it would
        /// remove (destructive-op guard).
        #[arg(long)]
        yes: bool,
    },
    /// Mount a remote zone at a local path.
    ///
    /// Joins `<remote_zone_id>` (must already exist on `<peer_addr>`),
    /// then writes a DT_MOUNT entry under `<parent_zone>` so syscalls
    /// at `<local_path>` route into the remote zone.
    Join {
        /// Remote peer as `host:port` (e.g. `nexus-2:2126` or
        /// `100.64.0.27:2126`).  This is the ONLY accepted form —
        /// peer `node_id` is opaque + random per boot and never
        /// belongs in the address book.  The `JoinZone` RPC targets
        /// this URL; the peer's real `node_id` is learned
        /// automatically from the first inbound `MsgSnapshot` via
        /// `transport::learn_peer_address`, which populates the
        /// peer_map entry outbound raft replies route through.
        ///
        /// Legacy `<id>@host:port` form is hard-rejected at parse
        /// time with a clear migration message — see
        /// `PeerAddress::parse` for the retirement rationale.
        peer_addr: String,
        /// Zone id to join on the remote side.
        remote_zone_id: String,
        /// Local mount point for the whole remote zone.
        local_path: String,
        /// Parent zone for the mount entry; defaults to root.
        #[arg(long, default_value = "root")]
        parent_zone: String,
        /// Voting role in the remote zone. Authorized writes through either role
        /// can reach the leader. Committing a Raft write requires a voting majority.
        // Field name is `as_role` because `as` is a Rust keyword.
        // `long = "as"` overrides clap's default snake-to-kebab
        // derivation (which would give `--as-role`) so the
        // operator-facing flag reads naturally: `--as voter`.
        #[arg(long = "as", value_enum, default_value_t = JoinRole::Voter)]
        as_role: JoinRole,
    },
    /// Remove a node from a zone's ConfState via a `RemoveNode`
    /// ConfChange.  Mirror of `join` on the wire (which proposes
    /// `AddNode` / `AddLearnerNode`) for the reverse direction.
    ///
    /// The RPC is a straight pass-through to raft-rs's
    /// `RawNode::propose_conf_change` — no transport bypass, no
    /// Progress mutation, no state-machine surgery.  Same
    /// leader-only + follower-redirect pattern JoinZone uses; same
    /// idempotency behaviour raft-rs `Changer::remove` provides on
    /// unknown ids.  raft-rs itself rejects the "would remove all
    /// voters" case at apply time, so the RPC cannot brick the zone.
    ///
    /// Primary use case: prune a genuinely-dead voter (host is off
    /// or has been replaced) so the ConfState reflects reality.
    /// Cluster hygiene; not required to unblock wipe-rejoin under
    /// the rotate-on-wipe rule (a wiped node's fresh `node_id` joins
    /// via `join` without touching the old ghost's `Progress`).
    ///
    /// Typical flow:
    ///
    /// 1. Voter B is permanently offline (host destroyed, or SSD
    ///    swap without transfer).
    /// 2. Operator on any live node runs `nexusd-cluster remove-voter
    ///    <A_host>:<port> sharedzone --target <B_old_node_id>`.
    /// 3. B's ghost id is dropped from `ConfState` and its member-address
    ///    record is deleted on every live node.
    ///
    /// ### Consequences the operator picks up
    ///
    /// Neither of these is a raft-protocol violation — both are
    /// spec-defined ConfChange semantics — but the operator owns the
    /// call:
    ///
    /// * **Quorum shrinks immediately.** A 2-voter cluster becomes
    ///   SOLO (still committable).  A 3-voter cluster becomes 2-of-2
    ///   (both remaining voters must be reachable to commit).
    /// * **Leader-removes-self triggers re-election.** If `--target`
    ///   is the current leader, raft-rs steps down and holds an
    ///   election on the remaining voters (spec-mandated behaviour).
    ///   Prefer to run against a follower node id or wait for
    ///   leadership to move.
    RemoveVoter {
        /// Any live cluster member as `host:port` — bare form only,
        /// same schema as `join`'s `<peer_addr>`.  Follower redirects
        /// resolve to the leader automatically.
        peer_addr: String,
        /// Zone whose ConfState should be pruned.
        zone_id: String,
        /// The stale node id to remove.  Learn it from `nexusd-cluster
        /// doctor` output, cluster status logs, or `GetClusterInfo` on a
        /// surviving node.
        #[arg(long)]
        target: u64,
    },
    /// Run a loopback-only daemon: a trusted local backend.
    ///
    /// Shorthand for `--bind-addr 127.0.0.1:<port> --no-tls`. Binding
    /// loopback and serving plaintext is exactly the posture the boot
    /// auth gate (`auth_posture.rs`) recognises as a trusted local
    /// backend, so it starts WITHOUT `--insecure-no-auth`.
    ///
    /// This is the ONE mode the embedding products (sudowork / moss /
    /// sudocode) use to spawn a private per-process nexus backend. It
    /// exists so the loopback + no-tls invariant lives in the binary
    /// instead of being hand-written — and drifting — at each spawn
    /// site (the `--bootstrap-mode` breakage that hit all three at once
    /// is the failure mode this closes).
    ///
    /// Runs the daemon like the default (no-subcommand) invocation —
    /// same long-running gRPC server, same stdout log routing. The usual
    /// global flags (`--data-dir`, `--root-fs`, `--metastore-path`, …)
    /// apply; `--bind-addr` and `--no-tls` are forced here and any
    /// values passed for them are ignored.
    ServeLocal {
        /// Loopback port to bind (`127.0.0.1:<port>`).
        #[arg(long, default_value_t = 2126)]
        port: u16,
    },
    /// Serve one owner's durable VFS and services using an externally issued credential.
    ServeUser {
        /// Fixed owner of this runtime and its data directory.
        #[arg(long)]
        owner: String,
        /// Agent credential bundle directory; replaced atomically by the issuer coordinator.
        #[arg(long)]
        credential: PathBuf,
        /// Local startup backend configuration; credentials remain in process memory.
        #[arg(long)]
        backend_config: Option<PathBuf>,
        /// Issuer enrollment endpoint (`host:port`) serving the CA-signed
        /// revocation list. The runtime refuses every request while its list
        /// is missing or older than five minutes.
        #[arg(
            long,
            conflicts_with = "crl_file",
            required_unless_present = "crl_file"
        )]
        crl_endpoint: Option<String>,
        /// CA-signed revocation list file that another component keeps
        /// current; the alternative to `--crl-endpoint`.
        #[arg(long)]
        crl_file: Option<PathBuf>,
    },
    /// Mint an EXTRA join token for THIS cluster (founder), and print it.
    ///
    /// Usually unnecessary: the day-1 TLS bootstrap already mints a token, and
    /// a founder started with `--accept-enrollments` prints a ready-to-paste
    /// join command (token included) at boot. Use this only to ROTATE the token
    /// or mint an additional one. Ensures this data dir has a cluster CA
    /// (bootstraps one if absent), mints a fresh token bound to that CA's
    /// fingerprint, records its hash where `--accept-enrollments` reads it, and
    /// prints the token to stdout. k3s/kubeadm model.
    EnrollToken {},
    /// Approve one historical Agent enrollment for a certified destination Node.
    EndorseEnrollmentHandoff(enrollment_handoff::issuer::Approval),
    /// PRE-provision this node's mTLS cert from a founder using a join token.
    ///
    /// Usually unnecessary: passing `--token` (+ `--peers`) to the daemon
    /// auto-enrolls at boot in one command. Use this standalone form only to
    /// provision the cert ahead of time. Connects (plaintext, over the
    /// encrypted overlay) to the founder's enrollment port, presents the join
    /// token, verifies the returned CA against the fingerprint pinned in the
    /// token, and writes `ca.pem`/`node.pem`/`node-key.pem` into
    /// `<data-dir>/tls/`. Distinct from `join` (which joins a specific ZONE
    /// over already-established mTLS).
    Enroll {
        /// Founder's DATA-PLANE address as `host:port` (its `--advertise-addr`,
        /// same value as `--peers`; e.g. an overlay IP `100.64.0.27:2126`). The
        /// enrollment port is derived from it by convention (`port + 1`).
        peer_addr: String,
        /// Join token minted by the founder (`enroll-token`, or from its boot
        /// log) — `K10<pw>::server:SHA256:<ca-fp>`.
        token: String,
    },
    /// Renew this node's certificate now, without a restart.
    ///
    /// The daemon renews on its own once a third of the certificate's lifetime
    /// remains; this asks the running daemon (in its environment, like `auth`)
    /// to do the same renewal immediately. The daemon generates the new key,
    /// has the CA holder certify it, replaces `node.pem`/`node-key.pem` and
    /// serves the result. An expired certificate cannot renew — re-`enroll`.
    RenewCertificate {},
}

/// Membership role a new node takes when joining an existing zone.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum JoinRole {
    /// Replicate the zone without casting a vote.
    Learner,
    /// Participate in elections and count toward the commit quorum.
    Voter,
}

impl JoinRole {
    /// Translate to the ``as_learner: bool`` flag the underlying
    /// ``bootstrap_or_join_zone`` API takes today.
    fn is_learner(self) -> bool {
        matches!(self, JoinRole::Learner)
    }
}

/// Library entry point shared by `nexusd-cluster` and `nexusd-full`.
///
/// Both `profiles/cluster/src/main.rs` and `profiles/full/src/main.rs`
/// are 3-line binaries that just call this function. The per-binary
/// difference is which `backends` features Cargo activated via feature
/// unification — cluster gets `driver-path-local + driver-remote`,
/// full adds `driver-s3` on top. `DefaultObjectStoreProvider` reads
/// which arms compiled in and dispatches accordingly.
/// Boot-derived resources the composition's service-decl builder reads to
/// parameterise + wire each service (e.g. a2a's fail-closed posture, an
/// HTTP shim's live auth resolver + async runtime handle).  Populated by
/// [`run_with_services`] at the point services are brought up.
///
/// # SRP
///
/// Every field here is BOTH boot-derived (only available AFTER the
/// daemon's initial init step) AND cross-cutting (multiple services
/// plausibly need it).  Service-specific config (an HTTP bind address,
/// per-service env) belongs in the service's own layer, NOT here — the
/// ctx is a live-handles bag, not a config kitchen sink.
pub struct ServiceBootCtx {
    /// Whether requests carry authenticated identities.
    pub auth_armed: bool,
    /// The same provider used by the VFS request boundary.
    pub auth: Arc<dyn transport::auth::AuthProvider>,
    /// The daemon runtime used by services and their workers.
    pub runtime: tokio::runtime::Handle,
    /// The cluster credential authority, absent in a confined user runtime.
    pub credential_plane: Option<CredentialPlaneBootCtx>,
    /// Explicit current resource policy, absent when authentication or ReBAC
    /// enforcement is unavailable. This is not a Session/storage grant provider.
    #[cfg(feature = "rebac")]
    pub current_resource_grants: Option<Arc<CurrentResourceGrants>>,
}

/// Resources belonging to the cluster credential authority, never a user runtime.
pub struct CredentialPlaneBootCtx {
    /// The same consensus backing the cluster's credential store.
    pub consensus: nexus_raft::prelude::ZoneConsensus<nexus_raft::prelude::FullStateMachine>,
    /// The runtime owning that consensus; proposals must use this handle.
    pub runtime: tokio::runtime::Handle,
    /// The secret this start authenticates `sk-` keys with, on either
    /// transport; absent when the start serves certificate-only or open.
    pub api_key_secret: Option<String>,
}

/// Boxed service-decl builder — threaded from [`run_with_services`] into
/// `run_daemon` (the daemon path) so the generic bound doesn't ripple
/// through every async boot fn. Consumed once at bring-up (`FnOnce`).
type BoxedServiceDeclsBuilder =
    Box<dyn FnOnce(&ServiceBootCtx) -> Vec<kernel::kernel::ServiceDecl> + Send>;

/// The nexus-vfs-native service set this daemon boots with: the A2A messaging
/// substrate plus the managed-agent control plane (spawn/get/cancel + procfs /
/// workspace hooks + the raw ACP-subprocess spawner), the LLM-mount driver in
/// a `driver-ai` build, and the egress content gate in an `egress-gate` build.
///
/// Public because a co-host build needs THIS set with one entry replaced — the
/// managed-agent decl carrying a `SpawnTask` provider, so a spawn becomes an
/// in-process runtime body (that link lives at a binary edge that can depend on
/// both this crate and the runtime crate). Re-listing it there would be a copy of
/// this list, and a copy drifts the moment a service is added here: the co-host
/// would keep booting the old set while every test stayed green. Asking for the
/// set and swapping a named entry keeps "the co-host is this daemon plus a runtime
/// body" true in code instead of true by maintenance.
///
/// Ordered: `bring_up_services` installs in list order.
#[must_use]
pub fn default_service_decls(ctx: &ServiceBootCtx) -> Vec<kernel::kernel::ServiceDecl> {
    let managed_agent = match std::env::var_os("NEXUS_MANAGED_CHILD_PROFILE") {
        Some(path) if ctx.auth_armed && ctx.credential_plane.is_some() => {
            managed_agent::service_decl_with_child_profile(path.into())
        }
        Some(_) => kernel::kernel::ServiceDecl {
            name: managed_agent::SERVICE_NAME.to_string(),
            install: Box::new(|_| {
                Err("managed child profiles require an authenticated cluster".into())
            }),
        },
        None => managed_agent::service_decl(),
    };
    let services = vec![a2a::service_decl(ctx.auth_armed), managed_agent];
    // Present only in a `driver-ai` build. Without it an LLM mount can be
    // created and will store a request, but nothing turns that write into
    // a completion — so the driver ships with the connectors it drives,
    // never separately. Shadowed rather than built `mut`, so the default
    // build has no unused-mut to silence.
    #[cfg(feature = "driver-ai")]
    let services = {
        let mut services = services;
        services.push(llm_mount::service_decl());
        services
    };
    // Present only in an `egress-gate` build. Listed after a2a, so the
    // gate classifies the envelope as it will actually be written, stamp
    // included — though it does not depend on that: mutating hooks compose
    // (`NativeHookRegistry::dispatch_pre`), so the stamp and the
    // redaction both survive either order. Shadowed, same as above.
    //
    // The model plane is the third way out, and it can only exist where the
    // LLM mount driver does, so the prompt leaf is handed over only in a
    // `driver-ai` build. Which mounts lead off the node is the deployment's
    // to say (`NEXUS_EGRESS_GATE_MODEL_MOUNTS`). Ordering against the mount
    // driver is not load-bearing either: the driver fires in `on_post` and
    // reads the request back from storage, so it sends what the gate let
    // through.
    #[cfg(feature = "egress-gate")]
    let services = {
        let mut services = services;
        #[cfg(feature = "driver-ai")]
        let prompt_suffix = Some(llm_mount::PROMPT_SUFFIX);
        #[cfg(not(feature = "driver-ai"))]
        let prompt_suffix = None;
        services.push(egress_gate::service_decl_from_env(prompt_suffix));
        services
    };
    services
}

/// Default cluster daemon entry — [`default_service_decls`], unmodified. This is
/// what makes the production `nexusd-cluster` a complete agent host on its own,
/// with no separate assembly binary.
pub fn run() -> Result<()> {
    run_with_services(DEFAULT_BINARY_NAME, default_service_decls)
}

/// What `--version` and `--help` call this program when nobody says otherwise.
///
/// A composing binary passes its OWN name to [`run_with_services`]: this crate is a
/// library, so the product name belongs to whoever ships the executable. Getting that
/// wrong is not cosmetic — `nexusd-cohost` reported itself as `nexusd-cluster`, and the
/// two fail identically when an operator has deployed the wrong one (sessions sit in
/// `warming_up`, because the binary that hosts agents is the other one), so the first
/// question an incident asks had no way to be answered.
pub const DEFAULT_BINARY_NAME: &str = "nexusd-cluster";

/// Cluster daemon entry, parameterised by the service set. Boots the
/// kernel + federation, hands the declared services to
/// `Kernel::bring_up_services` (the ServiceRegistry is the single service
/// authority — no per-service install code lives in this boot path), then
/// serves. `build_decls` is invoked once, after the kernel + auth are up,
/// with a [`ServiceBootCtx`] carrying boot-derived config.
/// `binary_name` is what this program calls itself in `--version`, `--help` and usage
/// errors — see [`DEFAULT_BINARY_NAME`]. The version string it prefixes is still this
/// crate's ([`daemon_version_string`]), so a composing binary that wants its own build
/// identity in there stamps `NEXUSD_BUILD_VERSION` as well.
pub fn run_with_services<F>(binary_name: &'static str, build_decls: F) -> Result<()>
where
    F: FnOnce(&ServiceBootCtx) -> Vec<kernel::kernel::ServiceDecl> + Send + 'static,
{
    // Box the builder so it can be threaded through the async dispatch into
    // `run_daemon` (the daemon path) without a generic bound rippling
    // through every async fn.
    let build_decls: BoxedServiceDeclsBuilder = Box::new(build_decls);
    // Parsed through a command renamed to the CALLER, so every place clap prints the
    // program — version, help, usage on a bad flag — names the binary the operator
    // actually ran.
    let matches = Args::command().name(binary_name).get_matches();
    let args = match Args::from_arg_matches(&matches) {
        Ok(args) => args,
        // `get_matches` has already handled --help / --version / a bad flag by exiting;
        // reaching here means the derive and the parsed matches disagree, which is a
        // build-time mismatch rather than operator input.
        Err(e) => e.exit(),
    };
    // Held until this function returns so the non-blocking log writer
    // thread stays alive and flushes on shutdown. Subcommands log to
    // stderr — their stdout is data a caller captures. `serve-local` is
    // a daemon, not a data-emitting subcommand, so it logs to stdout
    // like the default (no-subcommand) daemon.
    let is_daemon = matches!(
        args.cmd,
        None | Some(Cmd::ServeLocal { .. } | Cmd::ServeUser { .. })
    );
    if is_daemon && args.common.plugin_dir.is_some() {
        // Plugins consume this process-level data-root contract. Resolve it from
        // the same CLI arguments before tracing and runtime threads are started.
        std::env::set_var("NEXUS_DATA_DIR", &args.common.data_dir);
    }
    let _tracing_guard = install_tracing(/* logs_to_stderr */ !is_daemon);
    // Before any runtime or store opens a descriptor: see `open_files`.
    #[cfg(unix)]
    if is_daemon {
        match open_files::raise_open_file_limit() {
            Ok((before, after)) if after > before => {
                tracing::info!(before, after, "raised the open-file soft limit");
            }
            Ok(_) => {}
            Err(why) => tracing::warn!("could not raise the open-file soft limit: {why}"),
        }
    }
    // Size the multi-thread runtime against the host: federation
    // gRPC + raft IO is IO-bound, so the kernel `available_parallelism`
    // estimate (logical cores under cgroup / affinity constraints) is
    // the right target. Falls back to 2 — the previous hard-coded
    // worker count — when the platform can't report a value (e.g.
    // bare-metal probes that aren't WASI-style sandboxed but lack
    // `_SC_NPROCESSORS_ONLN`).
    let workers = contracts::recommended_worker_threads(2);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .thread_name("nexusd-cluster")
        .build()
        .context("build tokio runtime")?
        .block_on(async move {
            match args.cmd {
                None => run_daemon(args.common, build_decls).await,
                Some(Cmd::ServeUser {
                    owner,
                    credential,
                    backend_config,
                    crl_endpoint,
                    crl_file,
                }) => {
                    let crl = match (crl_endpoint, crl_file) {
                        (Some(endpoint), None) => user_runtime::CrlSource::Endpoint(endpoint),
                        (None, Some(file)) => user_runtime::CrlSource::File(file),
                        _ => anyhow::bail!(
                            "serve-user needs exactly one of --crl-endpoint or --crl-file"
                        ),
                    };
                    user_runtime::serve(
                        args.common,
                        build_decls,
                        owner,
                        credential,
                        backend_config,
                        crl,
                    )
                    .await
                }
                Some(Cmd::ServeLocal { port }) => {
                    // Force the trusted-local-backend posture: loopback
                    // bind + plaintext. auth_posture then grants the
                    // no-auth start without `--insecure-no-auth`.
                    let mut common = args.common;
                    common.bind_addr = Some(format!("127.0.0.1:{port}"));
                    common.no_tls = true;
                    run_daemon(common, build_decls).await
                }
                Some(Cmd::Share {
                    path,
                    zone_id,
                    parent_zone,
                    mount_at,
                    allow_empty,
                }) => {
                    run_share(
                        args.common,
                        &parent_zone,
                        &path,
                        &zone_id,
                        mount_at.as_deref(),
                        allow_empty,
                    )
                    .await
                }
                Some(Cmd::Auth { action }) => run_auth(args.common, action).await,
                Some(Cmd::ForeignCa { action }) => run_foreign_ca(args.common, action).await,
                Some(Cmd::Doctor {
                    data_dir,
                    zone,
                    live: false,
                    ..
                }) => doctor::run(&data_dir, zone.as_deref()),
                Some(Cmd::Doctor {
                    data_dir,
                    zone,
                    live: true,
                    stall_secs,
                }) => {
                    let (endpoint, tls) = local_daemon_dial(&args.common, &data_dir)?;
                    doctor::run_live(
                        &endpoint,
                        tls,
                        &data_dir,
                        zone.as_deref(),
                        Duration::from_secs(stall_secs),
                    )
                    .await
                }
                Some(Cmd::Reset {
                    data_dir,
                    identity_dir,
                    yes,
                }) => run_reset(&data_dir, identity_dir.as_deref(), yes),
                Some(Cmd::Join {
                    peer_addr,
                    remote_zone_id,
                    local_path,
                    parent_zone,
                    as_role,
                }) => {
                    run_join(
                        args.common,
                        &peer_addr,
                        &remote_zone_id,
                        &local_path,
                        &parent_zone,
                        as_role.is_learner(),
                    )
                    .await
                }
                Some(Cmd::RemoveVoter {
                    peer_addr,
                    zone_id,
                    target,
                }) => run_remove_voter(&peer_addr, &zone_id, target).await,
                Some(Cmd::EnrollToken {}) => run_enroll_token(&args.common),
                Some(Cmd::EndorseEnrollmentHandoff(approval)) => {
                    approval.run(&args.common.data_dir, std::io::stdin().lock())
                }
                Some(Cmd::RenewCertificate {}) => run_renew_certificate(&args.common).await,
                Some(Cmd::Enroll { peer_addr, token }) => {
                    // `join_cluster_and_provision_tls` spins its own runtime and
                    // `block_on`s it, so it must run OFF this async worker or it
                    // panics with the nested-runtime error. Move it to the
                    // blocking pool (same shape as offline `auth mint`, #176).
                    tokio::task::spawn_blocking(move || {
                        run_enroll(&args.common, &peer_addr, &token)
                    })
                    .await
                    .context("enroll task panicked")?
                }
            }
        })
}

/// `enroll-token` — mint an EXTRA CA-fingerprint-pinned join token (founder).
///
/// The day-1 TLS bootstrap already mints one and `--accept-enrollments` prints
/// it at boot, so this is only for rotating / adding a token. Bootstraps this
/// data dir's cluster CA if absent, mints a fresh token, APPENDS its hash to the
/// accepted set (`tls/join-token-hash`) — the boot token and prior mints stay
/// valid — and prints the token to stdout (everything else goes to stderr). A
/// running founder reads that set LIVE per enrollment, so a token minted here
/// is accepted WITHOUT a restart.
fn run_enroll_token(common: &CommonArgs) -> Result<()> {
    let tls_dir = common.data_dir.join("tls");
    std::fs::create_dir_all(&tls_dir)
        .with_context(|| format!("create tls dir {}", tls_dir.display()))?;
    let ca_path = tls_dir.join("ca.pem");
    let ca_key_path = tls_dir.join("ca-key.pem");
    if !ca_path.exists() {
        let (ca_pem, ca_key_pem) = nexus_raft::transport::generate_zone_ca(contracts::ROOT_ZONE_ID)
            .map_err(|e| anyhow::anyhow!("generate cluster CA: {e}"))?;
        std::fs::write(&ca_path, &ca_pem)
            .with_context(|| format!("write {}", ca_path.display()))?;
        // The cluster CA key signs every node and agent identity in the cluster;
        // world-readable it would let any local user mint them.
        lib::transport_primitives::write_secret(&ca_key_path, &ca_key_pem)
            .with_context(|| format!("write {}", ca_key_path.display()))?;
        tracing::info!(ca = %ca_path.display(), "bootstrapped cluster CA for enrollment");
    }
    let ca_pem = std::fs::read(&ca_path).with_context(|| format!("read {}", ca_path.display()))?;
    let (token, hash) = nexus_raft::transport::generate_join_token(&ca_pem)
        .map_err(|e| anyhow::anyhow!("mint join token: {e}"))?;
    // APPEND (not overwrite) so the new token JOINS the accepted set — the boot
    // token and any prior mints stay valid (safe rotation). A running founder
    // reads this file live per enrollment, so the token works WITHOUT a restart.
    nexus_raft::transport::append_join_token_hash(&tls_dir.join("join-token-hash"), &hash)
        .with_context(|| "append join-token-hash")?;
    // Token is DATA → stdout; guidance → stderr, so a caller can capture just
    // the token.
    println!("{token}");
    eprintln!(
        "join token minted (pinned to this cluster's CA; appended to the accepted \
         set — a running founder honors it live, no restart). On the new node run \
         one command:\n  \
         nexusd-cluster --advertise-addr <THAT_NODE_OVERLAY:PORT> \
         --peers <FOUNDER_OVERLAY:PORT> --token <token>"
    );
    Ok(())
}

/// `enroll` — PRE-provision a signed mTLS node cert from a founder (joiner).
///
/// Why enrollment could not proceed.
///
/// Each variant is ESTABLISHED, not guessed. The first version of this inferred
/// the cause by substring-matching the transport error's `Display`, and a live
/// run disproved it immediately: tonic collapses a refused connection into
/// `transport error` with no OS detail, so a refusal was reported as "neither a
/// refusal nor a timeout" and sent the operator after the token. The unit test
/// had passed because it fed in the string the author ASSUMED tonic produces.
///
/// So the classification now comes from a connect this binary performs itself,
/// where the `io::ErrorKind` is a fact rather than a rendering.
#[derive(Debug, PartialEq, Eq)]
enum EnrollmentBlock {
    /// `host:port` did not resolve to any address.
    Unresolved,
    /// Our own TCP connect to the enrollment port failed, with its real kind.
    Connect(std::io::ErrorKind),
    /// The port accepted a connection, so the failure is past the network.
    /// Carries the transport/protocol error verbatim.
    Handshake(String),
}

/// Connect to the enrollment port to establish reachability before attempting
/// the handshake.
///
/// A deliberate extra round trip. It buys a classification the RPC cannot give
/// back (see [`EnrollmentBlock`]), and on the failure paths it is strictly
/// faster than the RPC's own retry budget. On success it costs one TCP
/// handshake against a port we are about to use anyway.
fn probe_enrollment_port(enroll_target: &str, timeout: std::time::Duration) -> EnrollmentBlock {
    use std::net::ToSocketAddrs;
    let Ok(mut addrs) = enroll_target.to_socket_addrs() else {
        return EnrollmentBlock::Unresolved;
    };
    let Some(addr) = addrs.next() else {
        return EnrollmentBlock::Unresolved;
    };
    match std::net::TcpStream::connect_timeout(&addr, timeout) {
        // Reachable. `Handshake` is the right shape for "anything that happens
        // from here is past the network", and the empty string is replaced by
        // the real error if the RPC then fails.
        Ok(_) => EnrollmentBlock::Handshake(String::new()),
        Err(e) => EnrollmentBlock::Connect(e.kind()),
    }
}

/// Render an enrollment failure as something that says what to check next.
///
/// The joiner is the blind side of this handshake: it cannot see the founder's
/// process table, its bind address or its firewall. Both entry points used to
/// wrap the transport error verbatim, which reads as `transport error` and
/// nothing more, exactly when the caller has least information. A doc cannot
/// fix that — whoever hits it is reading a terminal, and that is as true of an
/// agent driving the CLI as of a person.
///
/// Lives next to [`enroll_port_addr`] because the offset rule it explains is
/// defined there; a message in the transport crate would have to restate it.
fn enrollment_failure(
    data_plane_addr: &str,
    enroll_target: &str,
    block: EnrollmentBlock,
) -> anyhow::Error {
    let diagnosis = match &block {
        EnrollmentBlock::Unresolved => format!(
            "`{enroll_target}` did not resolve to an address. Supply the \
             founder's overlay IP rather than a hostname — an OS hostname \
             usually does not resolve through an overlay network, which is why \
             `--advertise-addr` demands an IP."
        ),
        EnrollmentBlock::Connect(std::io::ErrorKind::ConnectionRefused) => {
            "The connection was REFUSED, so packets reach that host and nothing \
             is listening on the enrollment port. Either the founder is not \
             running, or it was started without `--accept-enrollments`."
                .to_string()
        }
        EnrollmentBlock::Connect(std::io::ErrorKind::TimedOut) => {
            "The connection TIMED OUT rather than being refused, so the packet \
             was DROPPED rather than rejected.\n\
             This one is NOT conclusive, and it is worth knowing why: a host \
             behind a TUN VPN or a default-deny firewall drops packets to a \
             CLOSED port too, instead of answering with a reset. So a timeout \
             means either (a) something is filtering a port that is open, or \
             (b) nothing is listening on a host that does not send resets.\n\
             Check in this order. The enrollment port is a fixed offset ABOVE \
             the data-plane port, so an operator who opened the data port and \
             stopped has left this one closed — that is (a) and it is the most \
             common cause. On Windows also check per-program BLOCK rules: they \
             beat port Allow rules and accumulate per binary PATH, so a rebuilt \
             or relocated daemon can be blocked while its port still shows as \
             allowed. If both look right, it is (b), and only the far side's \
             process list can tell you."
                .to_string()
        }
        EnrollmentBlock::Connect(kind) => format!(
            "The connect failed as `{kind:?}` — neither refused nor timed out. \
             Treat it as a transport fault on the path rather than a founder \
             or a token problem."
        ),
        EnrollmentBlock::Handshake(err) => format!(
            "The enrollment port ACCEPTED a connection, so the network is fine \
             and the handshake itself failed: {err}. Suspect the token first — \
             wrong cluster, or a stale one whose pinned CA fingerprint no \
             longer matches the founder's CA."
        ),
    };
    // The far-operator note only helps when the problem could be on that
    // machine. After a successful connect it would be misdirection.
    let far_side = if matches!(block, EnrollmentBlock::Handshake(_)) {
        String::new()
    } else {
        "\n\nFrom here a founder process that has exited and a founder that \
         bound the wrong address are indistinguishable: both answer ICMP and \
         drop TCP. Whoever owns that machine should report two facts rather \
         than a guess — whether the process is alive, and what it actually \
         bound (expect 0.0.0.0, not 127.0.0.1)."
            .to_string()
    };
    anyhow::anyhow!(
        "enroll against {enroll_target} failed.\n\n{diagnosis}\n\n\
         Note {enroll_target} was DERIVED from the data-plane address \
         {data_plane_addr} you supplied — you do not type it, and it is not a \
         typo if it differs from what you expected.{far_side}"
    )
}

/// Thin CLI over [`nexus_raft::join_cluster_and_provision_tls`]: `peer_addr` is
/// the founder's DATA-PLANE address (same as `--peers`); the enrollment port is
/// derived from it ([`enroll_port_addr`], `+1`). Presents the join token,
/// verifies the returned CA against the fingerprint pinned in the token, and
/// writes the bundle into `<data-dir>/tls/`. Usually unnecessary — the daemon
/// auto-enrolls from `--token` at boot; this only pre-provisions the cert.
fn run_enroll(common: &CommonArgs, peer_addr: &str, token: &str) -> Result<()> {
    let tls_dir = common.data_dir.join("tls");
    let enroll_target = enroll_port_addr(peer_addr)?;
    // Establish reachability before the handshake, so a failure past this point
    // is provably not the network.
    let probe = probe_enrollment_port(&enroll_target, std::time::Duration::from_secs(5));
    if !matches!(probe, EnrollmentBlock::Handshake(_)) {
        return Err(enrollment_failure(peer_addr, &enroll_target, probe));
    }
    nexus_raft::join_cluster_and_provision_tls(&enroll_target, token, &common.data_dir).map_err(
        |e| {
            enrollment_failure(
                peer_addr,
                &enroll_target,
                EnrollmentBlock::Handshake(e.to_string()),
            )
        },
    )?;
    eprintln!(
        "enrolled: cluster cert written to {}. This node can now boot into the mTLS \
         federation — set `--peers <cluster-member>` and start it normally.",
        tls_dir.display()
    );
    Ok(())
}

/// Operator-facing wrapper around
/// [`nexus_raft::transport::call_remove_voter_rpc`].  See the
/// [`Cmd::RemoveVoter`] docstring for the operator flow.  Followers
/// return a leader_address; we follow the redirect once before failing
/// loud — matching the pattern in `run_join` / `bootstrap_or_join_zone`.
async fn run_remove_voter(peer_addr: &str, zone_id: &str, target_node_id: u64) -> Result<()> {
    // Parse operator-facing bare `host:port` and coerce to the http URL
    // the tonic Endpoint helper expects.  Reject the legacy `id@host:port`
    // form the same way `run_join` does.
    let peer = NodeAddress::parse_operator_addr(peer_addr, /* use_tls */ false)
        .map_err(|e| anyhow::anyhow!("--peer-addr parse '{}': {}", peer_addr, e))?;
    let endpoint = peer.endpoint.clone();

    let attempt = |endpoint: String| async move {
        nexus_raft::transport::call_remove_voter_rpc(
            &endpoint,
            zone_id,
            target_node_id,
            // Operator CLI dials plaintext (parsed with use_tls=false above);
            // mTLS support here would load the node's on-disk TLS bundle from
            // <data_dir>/tls/ — a separate follow-up, not a boot-path caller.
            None,
            /* timeout_secs */ 15,
        )
        .await
        .map_err(|e| anyhow::anyhow!("RemoveVoter RPC: {}", e))
    };

    let result = attempt(endpoint.clone()).await?;
    let result = if !result.success {
        if let Some(leader_addr) = result.leader_address.clone() {
            tracing::info!(
                initial_peer = %endpoint,
                leader = %leader_addr,
                "RemoveVoter: follower redirect -- retrying on leader",
            );
            let leader_endpoint =
                if leader_addr.starts_with("http://") || leader_addr.starts_with("https://") {
                    leader_addr
                } else {
                    format!("http://{leader_addr}")
                };
            attempt(leader_endpoint).await?
        } else {
            result
        }
    } else {
        result
    };

    if !result.success {
        return Err(anyhow::anyhow!(
            "RemoveVoter refused: error={:?}, leader_address={:?}",
            result.error,
            result.leader_address,
        ));
    }

    println!("Removed voter node_id={target_node_id} from zone '{zone_id}' via {peer_addr}",);
    Ok(())
}

/// Bundle returned by [`open_zone_manager`].  Carries the opaque
/// `node_id` minted/loaded from `<data_dir>/.node_id` plus the
/// structured peer address book and self-address derived from
/// `--bind-addr`/`--hostname`.  `run_daemon` hands the lot to
/// [`bootstrap_or_join_zone`] which owns the actual root-zone
/// dispatch.
///
/// Two peer-list fields on purpose — same value shape, different
/// semantics, different consumers, different downstream contracts.
/// Do NOT be tempted to merge them; see the trade-off in the peer-
/// identity + bootstrap-safety PR body for why unifying strictly
/// weakens either the S3 identity-reconnect contract or the root
/// SOLO-invariant defense-in-depth.
struct ZoneManagerBundle {
    zm: std::sync::Arc<ZoneManager>,
    node_id: u64,
    self_address: String,
    /// CLI `--peers` / `NEXUS_PEERS` ONLY — this is what
    /// `bootstrap_or_join_zone("root", ..., peers=)` receives.  Root
    /// is per-node SOLO by contract (`distributed_coordinator.rs`
    /// SOLO-invariant guard), and non-empty here on root triggers a
    /// hard-fail.  Identity-persisted peers MUST NOT flow into this
    /// field — they're the S3 reconnect hint (survives data_dir wipe),
    /// not a bootstrap dispatch input.
    cli_peer_addrs: Vec<NodeAddress>,
    /// Identity ∪ CLI union re-persisted to `identity.json` at boot.
    /// Two consumers:
    ///   (a) `ZoneManager`'s seed addresses — RPC targets that survive a
    ///       `data_dir` wipe (S3 identity contract).
    ///   (b) split-brain guard around `bootstrap_static` — non-empty
    ///       here + `--cluster-init` set = both-founder
    ///       misconfig, fail loud rather than wedge downstream.
    /// MUST NOT flow into `bootstrap_or_join_zone(peers=)` for root —
    /// see the `cli_peer_addrs` docstring above.
    identity_persisted_peers: Vec<String>,
    /// `identity.json`'s per-zone role intent at boot, recorded when each
    /// zone was set up on this node.  Empty on fresh nodes.  Feeds
    /// `BootConfig::identity_zones` so the S3 Phase B auto-reconnect path
    /// knows which zones to JoinZone against.
    identity_zones: Vec<nexus_raft::identity::IdentityZone>,
}

/// How a node publishes a federation zone — the one sentence that answers "why can a
/// peer not see my zone?".
///
/// One constant because four call sites need it: the boot summary, the two joiner
/// waits, the `DiscoverZones`-returned-nothing log, and the locked-data-dir error. They
/// are reached from different machines in the same investigation — the joiner's log
/// sends you to the founder's — so the answer has to be identical in all of them, and
/// the day a live-daemon `share` exists it has to change in all of them at once.
///
/// Boot-time first, deliberately: it needs no downtime and it is what a running cluster
/// should be using. `share` is the offline tool for content that already exists.
const HOW_TO_PUBLISH_A_ZONE: &str = "declare it at boot with `--cluster-init <zone> \
     --cluster-init-mount <path>=<zone>` (no downtime), or, with the daemon STOPPED, \
     run `nexusd-cluster share <path> --zone-id <zone> --mount-at <path>` to publish a \
     subtree that already has content";

/// What to tell an operator whose offline command met a running daemon.
///
/// Reached by matching [`nexus_raft::raft::RaftError::DataDirLocked`], never by reading
/// error prose: the storage layer classifies redb's `DatabaseAlreadyOpen` and each hop
/// keeps the fact in its own vocabulary, so this text is the only place that turns it
/// into advice.
///
/// `share` / `join` / `auth` work directly on a stopped node's storage. That contract
/// is invisible until it bites, and what it produced was a redb sentence about a lock —
/// true, and useless unless you already knew these were offline tools.
fn data_dir_locked_error(data_dir: &std::path::Path, store_path: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "another process already has this data dir open: {}\n\n\
         This command operates directly on a stopped node's storage, so it cannot run \
         while a daemon is serving that directory — the daemon holds the store lock \
         ({store_path}).\n\n\
         If you are publishing a federation zone: {HOW_TO_PUBLISH_A_ZONE}.\n\n\
         Otherwise stop the daemon, re-run this command, and start it again.",
        data_dir.display(),
    )
}

/// Apply the same typed storage guidance when a zone opens after construction.
fn zone_manager_error(
    common: &CommonArgs,
    context: impl std::fmt::Display,
    error: nexus_raft::raft::RaftError,
) -> anyhow::Error {
    match error {
        nexus_raft::raft::RaftError::DataDirLocked(store_path) => {
            data_dir_locked_error(&common.data_dir, &store_path)
        }
        nexus_raft::raft::RaftError::ListenerAddressInUse(address) => anyhow::anyhow!(
            "cannot open runtime for data dir {}: another process holds listener {address}.\n\n\
             If that process serves this directory, stop the daemon before running this command. \
             A separate node requires its own reachable listener address.\n\n\
             If you are publishing a federation zone: {HOW_TO_PUBLISH_A_ZONE}.",
            common.data_dir.display(),
        ),
        other => anyhow::anyhow!("{context}: {other}"),
    }
}

/// Where this `ZoneManager`'s raft transport listens.
///
/// A `ZoneManager` always starts a raft gRPC server, and the address it takes is
/// the daemon's. For a daemon that is the point. For a one-shot subcommand it is
/// collateral: `auth mint` took `0.0.0.0:2126` for the second it ran, so on a
/// machine that hosts a node the mint failed with `bind … os error 10048` and a
/// daemon log — which reads as "the mint is broken". It also meant
/// `cargo test --workspace` could not pass on any developer box running a node,
/// because the cluster harness shells out to that subcommand.
///
/// [`Self::Private`] is NOT a general "offline subcommand" setting, and the
/// distinction is a raft one: a peer's append/vote RESPONSES are delivered to our
/// server address, so a command that needs quorum from other voters must be
/// reachable. It is legal only where the zone is solo — which the credential path
/// establishes and enforces (per-node `root` under `--no-tls`, or the founder's
/// sole-voter control zone, with enrolled joiners refused outright). `share` and
/// `join` keep [`Self::Advertised`] for exactly that reason.
enum ListenerBind {
    /// The daemon's advertised bind — peers dial it.
    Advertised,
    /// Loopback on an ephemeral port: a listener nothing else can reach, for a
    /// solo zone that nothing else needs to reach.
    Private,
}

/// What a node is on its data dir: the display hostname, the Raft node id and,
/// under TLS, the certificate bundle in `<data_dir>/tls/`.
struct LocalNode {
    hostname: String,
    /// The data dir, as the UTF-8 string the raft layer takes.
    zones_dir: String,
    node_id: u64,
    tls: Option<TlsFiles>,
}

/// Load this data dir's [`LocalNode`]; a first start creates what it finds
/// absent.
///
/// Node identity is read from (or minted into) `<data_dir>/.node_id`
/// via [`read_or_mint_node_id`] — the same SSOT Python `nexusd` uses.
/// Decoupling node_id from hostname is the PR #3996 contract: a
/// wiped-and-rejoined node's fresh random ID has
/// `Progress[new_id].matched=0` from the moment AddNode commits, so
/// heartbeats with `m.commit=0` cannot trip raft-rs 0.7's
/// `commit_to`'s stale-`Progress` panic.
///
/// Under TLS, [`bootstrap_tls`] reuses the bundle on disk (an enrolled node
/// holds `ca.pem` and its node certificate) and, for a dir that holds none,
/// signs this node's certificate with the cluster CA: the one `enroll-token`
/// minted ahead of the first start, or a CA generated here (`ca.pem` +
/// `ca-key.pem`). A node that founds its own cluster therefore holds the CA
/// key from the moment this returns; the daemon provisions the TLS plane's
/// API-key secret on that fact ([`provision_api_key_secret`]).
fn open_local_node(common: &CommonArgs) -> Result<LocalNode> {
    std::fs::create_dir_all(&common.data_dir)
        .with_context(|| format!("create data dir {}", common.data_dir.display()))?;

    let hostname = resolve_hostname(common.hostname.as_deref());
    let zones_dir = common
        .data_dir
        .to_str()
        .context("data_dir must be UTF-8")?
        .to_string();

    // Opaque random `node_id` per first boot, persisted to
    // `<data_dir>/.node_id`.  Restart loads the persisted value;
    // wipe-rejoin mints a fresh ID (see fn doc).
    let node_id = read_or_mint_node_id(&zones_dir)
        .map_err(|e| anyhow::anyhow!("read_or_mint_node_id: {}", e))?;

    let tls = if common.no_tls {
        tracing::warn!("TLS disabled (--no-tls / NEXUS_NO_TLS); plaintext gRPC");
        None
    } else {
        let bundle = bootstrap_tls(
            &common.data_dir,
            contracts::ROOT_ZONE_ID,
            &hostname,
            node_id,
            // Fold `--advertise-addr` into the self-signed cert's SAN so
            // cross-machine peers dialing this node's overlay IP can validate
            // its server cert (auth-on federation over Tailscale/VPN).
            common.advertise_addr.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!("TLS bootstrap failed: {}", e))?;
        Some(TlsFiles {
            cert_path: bundle.node_cert_path,
            key_path: bundle.node_key_path,
            ca_path: bundle.ca_path.clone(),
            ca_key_path: Some(bundle.ca_key_path),
            join_token_hash: Some(bundle.join_token_hash),
        })
    };

    Ok(LocalNode {
        hostname,
        zones_dir,
        node_id,
        tls,
    })
}

/// Open a `ZoneManager` against the data dir as `node`, sharing the daemon's
/// startup conventions. Used by `daemon` and the offline `share`/`join`/`auth`
/// subcommands.
fn open_zone_manager(
    common: &CommonArgs,
    node: LocalNode,
    extra_grpc_services: Option<tonic::service::Routes>,
    load_policy: ZoneLoadPolicy,
    listener: ListenerBind,
) -> Result<ZoneManagerBundle> {
    let LocalNode {
        hostname,
        zones_dir,
        node_id,
        tls,
    } = node;
    let use_tls = !common.no_tls;

    // Parse `--peers` into structured `NodeAddress` entries.  Merge
    // with the node-bound `identity.json` peer list so a cold-boot
    // after `<data_dir>` cleanup does not need operator re-specifying
    // `--peers`.  Identity's `peers[]` is a *transport seed*, NOT a
    // `ConfState` shadow (ConfState is independent, mutated only by
    // ConfChange via JoinZone in `bootstrap_or_join_zone`).
    //
    // See `docs/federation-architecture.md` § 6.3.1 — the split scopes
    // identity narrowly to the address book; `node_id` intentionally
    // stays at `<data_dir>/.node_id` under the rotate-on-wipe raft
    // heartbeat invariant.
    // Operator-facing strict parse: rejects `<id>@host:port`, forces
    // bare `host:port`.  See PeerAddress::parse_operator_addr.
    let cli_peer_addrs: Vec<NodeAddress> =
        NodeAddress::parse_peer_list_operator(&common.peers, use_tls)
            .map_err(|e| anyhow::anyhow!("--peers/NEXUS_PEERS parse: {}", e))?;
    // Identity persistence uses the operator-facing bare form so a
    // subsequent cold-boot load through `parse_operator_addr` never
    // trips the id-prefix rejection.
    let cli_peer_strs: Vec<String> = cli_peer_addrs
        .iter()
        .map(NodeAddress::to_operator_str)
        .collect();

    let identity_dir = common
        .identity_dir
        .clone()
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    if identity_dir.starts_with(&common.data_dir) {
        tracing::warn!(
            identity_dir = %identity_dir.display(),
            data_dir = %common.data_dir.display(),
            "identity_dir lives under data_dir — cache-loss cleaners \
             that remove data_dir will also destroy identity; consider \
             --identity-dir <outside-data-dir>",
        );
    }
    let identity_loaded = nexus_raft::identity::load(&identity_dir)
        .map_err(|e| anyhow::anyhow!("identity load: {}", e))?;
    let identity_persisted =
        nexus_raft::identity::persist_peers(&identity_dir, &identity_loaded, &cli_peer_strs)
            .map_err(|e| anyhow::anyhow!("identity persist_peers: {}", e))?;

    // Feed the merged (identity ∪ CLI) list through NodeAddress so
    // self-address validation runs on the full set (an
    // identity-persisted peer that happens to match self_address must
    // still be rejected at parse time, not after `Zone registered`).
    //
    // The MERGED list seeds `ZoneManager`'s transport peer map (i.e.
    // "who might this node dial for federation") but does NOT
    // propagate into `bundle.cli_peer_addrs` — which is CLI-only, per
    // the struct docstring.  Reason: root is per-node SOLO, and
    // `bootstrap_or_join_zone("root", ..., peers=merged, ...)` would
    // hit the SOLO-invariant guard as soon as identity persisted a
    // sharedzone-leader peer.  Post-restart joiners in cc-tasks-share
    // topology reproduced exactly this cascade — identity carried
    // founder's address, root bootstrap errored, daemon exited,
    // sharedzone lost quorum, founder's FUSE writes hung with I/O
    // error.
    let merged_peers_joined = identity_persisted.peers.join(",");
    // Identity persistence is operator-strict too — see
    // `parse_operator_addr` docstring.
    let merged_peer_addrs: Vec<NodeAddress> =
        NodeAddress::parse_peer_list_operator(&merged_peers_joined, use_tls)
            .map_err(|e| anyhow::anyhow!("identity peers parse: {}", e))?;

    // Advertise address — used as `StepMessage.sender_address` so the
    // peer-map runtime SSOT can learn this node's reachable endpoint.
    //
    // SSOT precedence:
    //   1. `--advertise-addr` / NEXUS_ADVERTISE_ADDR (explicit; required
    //      for cross-machine federation over overlay networks).
    //   2. Fallback `<hostname>:<bind_port>` (matches pre-PR behaviour;
    //      fine for single-node tests, breaks cross-machine federation
    //      whenever the OS hostname does not resolve through the
    //      overlay — see warn_if_self_address_unreachable below).
    let effective_bind = common.effective_bind_addr();
    let bind_port = effective_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(2126);
    // What the raft server BINDS, which is not always the address this node IS: a
    // private listener still derives its identity and `self_address` from the
    // configured bind, because those are persisted and read back by peers. Deriving
    // them from an ephemeral port instead would write `<host>:0` into the identity
    // — the same class of mistake as pointing a dial target at a listener.
    let listen_addr = match listener {
        ListenerBind::Advertised => effective_bind.clone(),
        ListenerBind::Private => "127.0.0.1:0".to_string(),
    };
    // A remote peer (any peer NOT on loopback) means this is a cross-machine
    // cluster: a loopback / wildcard / bare-hostname advertise is then
    // unreachable and must fail loud rather than silently wedge the zone.
    let has_remote_peer = merged_peer_addrs.iter().any(|p| {
        peer_host(&p.to_raft_peer_str())
            .map(|h| !host_is_loopback(h))
            .unwrap_or(false)
    });
    let self_address = resolve_self_address(
        common.advertise_addr.as_deref(),
        &hostname,
        bind_port,
        has_remote_peer,
        merged_peer_addrs.len(),
    )?;

    // Exclude self from the peer address book — warn, don't crash. Self is
    // never a transport peer (it joins via bootstrap / AddNode, PR #3996
    // opaque-ID contract). A self-entry can appear from an operator listing
    // self OR a stale learned entry that survived in the persisted identity;
    // hard-failing on it would BRICK a restart (the daemon could never boot
    // again without hand-editing identity.json). Filter on the MERGED set so
    // both sources are handled. Raft membership (ConfState) is untouched.
    let merged_peer_addrs = peers_excluding_self(&merged_peer_addrs, &self_address);
    let merged_peers_str: Vec<String> = merged_peer_addrs
        .iter()
        .map(NodeAddress::to_raft_peer_str)
        .collect();

    let zm = ZoneManager::with_node_id_opts(
        &hostname,
        node_id,
        &zones_dir,
        merged_peers_str,
        &listen_addr,
        tls,
        Some(self_address.clone()),
        extra_grpc_services,
        load_policy,
    )
    .map_err(|e| zone_manager_error(common, "ZoneManager::with_node_id", e))?;

    // S3 Phase B: hand the identity directory to the zone registry so
    // every future zone setup (both static founder and JoinZone joiner
    // paths) records its role intent.  Must happen BEFORE
    // `bootstrap_or_join_zone` / `bootstrap_static_async`.
    zm.registry().set_identity_dir(identity_dir.clone());

    // Return CLI-only cli_peer_addrs (root bootstrap consumer) +
    // identity ∪ CLI union (transport seed + split-brain guard
    // consumer) — see `ZoneManagerBundle` docstring for why they're
    // distinct fields, not merged.
    Ok(ZoneManagerBundle {
        zm,
        node_id,
        self_address,
        cli_peer_addrs,
        identity_persisted_peers: identity_persisted.peers,
        identity_zones: identity_persisted.zones,
    })
}

/// Which zone holds this node's cluster-control state (credentials, the zone
/// runtime's operation journal and deletion registry): the control zone
/// under TLS, the per-node root otherwise.
fn control_home(no_tls: bool) -> &'static str {
    if no_tls {
        contracts::ROOT_ZONE_ID
    } else {
        contracts::CONTROL_ZONE_ID
    }
}

/// Wire the R12 deletion-epoch source onto the zone manager's registry,
/// bound to the epoch home (the control zone under TLS, the per-node root
/// otherwise). Shared by the daemon's boot wire points and the offline CLI
/// subcommands (`run_share`/`run_join`), so every path that can create or
/// join zones consults the replicated deletion registry. `None` = the
/// epoch zone is not hosted on this node (e.g. a first-boot founder has no
/// control zone yet): pre-R12 behavior, no protection.
fn wire_deletion_registry(
    zm: &nexus_raft::ZoneManager,
    no_tls: bool,
    node_id: u64,
) -> Option<Arc<nexus_raft::ZoneDeletionRegistry>> {
    let epoch_zone = control_home(no_tls);
    let z = zm.get_zone(epoch_zone)?;
    let reg = Arc::new(nexus_raft::ZoneDeletionRegistry::new(
        z.consensus_node(),
        z.runtime_handle(),
        node_id,
    ));
    zm.registry()
        .set_deletion_epoch_source(Arc::clone(&reg) as Arc<dyn nexus_raft::DeletionEpochSource>);
    Some(reg)
}

/// Prove the epoch zone's local replica is current: commit a fresh boot
/// marker through the leader. The put succeeds only once THIS replica has
/// applied the marker, which implies every earlier entry — any deletion
/// record included — has applied locally (raft replicates contiguously). An
/// index comparison (`applied >= commit`) cannot prove this on a follower:
/// right after a propose, the local `commit_index` is still stale, so an
/// index check passes immediately on OLD state. Degradation on a failed or
/// not-yet-visible put is a WARN — boot continues and the sweep runs on the
/// local replica's current state.
fn catch_up_epoch_zone(zm: &nexus_raft::ZoneManager, epoch_zone: &str, node_id: u64) {
    let Some(z) = zm.get_zone(epoch_zone) else {
        return;
    };
    let store = nexus_raft::control_state_store::ControlStateStore::new(
        z.consensus_node(),
        z.runtime_handle(),
        contracts::CONTROL_NS_BOOT_SYNC,
    );
    // Fixed key, upserted: the namespace does not grow per boot (a unique key
    // per boot would accumulate forever). The value records the boot time.
    let marker_key = format!("boot/{node_id}");
    let marker_value = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .to_string();
    if let Err(e) = store.put(&marker_key, marker_value.as_bytes()) {
        tracing::warn!(
            zone = %epoch_zone,
            error = %e,
            "boot-sync marker not applied on this replica; the anti-resurrection \
             sweep runs on the local replica's current state",
        );
    }
}

/// R12 runtime self-heal cadence: how often the daemon re-runs the
/// deletion purge. The boot sweep only sees the local control-zone
/// replica, so a node whose replica was behind at boot needs this runtime
/// pass to destroy a deleted zone it resumed in that window (the
/// materialize gate stops COLD zones from coming back; only this sweep
/// stops a zone that slipped through RESIDENT).
const DELETION_SWEEP_INTERVAL_SECS: u64 = 60;

/// Environment variables this binary once honoured and no longer reads, with
/// what replaced each.
///
/// A retired FLAG is self-reporting: clap rejects an unknown `--bootstrap-mode`
/// by name. A retired ENV VAR is silent — the process starts, ignores it, and
/// does something the operator did not ask for. For founder/joiner declarations
/// that silence is the worst possible failure: `NEXUS_FEDERATION_ZONES` set and
/// ignored means a node the operator believes is founding `sharedzone` founds
/// nothing, and the mistake surfaces later as an empty namespace or a peer that
/// cannot discover anything.
///
/// `NEXUS_FEDERATION_ZONES` is NOT dead repo-wide — `nexus-witness` still reads
/// it. The message says so, because "that variable does nothing" would be a lie
/// that sends someone to grep for a bug in the witness.
const RETIRED_ENV_VARS: &[(&str, &str)] = &[
    (
        "NEXUS_FEDERATION_ZONES",
        "use NEXUS_CLUSTER_INIT (founder-side zone declaration). Note this \
         variable IS still read by the separate `nexus-witness` binary; it is \
         `nexusd-cluster` that stopped honouring it",
    ),
    (
        "NEXUS_FEDERATION_MOUNTS",
        "use NEXUS_CLUSTER_INIT_MOUNTS (founder-side mount declaration)",
    ),
    (
        "NEXUS_BOOTSTRAP_MODE",
        "deleted with `--bootstrap-mode` (S3 Phase G): the daemon now derives \
         the boot action from data_dir state + identity + --peers + \
         --cluster-init via nexus_raft::bootstrap::plan_boot_action, so there \
         is nothing to declare",
    ),
];

/// Refuse to boot when a retired environment variable is set.
///
/// Deliberately a refusal and not a warning. A warning is the same outcome as
/// silence for anyone reading a log after the fact, and this class of mistake
/// travels: a stale runbook (or a stale memory of one) hands the old name to
/// the next operator, who sets it, sees a clean boot, and only finds out at the
/// far end of a federation bring-up.
fn refuse_retired_env_vars() -> Result<()> {
    let found: Vec<&(&str, &str)> = RETIRED_ENV_VARS
        .iter()
        .filter(|(name, _)| std::env::var_os(name).is_some_and(|v| !v.is_empty() && v != "0"))
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    let detail = found
        .iter()
        .map(|(name, replacement)| format!("  {name} — {replacement}"))
        .collect::<Vec<_>>()
        .join("\n");
    Err(anyhow::anyhow!(
        "{} retired environment variable(s) are set; nexusd-cluster does not read \
         them and would have started while silently ignoring your intent:\n{}\n\
         Unset them (or move the value to the replacement) and boot again.",
        found.len(),
        detail,
    ))
}

fn mount_root_filesystem(kernel: &Arc<Kernel>, common: &CommonArgs) -> Result<()> {
    // Before anything is served from it — see `refuse_root_fs_inside_zone_storage`.
    common.refuse_root_fs_inside_zone_storage()?;
    let root_fs = common.root_fs_path();
    std::fs::create_dir_all(&root_fs)
        .with_context(|| format!("create cluster root mount dir {}", root_fs.display()))?;
    let backend: Arc<dyn ObjectStore> = Arc::new(
        PathLocalBackend::new(&root_fs, /* fsync */ false)
            .with_context(|| format!("PathLocalBackend init at {}", root_fs.display()))?,
    );
    // Boot-tier mount: the same system/admin context the managed-agent
    // substrate uses for kernel-tier calls (see `raw_spawn`).
    let boot_ctx = OperationContext::new("system", "root", true, None, true);
    kernel
        .mount(
            "/",
            MountOptions::new(&boot_ctx, "local").with_backend(backend),
        )
        .map_err(|e| anyhow::anyhow!("mount / via path_local: {:?}", e))?;
    tracing::info!(
        root_fs = %root_fs.display(),
        "mounted host-fs at \"/\" via PathLocalBackend",
    );

    Ok(())
}

async fn run_daemon(common: CommonArgs, build_decls: BoxedServiceDeclsBuilder) -> Result<()> {
    // First, before any state is touched: a retired knob means the operator's
    // intent and this binary's behaviour have already diverged.
    refuse_retired_env_vars()?;
    authorization::validate(&common)?;
    let hostname = resolve_hostname(common.hostname.as_deref());
    tracing::info!(
        hostname = %hostname,
        bind = %common.effective_bind_addr(),
        data_dir = %common.data_dir.display(),
        "nexusd-cluster starting (daemon mode)",
    );

    // `--force` (R12/D9): the raft-side founder/bootstrap guards read this
    // env knob, not a threaded parameter — the decision is boot-scoped
    // ("this process may re-found deleted zones"), and threading it through
    // every bootstrap signature would churn the public seams for a flag
    // that exists to be rare.
    if common.force {
        std::env::set_var("NEXUS_FORCE_DELETED_ZONE_RECREATE", "1");
        tracing::warn!("--force: re-founding registry-deleted zones is ENABLED");
    }

    // S3 Phase G: single boot decision layer.  No more explicit
    // `--bootstrap-mode` from the operator — the daemon reads the
    // authoritative signals (`data_dir_has_root`, identity contents,
    // CLI `--peers`, `--cluster-init`) and dispatches through
    // `plan_boot_action`.  See `nexus_raft::bootstrap` for the full
    // decision matrix.
    let data_dir_has_root = common.data_dir.join("root").join("raft").exists();
    let peers_non_empty = common.peers.split(',').any(|s| !s.trim().is_empty());
    tracing::info!(
        peers_non_empty,
        data_dir_has_root,
        "boot inputs — see nexus_raft::bootstrap::plan_boot_action for dispatch",
    );

    // Zone ids the operator declared must satisfy the format BEFORE anything is
    // opened or created from them. Placed here, ahead of `open_zone_manager`,
    // because "refuse before creating" is the entire value: once an id is on
    // disk it is the first path segment of everything in that zone and can no
    // longer be changed.
    //
    // `parse_zones_str` is pure (split, trim, dedupe) and is called again later
    // where `init_zones` is bound for the boot plan. Parsing twice costs nothing
    // on a flag-sized input and is preferable to moving that binding several
    // hundred lines for the sake of this check.
    //
    // Split on `data_dir_has_root`:
    //
    //   * FIRST boot — refuse. Nothing exists yet, so refusing costs nothing.
    //   * RESTART — warn and continue. A node that has been serving for months
    //     must not fail to boot because an upgrade introduced a rule its id
    //     predates. A zone id cannot be migrated in place, so refusing would
    //     offer no way out either; turning a new lint into an outage is worse
    //     than the thing being prevented.
    // Both doors the operator can name a NEW zone through at boot: the zone
    // list, and the TARGET of a mount. The second was the gap — a mount names a
    // zone that gets created at boot just as surely as `--cluster-init` does,
    // and it went through unchecked while the flag beside it was validated.
    let declared_zones: Vec<String> =
        nexus_raft::federation::parse_zones_str(&common.cluster_init.join(","))
            .into_iter()
            .chain(
                nexus_raft::federation::parse_mounts_str(&common.cluster_init_mount.join(","))
                    .mounts
                    .into_values()
                    // A mount TARGET may legitimately name a zone the kernel
                    // owns: `/agents=root` mounts into the root zone, which
                    // always exists and is not being created here. The format
                    // rule is the tenant-facing one and refuses reserved ids, so
                    // applying it to a target would refuse a mount that creates
                    // nothing. Naming one in `--cluster-init` is the different
                    // claim — "found this zone" — and stays refused.
                    .filter(|zone| {
                        zone != contracts::ROOT_ZONE_ID && zone != contracts::CONTROL_ZONE_ID
                    }),
            )
            .collect();
    for zone in &declared_zones {
        if let Err(err) = contracts::zone_id::validate_zone_id(zone) {
            if data_dir_has_root {
                tracing::warn!(
                    zone = %zone,
                    reason = %err,
                    flag = "--cluster-init / --cluster-init-mount",
                    "declared zone id does not satisfy the zone-id format; kept because this                      node already has persisted state. The id is the first path segment of                      everything in the zone, so migrating means creating a conforming zone and                      moving the data — it cannot be renamed.",
                );
            } else {
                return Err(anyhow::anyhow!(
                    "declared zone id {zone:?} (--cluster-init / --cluster-init-mount) is not valid: {err}.
                       The id becomes the first path segment of everything in the zone and cannot                      be changed afterwards — pointing --cluster-init at a different id later                      creates a NEW empty zone and abandons the old one, with no error at any                      layer. Choose a conforming id now.",
                ));
            }
        }
    }

    // One-shot self-enrollment at boot (joiner side, k3s `agent --server
    // --token`). A certless node given `--token` + `--peers` provisions its
    // mTLS cert BEFORE `open_zone_manager` brings up the data plane: it dials
    // the founder's enrollment port (derived from the first peer via the same
    // `+1` convention the founder's listener uses — [`enroll_port_addr`]) and
    // writes ca/node/node-key into `<data-dir>/tls/`. `bootstrap_tls` then
    // REUSES that bundle instead of self-signing a fresh (unrelated) CA.
    // Skipped once a cert already exists, so restarts do not re-enroll.
    let use_tls = !common.no_tls;
    if use_tls && common.token.is_some() && peers_non_empty {
        let tls_dir = common.data_dir.join("tls");
        let already_enrolled = tls_dir.join("node.pem").exists() && tls_dir.join("ca.pem").exists();
        if already_enrolled {
            tracing::info!("--token ignored: this node already holds a cluster cert");
        } else {
            let first_peer = NodeAddress::parse_peer_list_operator(&common.peers, use_tls)
                .map_err(|e| anyhow::anyhow!("--peers parse for auto-enroll: {e}"))?
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("--token given but --peers is empty"))?;
            let data_plane_addr = first_peer.to_operator_str();
            let enroll_target = enroll_port_addr(&data_plane_addr)?;
            let token = common.token.clone().expect("token present by guard");
            let data_dir_for_enroll = common.data_dir.clone();
            tracing::info!(%enroll_target, "no cluster cert on disk — auto-enrolling at boot");
            // Same probe-then-handshake split as the `enroll` subcommand: a
            // boot that dies here is the most expensive place to get a vague
            // error, since the operator is usually driving two machines.
            let probe = probe_enrollment_port(&enroll_target, std::time::Duration::from_secs(5));
            if !matches!(probe, EnrollmentBlock::Handshake(_)) {
                return Err(enrollment_failure(&data_plane_addr, &enroll_target, probe));
            }
            // `join_cluster_and_provision_tls` spins its own runtime + block_on,
            // so it must run OFF this async worker (nested-runtime panic; #176).
            let target_for_task = enroll_target.clone();
            tokio::task::spawn_blocking(move || {
                nexus_raft::join_cluster_and_provision_tls(
                    &target_for_task,
                    &token,
                    &data_dir_for_enroll,
                )
            })
            .await
            .context("auto-enroll task panicked")?
            .map_err(|e| {
                enrollment_failure(
                    &data_plane_addr,
                    &enroll_target,
                    EnrollmentBlock::Handshake(e.to_string()),
                )
            })?;
            tracing::info!("auto-enroll complete — cluster cert provisioned");
        }
    }

    // ── ObjectStoreProvider ─────────────────────────────────────────
    // Registered before the first DT_MOUNT so that any mount going
    // through the provider (bridge-2, #4262) can call get_provider()
    // at construction time. Cargo features control which backend arms
    // compile into the provider — no runtime gate needed.
    set_provider(Arc::new(DefaultObjectStoreProvider))
        .unwrap_or_else(|_| tracing::warn!("ObjectStoreProvider already registered"));

    // ── Data plane: kernel + durable metastore + host-fs "/" mount ──
    // Created BEFORE ZoneManager so the VFS gRPC service can be
    // co-hosted on the same port as the raft gRPC server.
    let kernel = Arc::new(Kernel::new());

    // ── Durable metastore (#4343) ─────────────────────────────────
    // `Kernel::new()` boots on a tempfile-backed `LocalMetaStore` —
    // fine for tests and benches, fatal for a server: the namespace
    // (the inode SSOT) drops with the process, so every restart made
    // all previously-registered files invisible while their payload
    // bytes stayed on disk. Swap in a redb inside the data dir BEFORE
    // the first mount so the DT_MOUNT entry lands in the durable
    // store too. Fail the boot if the redb cannot open: a silent
    // tempdir fallback is exactly the data-loss defect this guards
    // against. `--metastore-path` / NEXUS_KERNEL_METASTORE_PATH
    // overrides (see the arg docs for the env-name rationale and the
    // `ephemeral` escape hatch).
    wire_durable_metastore(&kernel, common.metastore_path.as_deref(), &common.data_dir)?;

    // Federation cache: kernel-global PathLocalBackend rooted at
    // `<data_dir>/federation-cache/`.  Satisfies the uniform local-
    // first sys_write contract — cross-mount writes to federation-
    // peer-mount placeholders land on THIS voter's host fs here,
    // addressed by canonical VFS path.  Path-addressed so every
    // placeholder mount on this node shares ONE on-disk root; the
    // metastore.put done by sys_write stamps `last_writer_address =
    // self`, and remote readers fetch back via the last-writer-aware
    // sys_read fallback.  Single Arc → kernel slot via
    // `Kernel::set_federation_cache` (see
    // `kernel/src/federation/coordinator_wiring.rs`).
    let federation_cache_root = common.data_dir.join("federation-cache");
    std::fs::create_dir_all(&federation_cache_root).with_context(|| {
        format!(
            "create federation cache dir {}",
            federation_cache_root.display()
        )
    })?;
    let federation_cache: Arc<dyn ObjectStore> = Arc::new(
        PathLocalBackend::new(&federation_cache_root, /* fsync */ false).with_context(|| {
            format!(
                "PathLocalBackend init at {}",
                federation_cache_root.display()
            )
        })?,
    );
    kernel.set_federation_cache(Arc::clone(&federation_cache));
    tracing::info!(
        federation_cache_root = %federation_cache_root.display(),
        "federation cache wired",
    );

    mount_root_filesystem(&kernel, &common)?;

    // Boot-tier context for the daemon's own kernel-tier mounts below
    // (driver mounts, runtime backends): the same system/admin identity
    // `mount_root_filesystem` mounts the root with.
    let boot_ctx = OperationContext::new("system", "root", true, None, true);

    plugin_loading::load(&kernel, common.plugin_dir.as_deref())?;

    // Build VFS gRPC service as tonic Routes — co-hosted on the raft
    // port via ZoneManager.
    //
    // The `AuthProvider` slot is where a deployment decides *who* its callers
    // are, and it is a RUNTIME decision, not a build-time one: nobody ships a
    // different `sshd` for a trusted network, they configure it. One binary,
    // one gate, and the security posture is a property of the deployment.
    //
    // The node's identity and TLS bundle come first: under TLS this is where a
    // node founding its own cluster generates its CA, and holding the CA key is
    // what makes a node the one that provisions the TLS plane's API-key secret.
    // Provisioning reads that one fact on a first start and on every later one,
    // so a founder arms `sk-` auth on its own from its first start and the
    // enrollment listener (below) has a secret to distribute — the minimal-info
    // contract (#185). The daemon boot is the one caller of
    // `provision_api_key_secret`: an offline `auth mint` / `share` / `join`
    // leaves `tls/api-key-secret` as it found it (the #186 guarantee).
    let node = open_local_node(&common)?;
    if use_tls {
        let tls_dir = common.data_dir.join("tls");
        if provision_api_key_secret(&tls_dir, std::env::var("NEXUS_API_KEY_SECRET").ok())
            .with_context(|| format!("persist {}", tls_dir.join("api-key-secret").display()))?
        {
            tracing::info!(dir = %tls_dir.display(), "founder provisioned cluster api-key secret");
        }
    }

    // The secret this start authenticates `sk-` keys with, resolved once for
    // its transport. The posture, the enrollment listener, the `MintKey`
    // minter and the service credential plane all take this one value.
    //
    // One call site is also what the slim `nexusd-cluster` binary's §7
    // macos-x86_64 size budget asks for: an extra `effective_api_key_secret`
    // call site was measured to add ~430 KB of monomorphised codegen.
    let api_key_secret = effective_api_key_secret(&common);

    // One provider, two composable planes: the certificate plane is always
    // there (a CA-verified cert carries its identity regardless of posture),
    // the `sk-` plane only where a credential policy exists. `Open` is the one
    // posture with no identity plane at all — legal on loopback, where the
    // caller is already inside the trust domain.
    let posture = auth_posture(&common, api_key_secret.clone())?;
    let auth_provider = match &posture {
        AuthPosture::ApiKey(secret) => {
            // Reads the kernel's §3.B.3 slot per lookup, so the provider can be
            // built here — before the zones bootstrap and the root zone's
            // consensus exists — and starts resolving the moment the boot path
            // installs `RaftAuthKeyStore` below. Until then the slot holds
            // `NoopAuthKeyStore`, so an early request authenticates as nobody
            // rather than as everybody.
            let store = auth::KernelSlotStore::new_arc(Arc::clone(&kernel));
            Some(Arc::new(auth::ApiKeyAuthProvider::new(
                store,
                secret.clone(),
            )))
        }
        AuthPosture::CertIdentity => {
            // Say it out loud, the way the `sk-` plane does: an operator
            // reading the boot log can tell "callers are identified" from
            // "callers merely got in".
            tracing::info!(
                "certificate identity plane armed (mTLS is the credential plane; no sk- policy)                  — a verified peer authenticates as its cert's SAN"
            );
            Some(Arc::new(auth::ApiKeyAuthProvider::cert_identity_only()))
        }
        AuthPosture::Open => None,
    };

    // Is an identity plane armed? This — not "was a secret set" — is what
    // fail-closed postures downstream key off (A2A stamping above all).
    let identity_armed = auth_provider.is_some();

    let vfs_auth: Arc<dyn transport::auth::AuthProvider> = match &auth_provider {
        Some(provider) => Arc::clone(provider) as _,
        None => Arc::new(transport::auth::NoAuth),
    };

    // Late-bound verifier slot: the VFS routes are built here, BEFORE the
    // ZoneManager that owns the verifier exists (they're handed into
    // `open_zone_manager` below). We fill the slot the instant the manager is up
    // (just after the bundle destructure) with the SAME verifier the mTLS
    // handshake admits against, so a registered foreign CA's agent resolves
    // qualified in the request path. Auth-off leaves it empty ⇒ local-only.
    let fca_verifier_slot: transport::grpc::ForeignCaVerifierSlot =
        Arc::new(std::sync::OnceLock::new());
    // Boot-window gate. The bind below is the RAFT data plane — peers must
    // reach it to form the cluster — and the VFS service is co-hosted on it,
    // so client requests start arriving long before the coordinator, the
    // mounts and the services exist. Requests are held at the service door
    // until `mark_ready()` at the end of boot; see `DataPlaneReady` for why
    // answering them early is not "early" but WRONG.
    let data_plane_ready = transport::grpc::DataPlaneReady::pending();
    let vfs_routes = transport::grpc::build_vfs_routes(
        Arc::clone(&kernel),
        Arc::clone(&vfs_auth),
        Arc::clone(&fca_verifier_slot),
        Arc::clone(&data_plane_ready),
        64 * 1024 * 1024,
        daemon_version_string(),
    );

    let vfs_routes = plugin_loading::routes(
        vfs_routes,
        &kernel,
        &vfs_auth,
        Arc::clone(&fca_verifier_slot),
        Arc::clone(&data_plane_ready),
        None,
    );

    // Typed Zone runtime service (ZoneRuntimeService) — same port, same auth
    // plane, same boot gate as the VFS face. Built BEFORE the ZoneManager
    // (routes are handed INTO `open_zone_manager`), so the backend rides the
    // same late-bind slots as the foreign-CA verifier: boot fills them the
    // instant the journal-bearing control zone is up (see the ZoneRuntime
    // backend wiring below).
    let zone_runtime_ops_slot: transport::zone_runtime::ZoneRuntimeOpsSlot =
        Arc::new(std::sync::OnceLock::new());
    let zone_runtime_caps_slot: transport::zone_runtime::ZoneRuntimeCapabilitiesSlot =
        Arc::new(std::sync::OnceLock::new());
    let zone_runtime_routes = transport::zone_runtime::build_zone_runtime_routes(
        Arc::clone(&vfs_auth),
        Arc::clone(&zone_runtime_ops_slot),
        Arc::clone(&data_plane_ready),
        Arc::clone(&kernel),
        Arc::clone(&zone_runtime_caps_slot),
        Arc::clone(&fca_verifier_slot),
        contracts::MAX_GRPC_MESSAGE_BYTES,
    );
    // Same-package services co-host cleanly: the zone-runtime addon is an
    // explicitly-routed (fallback-free) axum router, so it merges under
    // the VFS face's fallback instead of colliding with it.
    let vfs_routes =
        tonic::service::Routes::from(vfs_routes.into_axum_router().merge(zone_runtime_routes));

    let ZoneManagerBundle {
        zm,
        node_id,
        self_address,
        cli_peer_addrs,
        identity_persisted_peers,
        identity_zones,
    } = open_zone_manager(
        &common,
        node,
        Some(vfs_routes),
        ZoneLoadPolicy::OnDemand,
        ListenerBind::Advertised,
    )?;

    // R12 anti-resurrection, wired AS EARLY as the epoch home is reachable:
    // the deletion registry must be consultable BEFORE the boot action
    // re-joins/resumes persisted zones, and the purge sweep must run BEFORE
    // it too. On a restarted node the control zone's local replica is on
    // disk, so this succeeds immediately; a FIRST-boot founder has no
    // control zone yet (it is founded later in boot) and the late wiring
    // at the ZoneRuntime backend re-runs this. Under `--no-tls` the
    // per-node root zone is the store (same as the auth-key store).
    let mut deletion_registry_wired: Option<Arc<nexus_raft::ZoneDeletionRegistry>> = None;
    {
        let epoch_zone = control_home(common.no_tls);
        if let Some(reg) = wire_deletion_registry(&zm, common.no_tls, node_id) {
            deletion_registry_wired = Some(reg);
            tracing::info!(
                zone = %epoch_zone,
                "deletion-epoch registry wired early (anti-resurrection active for boot)",
            );
            // A restarted LEARNER of the epoch zone missed whatever was
            // committed while it was down — the purge sweep below is only
            // as current as this replica. PROVE the replica caught up by
            // committing a fresh boot marker and waiting for it to become
            // VISIBLE in the local state machine. Value visibility, not an
            // index comparison: on a follower `commit_index` right after a
            // propose is still stale (AppendEntries not yet arrived), so
            // "wait applied >= commit" passes immediately on OLD state —
            // node.rs documents exactly this trap. The marker's visibility
            // implies every earlier entry — any deletion record included —
            // has applied locally (raft replicates contiguously). A solo
            // epoch zone commits locally, nothing to catch up: skip.
            let solo = zm.zone_peers(epoch_zone).is_empty();
            if !solo {
                // Off the async worker (the run_enroll/sweep pattern): the
                // catch-up blocks the calling thread for up to one proposal
                // deadline.
                let zm_catchup = std::sync::Arc::clone(&zm);
                tokio::task::spawn_blocking(move || {
                    catch_up_epoch_zone(&zm_catchup, epoch_zone, node_id)
                })
                .await
                .ok();
            }
        }
    }
    // Purge stale replicas NOW — before any boot action can rejoin them.
    zm.purge_deleted_zones();

    // Fill the VFS service's verifier slot now that the ZoneManager (and its
    // eagerly-built verifier) exists. Auth-on ⇒ the VFS request path classifies
    // peer certs against the same verifier the handshake + apply observer use, so
    // a foreign agent resolves qualified. Auth-off ⇒ getter returns None, slot
    // stays empty, request path stays local-only.
    if let Some(verifier) = zm.foreign_ca_verifier() {
        if fca_verifier_slot.set(verifier).is_err() {
            // `OnceLock`: the slot is filled exactly once per boot. A second
            // fill would mean two verifiers exist for one service — the
            // request path would classify against one while the handshake
            // admits against the other.
            tracing::warn!("foreign-CA verifier slot was already filled; keeping the first");
        }
    }

    // The session-mint allow-list handle, created here and bound when the
    // control zone comes up. The minter below needs it at construction, but the
    // consensus it reads through does not exist yet — so the slot travels, and
    // an unbound slot denies.
    let session_mint_allow_slot =
        nexus_raft::session_mint_allow_store::new_session_mint_allow_slot();
    let replica_store_slot = replica_rpc::new_store_slot();

    // Remote agent-cert mint (task #40): the CA holder installs an `CaIssuer`
    // into the raft gRPC server's slot, so `auth mint --subject-type agent` on
    // ANY node just-works — a node without the CA key forwards to the founder
    // over mTLS (`mint_agent_via_founder`) and the founder signs + records the
    // agent here. Gated on holding the CA private key; every other node leaves
    // the slot empty and its MintAgent RPC replies "does not hold the cluster
    // CA". Auth-off (`--no-tls`) has no CA at all, so nothing is installed.
    if !common.no_tls {
        let tls_dir = common.data_dir.join("tls");
        if tls_dir.join("ca-key.pem").exists() {
            let minter: Arc<dyn nexus_raft::ca_issuer::CaIssuer> = Arc::new(FounderCaIssuer {
                store: auth::KernelSlotStore::new_arc(Arc::clone(&kernel)),
                tls_dir,
                data_dir: common.data_dir.clone(),
                // Bound once the control zone is up (below); until then
                // session minting is closed, which is the safe default for
                // a gate that cannot read its policy.
                session_allow: Arc::clone(&session_mint_allow_slot),
                replica_store: Arc::clone(&replica_store_slot),
                peer_verifier: Arc::clone(&fca_verifier_slot),
            });
            *zm.ca_issuer_slot().write() = Some(minter);
            tracing::info!("CA holder armed MintAgent RPC (remote agent-cert mint)");
        }
    }

    // Founder node-enrollment listener (pre-mTLS BOOTSTRAP plane). With
    // `--accept-enrollments` and TLS on, serve `NodeEnrollmentService` on a
    // dedicated PLAINTEXT bind (data-plane port + 1, see `effective_enroll_addr`
    // — the operator never types it) so a certless new node can obtain a signed
    // cert with a join token. It reads the cluster CA + the accepted token hash
    // from this node's TLS bundle. Kept OFF the strict-mTLS data-plane bind on
    // purpose (a certless joiner cannot complete that handshake).
    if common.accept_enrollments {
        if common.no_tls {
            tracing::warn!(
                "--accept-enrollments ignored: enrollment signs mTLS certs but --no-tls is set, \
                 so this node has no CA to sign with"
            );
        } else {
            let tls_dir = common.data_dir.join("tls");
            let ca_pem = std::fs::read(tls_dir.join("ca.pem")).with_context(|| {
                format!("accept-enrollments: read {}/ca.pem", tls_dir.display())
            })?;
            let ca_key_pem = std::fs::read(tls_dir.join("ca-key.pem")).with_context(|| {
                format!("accept-enrollments: read {}/ca-key.pem", tls_dir.display())
            })?;
            let hash_path = tls_dir.join("join-token-hash");
            // Boot gate: a founder must have a token file to accept enrollments.
            // The service reads it LIVE per join (so an offline `enroll-token`
            // append lands without a restart — see `serve_node_enrollment`), but
            // verify up-front it exists + is readable so a misconfigured founder
            // fails loud at boot, not silently at the first join attempt.
            std::fs::read_to_string(&hash_path).with_context(|| {
                format!(
                    "accept-enrollments: read {} — the TLS bootstrap mints one on first boot; \
                     run `nexusd-cluster enroll-token` to (re)mint",
                    hash_path.display()
                )
            })?;
            let enroll_addr = common.effective_enroll_addr()?;
            let addr: std::net::SocketAddr = enroll_addr
                .parse()
                .map_err(|e| anyhow::anyhow!("enrollment listener addr '{enroll_addr}': {e}"))?;
            // Serve the TLS plane's API-key secret to enrollees over this same
            // token-gated channel as the CA: the value this start resolved,
            // served verbatim. The enrollee persists what it receives, so
            // nothing is written here. With `None` the response omits it and the
            // joiner starts without an API-key secret too.
            let enrollee_secret = api_key_secret.clone();
            // The founder holds the CA, so it also serves the CRL: GetCrl reads
            // this file live and CA-signs a fresh CRL, so an offline `auth
            // revoke` takes effect without a restart.
            let revoked_path = nexus_raft::transport::revoked_serials_path(&common.data_dir);
            zm.runtime_handle().spawn(async move {
                if let Err(e) = nexus_raft::transport::serve_node_enrollment(
                    addr,
                    ca_pem,
                    ca_key_pem,
                    hash_path,
                    enrollee_secret,
                    Some(revoked_path),
                    std::future::pending::<()>(),
                )
                .await
                {
                    tracing::error!(error = %e, "node-enrollment listener terminated");
                }
            });
            tracing::info!(%enroll_addr, "node-enrollment listener up (plaintext, token-gated)");

            // Surface the join token as a ready-to-paste joiner command, so the
            // operator never has to know to run `enroll-token` first. The
            // plaintext token is written by the day-1 TLS bootstrap
            // (`tls/join-token`); the joiner dials this founder's data-plane
            // address (`--peers`) and derives the enrollment port itself.
            let data_port = common
                .effective_bind_addr()
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(2126);
            let peers_hint = common
                .advertise_addr
                .clone()
                .unwrap_or_else(|| format!("<FOUNDER_OVERLAY_IP:{data_port}>"));
            // Spelled out rather than left implicit: the joiner derives this and
            // never types it, so an operator opening firewall ports has no
            // reason to know it exists.
            let enroll_port = data_port.saturating_add(1);
            match std::fs::read_to_string(tls_dir.join("join-token")) {
                Ok(token) => tracing::info!(
                    "cluster accepts enrollments. To add a node, run THERE:\n  \
                     nexusd-cluster --advertise-addr <THAT_NODE_OVERLAY:PORT> \
                     --peers {peers_hint} --token {}\n\
                     That node dials TWO ports here: {data_port} (data plane) and \
                     {enroll_port} (enrollment, derived as data+1). {enroll_port} \
                     needs its own inbound opening — allowing only {data_port} \
                     makes enrollment HANG rather than fail, which reads as a \
                     network problem and is not one. Scope it to the overlay \
                     range: the enrollment listener is plaintext by design and \
                     its safety argument is that it only rides the encrypted \
                     overlay.",
                    token.trim(),
                ),
                Err(_) => tracing::info!(
                    "cluster accepts enrollments, but no join token is stored here — \
                     mint one with `nexusd-cluster enroll-token` and hand it to the new node."
                ),
            }
        }
    }

    // CRL refresh: keep this node's revoked-serial set current from the CA
    // plane (not raft). Only when auth is on — auth-off has no cert-agents to
    // revoke. The founder holds the revoked-serial file and reads it directly;
    // a joiner fetches the CA-signed CRL from the founder's enroll addr (derived
    // from the first peer the way boot-time enrollment is) and verifies it.
    if let Some(provider) = auth_provider.clone() {
        let ca_key_holder = common.data_dir.join("tls").join("ca-key.pem").exists();
        let founder_enroll = if ca_key_holder {
            None
        } else {
            NodeAddress::parse_peer_list_operator(&common.peers, !common.no_tls)
                .ok()
                .and_then(|peers| peers.into_iter().next())
                .and_then(|peer| enroll_port_addr(&peer.to_operator_str()).ok())
        };
        zm.runtime_handle().spawn(crl_refresh_loop(
            provider,
            common.data_dir.clone(),
            ca_key_holder,
            founder_enroll,
        ));
    }

    // Bring root zone online based on declared mode.
    //
    //   * Static: dispatch through `bootstrap_or_join_zone` — empty
    //     peers → 1-voter single-node default; non-empty peers →
    //     joiner retry loop.
    //   * Restart: dispatch through `bootstrap_or_join_zone` —
    //     persisted ConfState resumes (branch 1).
    //   * Dynamic: SKIP root bootstrap entirely; daemon comes up
    //     rootless, operator drives `create_zone` via runtime API.
    //
    // `bootstrap_or_join_zone` is a sync helper that may spin a
    // nested `tokio::runtime` for its JoinZone RPCs (joiner branch),
    // which would panic with "Cannot start a runtime from within a
    // runtime" on a worker thread of the outer `#[tokio::main]`.
    // `spawn_blocking` moves it onto the blocking pool where nested
    // runtime creation is allowed.
    // Founder declaration comes from the `--cluster-init` / `--cluster-init-mount`
    // flags (clap also honours the matching `NEXUS_CLUSTER_INIT*` envs), parsed
    // with raft's env-agnostic string parsers so the mount diagnostics below
    // still apply. This is the FOUNDER intent ("I am creating this cluster");
    // `--peers` is the JOINER intent — see the mutual-exclusion guard.
    let init_zones = nexus_raft::federation::parse_zones_str(&common.cluster_init.join(","));
    let init_mounts =
        nexus_raft::federation::parse_mounts_str(&common.cluster_init_mount.join(","));
    let founder_declared = !init_zones.is_empty() || !init_mounts.mounts.is_empty();

    // --cluster-init ⊥ --peers — the found-vs-join hard互斥. `--cluster-init`
    // says "I am FOUNDING this cluster", `--peers` says "I am JOINING an
    // existing one"; two nodes each founding the same zone name deterministically
    // produce two disjoint raft groups that can never merge (split-brain). This
    // is etcd's `--initial-cluster-state new` vs `existing` / k3s's
    // `--cluster-init` vs `--server`: the intent is explicit and exclusive.
    // Refuse at boot rather than roll the dice. `plan_boot_action` rows 5/6 keep
    // this as defense-in-depth; this is the earliest, clearest surface. Gated on
    // `!data_dir_has_root` — a restart with persisted state resumes and the
    // flags are advisory (row 0 Resume).
    if founder_declared && peers_non_empty && !data_dir_has_root {
        return Err(anyhow::anyhow!(
            "--cluster-init and --peers are mutually exclusive: --cluster-init declares \
             'I am FOUNDING this cluster', --peers declares 'I am JOINING an existing one'. \
             Two nodes each founding the same zone name produce a split-brain (two disjoint \
             raft groups sharing a zone name, whose histories can never merge). Choose one:\n  \
             (a) FOUNDER — keep --cluster-init (+ --accept-enrollments), drop --peers.\n  \
             (b) JOINER  — keep --peers (+ --token), drop --cluster-init.",
        ));
    }

    // Surface every dropped `--cluster-init-mount` entry so the operator sees
    // them in boot logs.  When the input was non-empty but the parser ate
    // everything (the Mac↔Win L1 smoke wedge: Windows MSYS Git Bash mangling
    // `/shared=sharedzone` into `C:/Program Files/Git/shared=sharedzone`),
    // refuse to boot — a silent `mount_count=0` federation leaves the operator
    // chasing downstream raft-replication symptoms for hours.
    for d in &init_mounts.dropped {
        tracing::error!(
            raw = %d.raw,
            reason = d.reason,
            flag = "--cluster-init-mount",
            "cluster-init mount entry dropped at parse",
        );
    }
    if init_mounts.is_silent_dropall() {
        return Err(anyhow::anyhow!(
            "--cluster-init-mount parsed to zero mounts despite non-empty input — refusing \
             to start with a silently broken federation topology.  Inspect the per-entry \
             reasons logged above (one common trigger is MSYS path conversion on Windows \
             Git Bash; export MSYS_NO_PATHCONV=1 or single-quote the value).",
        ));
    }

    // Preserved PR #112 split-brain guard — backstops the FailLoud arm of
    // `plan_boot_action` (row 5, identity-peers + founder decl) with a longer,
    // operator-actionable hint. Distinct from the --peers互斥 above: this fires
    // when a node that ALREADY knows peers from a prior boot (identity.json) is
    // (re)started with --cluster-init. Gated on `!data_dir_has_root` — a restart
    // with authoritative persisted state resumes; flags are advisory (row 0).
    if founder_declared && !identity_persisted_peers.is_empty() && !data_dir_has_root {
        return Err(anyhow::anyhow!(
            "split-brain guard: --cluster-init is set (zones={:?}) but identity.json \
                 already lists peers={:?}.  Founding a SOLO zone on a node that already \
                 knows peers is the both-founder misconfig — it produces two independent \
                 raft clusters sharing the same zone name whose leader histories cannot \
                 merge.  Choose one role:\n  \
                 (a) FOUNDER — this node is the source of truth.  Remove the persisted \
                 peers first: rm -f IDENTITY_DIR/identity.json (leave data_dir alone if you \
                 have prior state to reuse), then re-run.\n  \
                 (b) JOINER — the persisted peers are the actual founders. Drop \
                 --cluster-init and let the daemon rejoin them (add --peers/--token only \
                 if identity was also wiped).",
            init_zones,
            identity_persisted_peers,
        ));
    }

    // Subsystems that need their prefixes replicated get them mounted without
    // the operator having to know the list. Placed HERE — after every check
    // that reads operator intent (`is_silent_dropall`, the split-brain guard,
    // and `founder_declared`, which was bound long before this line) — so an
    // auto-mount can never make a malformed or contradictory operator input
    // look valid. See `with_default_replicated_mounts`.
    let federation_mounts = with_default_replicated_mounts(&init_mounts.mounts, &init_zones);
    refuse_aliased_subtrees(&federation_mounts)?;

    // S3 Phase G: single boot decision layer.  `plan_boot_action`
    // is the SSOT for what this daemon does at boot — no more
    // `--bootstrap-mode` operator declaration, no more
    // `NEXUS_BOOTSTRAP_NEW`.  See `nexus_raft::bootstrap` for the
    // decision matrix.
    let boot_cfg = nexus_raft::bootstrap::BootConfig {
        identity_persisted_peers: identity_persisted_peers.clone(),
        cli_peer_addrs: cli_peer_addrs.clone(),
        federation_zones: init_zones.clone(),
        // The boot matrix asks which paths map to which ZONES (row 6's
        // split-brain check); a mount's subtree is not part of that question.
        federation_mounts: federation_mounts
            .iter()
            .map(|(path, decl)| (path.clone(), decl.zone.clone()))
            .collect(),
        bootstrap_new: false, // retired knob; kept on struct for backwards struct-literal compat
        has_disk_state: data_dir_has_root,
        identity_zones: identity_zones.clone(),
    };
    let boot_action = nexus_raft::bootstrap::plan_boot_action(&boot_cfg);

    // Root zone bootstrap gate — the planner already decided this. The kernel
    // owns root unconditionally: it is the node's own SOLO one-voter raft
    // group, not a federation concept, so every boot that is not aborting
    // brings it up. That is what gives everything raft-backed a home whether
    // or not the operator federates — DT_MOUNT entries, the share registry,
    // WAL streams and pipes, credential records. `bootstrap_or_join_zone`
    // handles both branches internally (Branch 1 = resume from disk,
    // Branch 2 = fresh SOLO create).
    let root_needed = boot_action.needs_root_zone();
    if root_needed {
        let zm_for_root = zm.clone();
        let self_addr_for_root = self_address.clone();
        tokio::task::spawn_blocking(move || {
            bootstrap_or_join_zone(
                zm_for_root.as_ref(),
                "root",
                node_id,
                &self_addr_for_root,
                &[], // root is per-node SOLO — no peers by contract
                /* bootstrap_new */ false,
                /* max_attempts  */ None,
                /* as_learner    */ false,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("root bootstrap task panicked: {}", e))?
        .map_err(|e| anyhow::anyhow!("bootstrap_or_join_zone(root): {}", e))?;
    } else {
        tracing::info!(
            "daemon up rootless — no federation zones to auto-boot; \
             operator drives create_zone via runtime API",
        );
    }

    match boot_action {
        nexus_raft::bootstrap::BootAction::StaticFounder {
            zones,
            // The boot matrix reduced these to `path -> zone` because that is
            // the question it answers; founding needs the DECLARATIONS, which
            // carry each mount's subtree. `federation_mounts` is what the
            // matrix was derived from, so this is the same topology with the
            // part the matrix discarded still attached.
            mounts: _matrix_mounts,
        } => {
            let mounts = federation_mounts.clone();
            // Matrix row 1 — see `plan_boot_action` docstring for the
            // full table.  Pure founder: auto-create SOLO per zone.
            tracing::info!(
                zones = ?zones,
                mount_count = mounts.len(),
                "Bootstrapping static topology from --cluster-init / --cluster-init-mount",
            );
            // S3 Phase D + F: the DiscoverZones RPC reads root's
            // DT_MOUNT entries directly at call time (Phase F SSOT
            // tightening), so no eager cache set is needed here — the
            // `mounts` map ends up in raft state via
            // `bootstrap_static_async` and gets served fresh on every
            // DiscoverZones call.
            zm.bootstrap_static_async(zones, mounts)
                .await
                .map_err(|e| anyhow::anyhow!("bootstrap_static: {}", e))?;
        }
        nexus_raft::bootstrap::BootAction::JoinFederationZones {
            peers,
            zones,
            as_learner_per_zone,
            mounts,
        } => {
            // Founder declarations and peer seeds are mutually exclusive in the boot matrix.
            debug_assert!(mounts.is_empty());
            // Matrix rows 3 + 4 — see `plan_boot_action` docstring.  Joiner
            // path, two sub-cases:
            //   (A) `zones` empty (no identity.zones snapshot yet) →
            //       re-derive the topology from `--peers` via
            //       `reconcile_federation_from_peers` (DiscoverZones).  The
            //       empty/empty case (no zones, no peers) falls out as a
            //       reconciled=0 log-only no-op: the daemon comes up
            //       rootless-with-peers and zone joining continues via the
            //       offline `nexusd-cluster join` sidecar or a later
            //       ConfChange apply that populates identity.zones.
            //   (B) `zones` came from identity.zones (Phase B reconnect) →
            //       join those directly.
            if zones.is_empty() {
                // Order-independent retry-join (the etcd / k3s / consul model a
                // first-timer expects): a joiner started BEFORE its founder must
                // still auto-discover + join the federation zones once the
                // founder is reachable — not one-shot to rootless and need the
                // manual `nexusd-cluster join` sidecar. Retry DiscoverZones with
                // a bounded budget until a peer reports zones. Retrying on
                // `reconciled == 0` (not on a raw "unreachable") also rides out
                // the "founder up but --cluster-init topology not yet applied"
                // race (the Static-topology-applied gate). The per-zone JoinZone
                // reconcile hands off to already retries indefinitely; this makes
                // the discovery STAGE equally resilient — the two stages are
                // sequential, not competing.
                let deadline = tokio::time::Instant::now() + JOINER_DISCOVERY_BUDGET;
                let reconciled = loop {
                    let n = reconcile_federation_from_peers(
                        zm.clone(),
                        node_id,
                        self_address.clone(),
                        common.data_dir.clone(),
                        peers.clone(),
                        &Default::default(),
                    )
                    .await?;
                    if n > 0 || peers.is_empty() || tokio::time::Instant::now() >= deadline {
                        break n;
                    }
                    tracing::info!(
                        peers = ?peers.iter().map(|p| p.endpoint.as_str()).collect::<Vec<_>>(),
                        "waiting for a peer to report federation zones (retrying). \
                         TWO different states end up here, and the log line above from \
                         each peer says which: either no peer answered — a founder is \
                         not started yet, or not past its \"Static topology applied\" \
                         gate, or the address is wrong — or a peer answered with \
                         NOTHING, meaning that founder publishes no zone (its own boot \
                         log says so: \"this node publishes NO federation zone\"), \
                         which is fixed on the FOUNDER: {HOW_TO_PUBLISH_A_ZONE}. A \
                         joiner auto-joins as soon as a peer has a zone to report.",
                    );
                    tokio::time::sleep(JOINER_DISCOVERY_RETRY_INTERVAL).await;
                };
                if reconciled == 0 {
                    tracing::info!(
                        "boot joiner: no federation zones auto-declared and none \
                         reported by peers within the discovery budget; daemon up \
                         rootless-with-peers. If a founder IS running at one of those \
                         addresses, it publishes nothing yet — a founder-side step, not \
                         something a joiner can do for itself ({HOW_TO_PUBLISH_A_ZONE}). \
                         Otherwise use the `nexusd-cluster join` sidecar for \
                         zone-specific joining, or wait for a ConfChange apply to \
                         populate identity.zones.",
                    );
                }
            } else {
                // Phase B row 4: `zones` came from identity.zones.  JoinZone
                // targets: CLI --peers (operator override), else
                // identity.peers (union widened at prior boot's persist).
                let peers_for_join = if !peers.is_empty() {
                    peers
                } else {
                    NodeAddress::parse_peer_list_operator(
                        &identity_persisted_peers.join(","),
                        !common.no_tls,
                    )
                    .map_err(|e| anyhow::anyhow!("identity peers reparse: {}", e))?
                };
                assert_eq!(
                    as_learner_per_zone.len(),
                    zones.len(),
                    "Phase H parallel-vec invariant broken by BootAction dispatch",
                );
                join_zones_for_boot(
                    zm.clone(),
                    node_id,
                    self_address.clone(),
                    peers_for_join,
                    contracts::ROOT_ZONE_ID.to_string(),
                    common.data_dir.clone(),
                    zones,
                    JoinMounts::FromPeers,
                    as_learner_per_zone,
                )
                .await?;
            }
        }
        nexus_raft::bootstrap::BootAction::Resume => {
            // Row 0 (Phase G) — see `plan_boot_action` docstring.
            // `data_dir_has_root=true` dominates: root was resumed above via
            // `bootstrap_or_join_zone` Branch 1, and every zone with persisted
            // redb state rehydrates on its own.  raft ConfState on disk is
            // authoritative for zone MEMBERSHIP.
            //
            // But a federation MOUNT (`/agents -> sharedzone`) is NOT raft
            // state — it is LOCAL DERIVED state cached from a peer's
            // `DiscoverZones` topology (the SSOT).  A joiner dropped mid-join
            // (after "Zone registered" but before `mount_async` persisted the
            // DT_MOUNT into its solo root) resumes with the zone fully
            // replicated yet the mount MISSING → `/agents/*` unroutable.  So
            // re-derive federation mounts from peers on every boot — the
            // `mount -a` model — idempotently (see
            // `reconcile_federation_from_peers`).  Peer precedence mirrors the
            // Join branch: CLI --peers → identity.peers.
            let use_tls = !common.no_tls;
            let seed: Vec<String> = if !cli_peer_addrs.is_empty() {
                cli_peer_addrs
                    .iter()
                    .map(NodeAddress::to_operator_str)
                    .collect()
            } else {
                identity_persisted_peers.clone()
            };
            let resume_peers = if seed.is_empty() {
                Vec::new()
            } else {
                let parsed = NodeAddress::parse_peer_list_operator(&seed.join(","), use_tls)
                    .map_err(|e| anyhow::anyhow!("resume peers reparse: {}", e))?;
                peers_excluding_self(&parsed, &self_address)
            };
            // ── Founder's OWN declared topology — re-assert ONLY when peerless ──
            // `--cluster-init` zones + `--cluster-init-mount` mounts declare a
            // founder's OWN intent.  Re-asserting them on Resume is load-bearing
            // because `plan_boot_action` returns `Resume` whenever `root` is
            // already on disk (e.g. an offline `auth mint` created it before the
            // first daemon boot), SKIPPING the `StaticFounder` arm — so otherwise
            // the declared zone is never founded and `/agents/*` silently falls
            // back to node-local root (an A2A mailbox there binds root and never
            // replicates cross-machine).
            //
            // BUT re-founding must NOT assume "this node is always the founder":
            // a founder can go offline while its voter joiners keep the zone
            // alive (normal in a multi-party cluster), and on return it must
            // REJOIN — never re-found a SOLO zone of the same name, which would
            // split-brain against the survivors (raft §4).  Two guards keep this
            // safe: (1) gate on `resume_peers.is_empty()` — if this node knows
            // ANY peer (CLI --peers / identity.peers), the zone lives on them,
            // so the
            // `reconcile_federation_from_peers` call below REJOINS it and we skip
            // founding here; (2) even when peerless, `bootstrap_static` skips any
            // zone already on disk, so a normal restart only re-stages the
            // (idempotent) mount and never re-founds.  Net: a SOLO re-found
            // happens ONLY for a genuinely peerless founder whose declared zone
            // was never persisted — exactly the mint-before-boot bug.  Reuses the
            // SAME `bootstrap_static_async` as the `StaticFounder` arm (DRY: one
            // founding path, the two boot arms cannot diverge).
            if founder_declared && resume_peers.is_empty() {
                zm.bootstrap_static_async(init_zones.clone(), federation_mounts.clone())
                    .await
                    .map_err(|e| anyhow::anyhow!("resume re-assert founder topology: {}", e))?;
            }

            // Publications repair paths for existing memberships. A peer publishing
            // another zone does not select this node as a new member on restart.
            // Old stores can predate saved intents; their hosted catalog still counts.
            let mut resumed_roles: std::collections::BTreeMap<_, _> = zm
                .registry()
                .list_zones()
                .into_iter()
                .map(|zone| (zone, nexus_raft::identity::IdentityZoneRole::Learner))
                .collect();
            for intent in &identity_zones {
                resumed_roles.insert(intent.zone_id.clone(), intent.as_role);
            }
            resumed_roles.remove(contracts::ROOT_ZONE_ID);
            resumed_roles.remove(contracts::CONTROL_ZONE_ID);
            let reconciled = reconcile_federation_from_peers(
                zm.clone(),
                node_id,
                self_address.clone(),
                common.data_dir.clone(),
                resume_peers,
                &resumed_roles,
            )
            .await?;
            tracing::info!(
                cluster_init_zones = ?init_zones,
                own_topology_reasserted = founder_declared,
                reconciled_zones = reconciled,
                "boot resumed from disk — re-asserted founder's own declared \
                 topology (fstab model, peer-independent) + reconciled \
                 peer-reported zones",
            );
        }
        nexus_raft::bootstrap::BootAction::FailLoud { reason, hint } => {
            // Matrix rows 5 + 6 — see `plan_boot_action` docstring.
            // Row 5 is unreachable here because the preserved PR #112
            // guard above fires first with a longer hint; row 6 lands
            // here.  Both cases surface as a single exit-1 code path.
            return Err(anyhow::anyhow!(
                "nexusd-cluster boot refused ({reason}): {hint}"
            ));
        }
    }

    // Canonical coordinator boot wiring: self-address publish, DT_MOUNT
    // apply-cb install on every loaded zone (root + env-listed federation
    // zones + zones restored from disk), DT_MOUNT replay, blob-fetcher
    // slot stash + drain, `bootstrap_done` flip.  Without this, DT_MOUNT
    // entries proposed via `share --mount-at` / `join` / `apply_topology`
    // would write into raft state but never reach `VFSRouter`, writes
    // would carry no `last_writer_address`, and ReadBlob would have
    // nothing to serve.  Held until shutdown so the apply-cb closures +
    // their Arc clones see a stable provider lifetime.
    // Raft, federation and content fetches share the registry's live credentials.
    let cluster_tls = zm.registry().shared_tls();

    // Outbound federation-peer typed-RPC client.  Constructed BEFORE
    // the coordinator so it can be passed in via `install_with_kernel`
    // as the grpc_ops arc — single install hook for federation
    // peer dispatch.  Without this the coordinator's `peer_*` impls
    // surface every cross-node dispatch as a silent miss via the
    // PR #94 observability warn-loud path (`grpc_ops not installed`).
    let federation_client = Arc::new(transport::federation::FederationClient::with_shared_tls(
        kernel.runtime().handle().clone(),
        cluster_tls.clone(),
    ));
    transport::federation::runtime_directory::install(
        &kernel,
        Arc::clone(&federation_client),
        a2a::A2A_INBOX_BASE,
    )
    .map_err(anyhow::Error::msg)?;

    // Construct the provider as `Arc<RaftDistributedCoordinator>` so
    // `install_with_kernel` can clone it into the kernel's coordinator
    // slot (the slot type is `Arc<dyn DistributedCoordinator>`).  Once
    // wired, the kernel keeps the provider alive for the lifetime of
    // the kernel — no separate local `_dist_coord` holder needed.
    Arc::new(nexus_raft::distributed_coordinator::RaftDistributedCoordinator::new())
        .install_with_kernel(
            zm.clone(),
            zm.runtime_handle(),
            &self_address,
            &kernel,
            federation_client,
        );

    // Outbound peer-blob client — installs a `PeerBlobClient` over
    // the kernel-shared tokio runtime, replacing the `NoopPeerBlobClient`
    // default so `Kernel::try_remote_fetch` can actually fetch bytes
    // from origin nodes on local-backend misses.  Sits above raft in
    // the dep graph; kept out of `install_with_kernel` for that reason.
    transport::peer_blob::install_with_shared_tls(kernel.as_ref(), cluster_tls);

    // Control zone (B2): the single REPLICATED home for the cluster-control
    // store (auth records + cross-org anchors), bound just below. The founder
    // founds it sole-voter; a joiner joins as a LEARNER (auth is founder-centric
    // — writes go to the founder, reads hit each node's local replica); a lone
    // founder founds it solo. Headless — no VFS mount. Must be OPEN before the
    // auth-store bind. Only with TLS (auth needs a CA); an auth-off node has no
    // control zone and binds the store to per-node `root` exactly as before
    // (no cluster, nothing to replicate). `ca-key.pem` is the founder signal
    // (same as the mint path): present ⇒ found sole-voter, absent ⇒ enrolled
    // joiner ⇒ learn. The learner join retries (`max_attempts`) so it self-heals
    // the boot race where a joiner starts before the founder's control zone is up.
    let is_founder = !common.no_tls && common.data_dir.join("tls").join("ca-key.pem").exists();
    if !common.no_tls {
        let zm_cz = zm.clone();
        let self_addr_cz = self_address.clone();
        let control_zone = contracts::CONTROL_ZONE_ID.to_string();
        tokio::task::spawn_blocking(move || {
            let peers = if is_founder {
                Vec::new()
            } else {
                zm_cz.seed_peers()
            };
            nexus_raft::distributed_coordinator::bootstrap_or_join_zone(
                zm_cz.as_ref(),
                &control_zone,
                node_id,
                &self_addr_cz,
                &peers,
                /* bootstrap_new */ is_founder,
                /* max_attempts  */
                (!is_founder).then_some(nexus_raft::distributed_coordinator::BOUNDED_JOIN_ATTEMPTS),
                /* as_learner    */ !is_founder,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("control-zone bring-up task panicked: {e}"))?
        .map_err(|e| anyhow::anyhow!("bring up control zone: {e}"))?;
        tracing::info!(
            zone = %contracts::CONTROL_ZONE_ID,
            founder = is_founder,
            "control zone up — cluster-control store home (auth records + anchors)"
        );
    }

    // Auth-key store (Control-Plane HAL §3.B.3) + the cache eviction that
    // makes a revocation take effect without waiting out a TTL.
    //
    // The store follows the transport, like the secret (`control_home`,
    // `resolve_api_key_secret`). Under TLS it is bound to the CONTROL zone's
    // consensus: credentials are a cluster-wide namespace, so a key minted on
    // the founder must resolve on every node, and the control zone is
    // replicated to every member (founder voter + learners). Under `--no-tls`
    // it is bound to the per-node `root` (no cluster, nothing to replicate;
    // `root` is always open, kernel-owned). A key lives in the store of the
    // transport that minted it and authenticates on that transport only.
    //
    // The store is bound REGARDLESS of the auth posture. It costs one Arc and is
    // what lets `/__sys__/auth/keys/` answer on a daemon that is serving `Open`.
    // Only the cache-eviction observer is conditional, because only a provider
    // has a cache.
    {
        let auth_zone = control_home(common.no_tls);
        let cred_zone = zm.get_zone(auth_zone).ok_or_else(|| {
            anyhow::anyhow!(
                "credential-store zone '{auth_zone}' is not open — cannot bind the auth key \
                 store. The control zone is brought up just above (or `root`, kernel-owned, \
                 under --no-tls)."
            )
        })?;
        let consensus = cred_zone.consensus_node();
        if !common.no_tls {
            let replica_store = Arc::new(
                nexus_raft::replica_binding_store::RaftReplicaBindingStore::new(
                    consensus.clone(),
                    cred_zone.runtime_handle(),
                ),
            );
            replica_store_slot
                .set(replica_store)
                .map_err(|_| anyhow::anyhow!("replica control store was already bound"))?;
        }
        let store = nexus_raft::auth_key_store::RaftAuthKeyStore::new_arc(
            consensus.clone(),
            cred_zone.runtime_handle(),
        );
        kernel.set_auth_key_store(Arc::clone(&store));

        // Arm the sk- MintKey/RevokeKey RPC on every TLS node that holds the
        // plane's secret: the CLI dials the LOCAL daemon and the store write
        // forwards to the control-zone leader, so `auth mint --subject-type
        // user|service` / `revoke` work WITHOUT stopping the daemon (matching
        // the agent path). The RPC admits its caller by node certificate, which
        // only TLS carries, so a `--no-tls` daemon leaves the slot empty and
        // both RPCs return success=false.
        if !common.no_tls {
            if let Some(secret) = api_key_secret.as_deref() {
                let minter: Arc<dyn nexus_raft::key_minter::KeyMinter> =
                    Arc::new(DaemonKeyMinter {
                        store: Arc::clone(&store),
                        secret: secret.to_string(),
                        peer_verifier: Arc::clone(&fca_verifier_slot),
                    });
                *zm.key_minter_slot().write() = Some(minter);
                tracing::info!("sk- MintKey/RevokeKey RPC armed (mint while the daemon is up)");
            }
        }

        match &auth_provider {
            Some(provider) => {
                // Revocation propagates because the command replicates:
                // `DeleteAuthKey` commits, every replica applies it, and every
                // replica's observer fires — so a key revoked on one node stops
                // resolving on all of them without a restart and without waiting
                // out the cache TTL. Keyed on the command variant rather than a
                // path, since credentials are not files.
                let provider_for_evict = Arc::clone(provider);
                consensus.register_apply_observer(Arc::new(
                    move |entry: &nexus_raft::prelude::AppliedEntry| {
                        // Evict the auth provider's cache only for AUTH-namespace
                        // control records; a foreign-ca anchor put/delete on the
                        // same command pair is not this provider's concern.
                        let key_hash = match &entry.command {
                            nexus_raft::prelude::Command::PutControlState {
                                namespace,
                                key,
                                ..
                            }
                            | nexus_raft::prelude::Command::DeleteControlState { namespace, key }
                                if namespace.as_str() == contracts::CONTROL_NS_AUTH =>
                            {
                                key
                            }
                            _ => return,
                        };
                        provider_for_evict.invalidate(key_hash);
                    },
                ));
                tracing::info!(zone = %auth_zone, "sk- API-key auth armed (credential store bound)");
            }
            None => {
                tracing::info!(
                    zone = %auth_zone,
                    "credential store bound; no auth provider installed, nothing resolves yet"
                );
            }
        }

        // Cross-org foreign-CA trust: the same control-zone consensus that homes
        // auth records also homes the foreign-CA anchors (CONTROL_NS_FOREIGN_CA).
        // Wire the shared client-cert verifier so a `RegisterForeignCa` /
        // unregister replicates and HOT-SWAPS the trusted client-auth set on
        // every node with no restart. Only auth-on (the verifier exists only
        // under TLS). Load already-registered anchors once at boot (a restart
        // re-derives the live set from the replicated store), then refresh on
        // each foreign-ca apply — mirroring the auth eviction observer above.
        // The session-mint allow-list rides the same control-zone consensus as
        // the auth records and the foreign-CA anchors. Binding it here is what
        // opens session minting at all: until this runs, the gate denies.
        {
            let allow = Arc::new(
                nexus_raft::session_mint_allow_store::RaftSessionMintAllowStore::new(
                    consensus.clone(),
                    cred_zone.runtime_handle(),
                ),
            );
            *session_mint_allow_slot.write() = Some(Arc::clone(&allow));
            // The same store behind the operator-facing RPCs. One store, two
            // faces: the gate reads it per mint, the admin RPCs change it.
            let admin: Arc<dyn nexus_raft::session_mint_admin::SessionMintAdmin> =
                Arc::new(DaemonSessionMintAdmin {
                    store: allow,
                    peer_verifier: Arc::clone(&fca_verifier_slot),
                });
            *zm.session_mint_admin_slot().write() = Some(admin);
            tracing::info!(
                "session-mint allow-list bound (MintSessionAgent gate + admin RPCs live)"
            );
        }

        if let Some(verifier) = zm.foreign_ca_verifier() {
            let fca_store = Arc::new(nexus_raft::foreign_ca_store::RaftForeignCaStore::new(
                consensus.clone(),
                cred_zone.runtime_handle(),
            ));
            // Arm the RegisterForeignCa RPC (register/unregister/list) on this
            // daemon, sharing the SAME store the observer reads below.
            let registrar: Arc<dyn nexus_raft::foreign_ca_registrar::ForeignCaRegistrar> =
                Arc::new(DaemonForeignCaRegistrar {
                    store: Arc::clone(&fca_store),
                    peer_verifier: Arc::clone(&fca_verifier_slot),
                });
            *zm.foreign_ca_registrar_slot().write() = Some(registrar);
            match fca_store.list() {
                Ok(anchors) => {
                    if let Err(e) = verifier.set_foreign_cas(&anchors) {
                        tracing::warn!(error = %e, "initial foreign-CA trust load failed");
                    } else if !anchors.is_empty() {
                        tracing::info!(
                            count = anchors.len(),
                            "loaded registered foreign-CA anchors into the client-cert verifier"
                        );
                    }
                }
                Err(e) => tracing::warn!(error = %e, "could not list foreign-CA anchors at boot"),
            }
            let verifier_for_obs = verifier.clone();
            let store_for_obs = Arc::clone(&fca_store);
            let obs_runtime = cred_zone.runtime_handle();
            consensus.register_apply_observer(Arc::new(
                move |entry: &nexus_raft::prelude::AppliedEntry| {
                    let is_foreign_ca = matches!(
                        &entry.command,
                        nexus_raft::prelude::Command::PutControlState { namespace, .. }
                            | nexus_raft::prelude::Command::DeleteControlState { namespace, .. }
                            if namespace.as_str() == contracts::CONTROL_NS_FOREIGN_CA
                    );
                    if !is_foreign_ca {
                        return;
                    }
                    // Re-list + hot-swap OFF the apply thread. Observers fire
                    // synchronously inside the raft apply loop, and `list()`
                    // reads the state machine THROUGH that same driver — doing
                    // it inline re-enters the driver and deadlocks the apply, so
                    // the triggering propose never returns (a 10s `RegisterForeignCa`
                    // timeout). Defer to a blocking task; by the time it runs the
                    // driver has moved on. A brief window where the verifier lags
                    // the commit is fine — a foreign agent connecting in it just
                    // retries (the trust set is eventually consistent, and a full
                    // re-list makes set_foreign_cas idempotent across put/delete).
                    let verifier = verifier_for_obs.clone();
                    let store = Arc::clone(&store_for_obs);
                    obs_runtime.spawn_blocking(move || match store.list() {
                        Ok(anchors) => {
                            if let Err(e) = verifier.set_foreign_cas(&anchors) {
                                // The anchor set changed in raft and the live
                                // verifier did NOT follow: a just-registered
                                // org still cannot connect, or — worse — a
                                // just-revoked one still can. Eventual
                                // consistency is the design; silence is not.
                                tracing::error!(
                                    error = %e,
                                    anchors = anchors.len(),
                                    "foreign-CA refresh: live verifier NOT updated — admission                                      is running on the previous trust set",
                                );
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "foreign-CA refresh: list failed"),
                    });
                },
            ));
            tracing::info!(
                "cross-org foreign-CA trust wired (hot-swap client-cert verifier on register/unregister)"
            );
        }
    }

    // ── A2A messaging substrate (§F) ─────────────────────────────────
    // (1) Arm the mailbox `from`-stamp hook ONCE (the "a2a" hook-only
    // service — first boot-enlisted service). Fail-closed posture is tied
    // to auth: only when an IDENTITY plane is armed (`identity_armed` — an
    // `sk-` policy or the certificate plane) does a mailbox write REQUIRE an
    // agent identity. Under NoAuth every write has
    // an empty `agent_id`, so fail-closed would reject all mailbox writes —
    // hence gated. Behaviour-preserving under NoAuth: empty `agent_id` ⇒
    // fail-open ⇒ the policy returns None ⇒ no rewrite.
    // Bring up the declared services through the ServiceRegistry — the
    // single authority for services. No per-service install code lives in
    // this boot path; `build_decls` (supplied by the entry point) hands us
    // the ordered set, parameterised by boot-derived config. a2a's
    // fail-closed posture is tied to auth (see the ServiceBootCtx doc): it
    // stamps `from` only-enforcing under auth, behaviour-preserving under
    // NoAuth (empty agent_id ⇒ fail-open ⇒ no rewrite).
    // Re-resolve the credential zone at ctx-build time — the block
    // that wires `RaftAuthKeyStore` above binds `cred_zone` locally
    // (Rust scoping), and `zm.get_zone(...)` is a cheap Arc::clone
    // over the already-loaded zone.  Same `auth_zone` selection rule
    // as the auth-store block: `CONTROL_ZONE_ID` under auth-on,
    // `ROOT_ZONE_ID` under `--no-tls` (root is kernel-owned + always
    // up, so both branches yield a valid zone; the `.expect` is a
    // pinned-invariant, not a runtime error).
    let (credential_consensus, credential_zone_runtime) = {
        let auth_zone = control_home(common.no_tls);
        let cred_zone = zm.get_zone(auth_zone).ok_or_else(|| {
            anyhow::anyhow!(
                "credential zone '{auth_zone}' vanished between auth-store bind and \
                 ServiceBootCtx construction — invariant violation (ZoneManager holds \
                 zones for the daemon's lifetime)"
            )
        })?;
        (cred_zone.consensus_node(), cred_zone.runtime_handle())
    };

    let mut svc_ctx = ServiceBootCtx {
        auth_armed: identity_armed,
        // `vfs_auth` is the trait-object the kernel gRPC interceptor
        // consumes — reuse it so every authenticated surface (kernel
        // gRPC, http-api middleware, any future service) speaks the
        // same auth plane.
        auth: Arc::clone(&vfs_auth),
        // `Handle::current()` is safe here — `run_daemon` runs INSIDE
        // the tokio runtime that `run_with_services` spun up (single
        // runtime invariant).
        runtime: tokio::runtime::Handle::current(),
        // Exposed so downstream service crates (nexus-rebac at the
        // nexus assembly binary) can bind their own typed
        // `ControlStateStore` view on the same consensus that
        // already backs `RaftAuthKeyStore` — one namespace over.
        credential_plane: Some(CredentialPlaneBootCtx {
            consensus: credential_consensus,
            runtime: credential_zone_runtime,
            api_key_secret,
        }),
        #[cfg(feature = "rebac")]
        current_resource_grants: None,
    };
    // Construct the same policy before custom service builders run. Its later
    // kernel installation cannot stand in for an explicit service dependency.
    let authorization_decls =
        authorization::service_decls(&common, &mut svc_ctx, &zm, Arc::clone(&data_plane_ready))?;
    let mut service_decls = build_decls(&svc_ctx);
    #[cfg(feature = "experimental-managed-agent-csr")]
    let service_tls = zm.registry().tls_config().map_err(anyhow::Error::msg)?;
    #[cfg(feature = "experimental-managed-agent-csr")]
    if identity_armed && !common.no_tls {
        service_tls.as_ref().ok_or_else(|| {
            anyhow::anyhow!("managed credentials require the selected native TLS identity")
        })?;
        let native_issuer = managed_csr_binding::NativeIssuer::for_host(
            zm.ca_issuer_slot(),
            zm.registry().shared_tls(),
            svc_ctx.runtime.clone(),
        );
        service_decls.push(managed_csr_binding::service_decl(
            common.data_dir.join("tls"),
            identity_armed,
            native_issuer,
        )?);
    }
    service_decls.extend(authorization_decls);
    kernel
        .bring_up_services(service_decls)
        .map_err(|e| anyhow::anyhow!("bring up services: {e}"))?;
    search_capabilities::install(&zm, &kernel);

    // Typed Zone runtime backend (ZoneRuntimeService): the operation journal
    // binds to the SAME zone the auth-key store did (control zone under TLS,
    // per-node `root` under `--no-tls` — D8: journal availability = that
    // zone's availability, accepted), and the backend fills the slot the
    // routes above were built against. Until this line the RPCs answer
    // `Unavailable`; after it they are live for the rest of the daemon's
    // life. The capability snapshot rides the same instant.
    {
        let journal_zone = control_home(common.no_tls);
        let zone = zm.get_zone(journal_zone).ok_or_else(|| {
            anyhow::anyhow!(
                "zone-runtime journal zone '{journal_zone}' is not open — cannot bind the \
                 operation journal (the control zone is brought up during boot; root is \
                 kernel-owned under --no-tls)"
            )
        })?;
        let journal = nexus_raft::ZoneOpJournal::new(zone.consensus_node(), zone.runtime_handle());
        // R12: the deletion registry rides the same zone. Normally it was
        // already wired EARLY (before the boot action, see above); a
        // first-boot founder got here without one (no control zone existed
        // yet), so wire it now and re-sweep.
        let deletion_registry = match deletion_registry_wired {
            Some(reg) => reg,
            None => {
                let reg = wire_deletion_registry(&zm, common.no_tls, node_id)
                    .expect("journal zone is resident here, so the epoch wire cannot miss");
                zm.purge_deleted_zones();
                reg
            }
        };
        let backend = Arc::new(nexus_raft::ZoneRuntimeBackend::new(
            Arc::clone(&zm),
            journal,
            deletion_registry,
        ));
        // A founder that ran without TLS kept both stores in its private
        // root. Its records join the control zone before the first lookup.
        // Only a voter adopts: the control zone was never a learner's home.
        if is_founder && zone.consensus_node().voters().contains(&node_id) {
            let adopting = Arc::clone(&backend);
            let copied = tokio::task::spawn_blocking(move || adopting.adopt_local_root())
                .await
                .map_err(|e| anyhow::anyhow!("zone-runtime journal adoption task panicked: {e}"))?
                .map_err(|e| anyhow::anyhow!("adopt the local root's zone-runtime journal: {e}"))?;
            if copied > 0 {
                tracing::info!(
                    copied,
                    zone = %journal_zone,
                    "adopted zone-runtime records from the local root"
                );
            }
        }
        if zone_runtime_ops_slot
            .set(backend as Arc<dyn transport::zone_runtime::ZoneRuntimeOps>)
            .is_err()
        {
            anyhow::bail!("zone runtime ops slot was already filled; invariant violation");
        }
        // R13 capability snapshot — the deployment's auth posture and mount
        // gates, readable over the wire for Nexus production assembly. The
        // auth mode is the provider's OWN declaration (`mode()`), not an
        // ad-hoc string; NoAuth's inherited default reports "no-auth".
        let caps = Arc::new(transport::zone_runtime::ZoneRuntimeCapabilities {
            node_id: node_id.to_string(),
            auth_armed: identity_armed,
            auth_mode: vfs_auth.mode().to_string(),
            permission_provider_armed: kernel.permission_provider_armed(),
            journal_zone: journal_zone.to_string(),
            // R12 anti-resurrection is armed ONLY where the epochs
            // replicate: under TLS they live in the CONTROL zone and
            // suppress resurrection cluster-wide. Under --no-tls the
            // registry binds the per-node SOLO root — protection is at
            // most per-node (real for a single-node deployment, absent
            // across nodes), and a boolean cannot express that split, so
            // report the conservative false rather than overstate.
            deletion_protection: !common.no_tls,
            capabilities: vec![
                "zone-runtime:create".into(),
                "zone-runtime:join".into(),
                "zone-runtime:status".into(),
                "zone-runtime:mount".into(),
                "zone-runtime:unmount".into(),
                "zone-runtime:remove-replica".into(),
                "zone-runtime:deprovision".into(),
                "zone-runtime:operation-journal".into(),
            ],
        });
        if zone_runtime_caps_slot.set(caps).is_err() {
            anyhow::bail!("zone runtime caps slot was already filled; invariant violation");
        }
        tracing::info!(
            zone = %journal_zone,
            "ZoneRuntimeService live (typed zone lifecycle RPCs + operation journal)"
        );
    }

    stream_observers::install_wakeup(&kernel, &zm);
    stream_observers::install_retention_gc(&kernel, &zm);

    // Post-transport substrate observability — dual of the peer-blob
    // installation just above.  peer_blob is what performs cross-node
    // fetches; transport_observer classifies which substrate path each
    // fetch actually took (Tailscale direct vs DERP relay vs unknown)
    // and warns operators when their bytes traverse a third-party
    // relay.  Both installed as part of the same transport-tier boot
    // step so the observer is armed before the first cross-node fetch
    // can fire.  `install` spawns a background thread that polls
    // `tailscale status --json` every 30s; the poll silently no-ops
    // when tailscale is absent, so this call is safe on non-federated
    // dev boxes.
    transport::transport_observer::install(&kernel);
    tracing::info!(
        target: "nexusd_cluster",
        "transport_observer armed — distributed-VFS substrate-path warning \
         (30s Tailscale poll; TransportPolicy::Warn on Relay/Unknown)"
    );

    // ── Driver-plugin mounts (§10) ───────────────────────────────────
    // Parse `--mount-driver name:zone:vfs-path:config-json` and mount
    // each entry through the kernel's normal mount surface.  Order
    // contract:
    //   1. `--plugin-dir` scan already loaded the dylibs above.
    //   2. Federation static-topology bootstrap has staged the
    //      declared zones + cross-zone mounts (`--cluster-init*`)
    //      and `RaftDistributedCoordinator::install_with_kernel` has
    //      just flipped `is_initialized` to true.  That gates the
    //      `kernel.mount(..)` zone-create-on-mount path inside
    //      `sys_setattr DT_MOUNT` — required when the operator names
    //      a separate zone that doesn't yet exist.
    //   3. PeerBlobClient is installed so cross-node fetches on
    //      `last_writer_address` already-replicated bytes have a
    //      transport to ride.
    //   4. **Topology has fully converged** (the drain below).  Without
    //      this gate, `--mount-driver`'s `dlc.mount` call runs while
    //      the env-listed cross-zone mounts (e.g. `/shared=sharedzone`)
    //      are still in `pending_mounts` — `vfs_router.route()` for the
    //      driver's vfs-path then finds only `/` (root) as the parent,
    //      so the DT_MOUNT entry lands in root's metastore (non-
    //      federated, never replicated) instead of the operator-
    //      specified target zone's state machine, and peers joining
    //      later see `count=1` from `replay_mounts_for_zone` — only
    //      the `/shared` mount itself, not the nested driver mount
    //      operators installed under it.  The single sync drain
    //      collapses the race deterministically.
    //
    // `vfs_path` must be non-`/` (the boot mount owns that point);
    // `zone` is operator-supplied without further constraint — root
    // is the single-canonical node-local case (same-zone routing
    // keeps it strictly local), a separate raft zone is the case
    // operators reach for when extending the mount across peers.

    // Order step (4): drain pending mounts before any driver-mount
    // runs.  `apply_topology_async` is idempotent + crash-safe; when
    // `pending_mounts` is empty (no FEDERATION env, or topology
    // already converged from a prior tick) this is a near-zero-cost
    // no-op.
    if !common.mount_drivers.is_empty() && !zm.pending_mounts().is_empty() {
        // Bounded retry: under contention the leader may not be elected
        // yet on the very first call.  Cap at 30 ticks of TOPOLOGY_TICK
        // so a genuinely stuck topology surfaces a startup error rather
        // than silently dropping driver mounts into the wrong zone.
        let mut converged = false;
        for _ in 0..30 {
            match zm.apply_topology_async(contracts::ROOT_ZONE_ID).await {
                Ok(true) if zm.pending_mounts().is_empty() => {
                    converged = true;
                    break;
                }
                Ok(_) => tokio::time::sleep(TOPOLOGY_TICK).await,
                Err(err) => {
                    tracing::warn!(%err, "apply_topology error during driver-mount drain; retrying");
                    tokio::time::sleep(TOPOLOGY_TICK).await;
                }
            }
        }
        if !converged {
            return Err(anyhow::anyhow!(
                "--mount-driver pre-drain: federation topology did not converge \
                 within 30 ticks; refusing to install driver mounts whose parent \
                 routing would silently land in the wrong zone.  Pending: {:?}",
                zm.pending_mounts(),
            ));
        }
    }

    for raw in &common.mount_drivers {
        let spec = parse_mount_driver_spec(raw)
            .map_err(|e| anyhow::anyhow!("--mount-driver parse error: {e}"))?;

        // `--mount-driver` installs a backend INSIDE a zone.  The zone
        // itself is created elsewhere — via `--cluster-init`
        // bootstrap (founder), or via `nexusd-cluster join` (joiner).
        // If the target zone isn't loaded yet, skipping is the correct
        // semantic: re-running the cluster after the operator-driven
        // zone-create / join completes lets the daemon re-attempt the
        // mount with the zone present.
        //
        // The alternative — letting `kernel.mount` fall through to
        // `sys_setattr DT_MOUNT`'s zone-create-on-mount branch — would
        // bootstrap a parallel 1-voter zone on the joiner, diverging
        // from the cluster's authoritative ConfState.  Offline join's
        // `bootstrap_or_join_zone` Branch 1 then short-circuits on the
        // "zone already loaded from persisted storage" check and never
        // dials JoinZone against the founder, leaving the joiner in a
        // solo split-brain that silently passes liveness probes.  Root
        // is the one mountable zone that may legitimately be bootstrapped
        // here (single-node founder default), so it falls through.
        if spec.zone_id != contracts::ROOT_ZONE_ID && zm.get_zone(&spec.zone_id).is_none() {
            tracing::info!(
                driver = %spec.name,
                zone_id = %spec.zone_id,
                vfs_path = %spec.vfs_path,
                "skipping --mount-driver: target zone not loaded on this node — \
                 declare via --cluster-init (founder) or run \
                 `nexusd-cluster join` (joiner) to bring the zone in first, \
                 then restart; --mount-driver re-applies on restart",
            );
            continue;
        }

        let backend = kernel
            .make_driver(&spec.name, &spec.config_json)
            .map_err(|e| {
                anyhow::anyhow!(
                    "make_driver({}, …): {e} \
                     (is the dylib in --plugin-dir and was it loaded?)",
                    spec.name,
                )
            })?;

        // Inherit the parent federation mount's `ZoneMetaStore` Arc so
        // this driver mount sees the SAME path-translation anchor as
        // every other surface on the same federated zone.
        //
        // Why: `coordinator.metastore_for_zone(zone)` (the auto-fallback
        // `sys_setattr DT_MOUNT` would take on `(None, None)`) returns
        // a fresh `ZoneMetaStore` rooted at canonical `/<zone_id>` — the
        // raft-internal namespace.  But the federation mount (e.g.
        // `/shared` → sharedzone) installed its own `ZoneMetaStore`
        // rooted at the global path `/shared` via
        // `wire_mount_core::install_metastore`.  Two different mount
        // points = two different `to_zone_key` translations applied to
        // the same state machine — writes through one anchor end up
        // under keys reads through the other never look up.  The
        // smoking-gun symptom: joiner serves bytes + `observe_backend_content`
        // proposes metadata, raft replicates the entry, but founder's
        // `vfs_stat` still reports `found=False` because its lookup
        // translates the path differently from the writer's.
        //
        // The federation mount's metastore is the SSOT for the federated
        // zone's namespace.  Look it up via `vfs_router.route()` against
        // the parent directory (parent of `vfs_path`); the recursive
        // descent (#48) routes through the federation mount and hands
        // back its installed `metastore`.  Pass that exact `Arc` into
        // `MountOptions.with_metastore` so `sys_setattr DT_MOUNT` takes
        // the explicit-metastore branch and skips the auto-fallback
        // entirely.
        //
        // Falls back to no override when the parent route has no
        // metastore (driver mount under a non-federation parent, e.g.
        // root with a `PathLocal` backend): `sys_setattr` will then take
        // its `(None, _) => None` branch as before, which is correct —
        // such mounts route to the kernel's global metastore where
        // `to_zone_key` is a no-op.
        let parent_metastore = {
            let parent_dir = spec
                .vfs_path
                .rsplit_once('/')
                .map(|(p, _)| p)
                .unwrap_or("/");
            let parent_dir = if parent_dir.is_empty() {
                "/"
            } else {
                parent_dir
            };
            kernel
                .vfs_router_arc()
                .route(parent_dir, contracts::ROOT_ZONE_ID)
                .and_then(|r| r.metastore)
        };

        let mut opts = MountOptions::new(&boot_ctx, &spec.name)
            .with_backend(backend)
            .with_zone(&spec.zone_id);
        if let Some(ms) = parent_metastore {
            opts = opts.with_metastore(ms);
        }
        kernel.mount(&spec.vfs_path, opts).map_err(|e| {
            anyhow::anyhow!(
                "mount driver '{}' at zone '{}' path '{}': {:?}",
                spec.name,
                spec.zone_id,
                spec.vfs_path,
                e,
            )
        })?;
        tracing::info!(
            driver = %spec.name,
            zone_id = %spec.zone_id,
            vfs_path = %spec.vfs_path,
            "mounted driver plugin",
        );

        // Passthrough connectors reference a host directory that content
        // reaches out-of-band (e.g. `cc` writing task JSON directly,
        // bypassing sys_write). Arm kernel-side metadata sync so the
        // metastore stays authoritative for that content and peers see it
        // via raft-replicated `metastore.list`. Gated on the connector
        // driver — content-owning backends (CAS/S3) publish metadata
        // through sys_write and don't opt in.
        if matches!(spec.name.as_str(), "local-connector" | "local_connector") {
            kernel.arm_metadata_sync(&spec.vfs_path, &spec.zone_id);
        }
    }

    // An agent reaches the kernel over the same `--bind-addr` mTLS bind as
    // cluster peers, presenting its identity cert (SAN nexus://agent/{name});
    // `peer_identity` resolves the SAN to an `agent_id` and its mailbox writes
    // carry an unforgeable `from`. Nodes and agents share the bind — `resolve()`
    // tells them apart by SAN type — so there is no separate agent bind.
    let zm_for_loop = zm.clone();
    let ready_for_loop = Arc::clone(&data_plane_ready);
    let topology_handle = tokio::spawn(async move {
        loop {
            match zm_for_loop
                .apply_topology_async(contracts::ROOT_ZONE_ID)
                .await
            {
                Ok(true) => {
                    if !zm_for_loop.pending_mounts().is_empty() {
                        tokio::time::sleep(TOPOLOGY_TICK).await;
                        continue;
                    }
                    // Convergence: root "/" exists and every DECLARED mount is
                    // applied, so `/agents=<zone>` (et al) now RESOLVES. This —
                    // not the end of the synchronous boot — is when the data
                    // plane may open. The mounts land through raft, tens of ms
                    // after the last synchronous wiring step, and a write
                    // admitted in between silently lands in the ROOT zone while
                    // the later read routes to the mount zone and finds nothing
                    // (the federation-mount half of #276). Gate opens once; the
                    // loop keeps reconciling forever after.
                    // Routing resolved is NOT write-admitted. A wal DT_STREAM push
                    // replicates through raft, so a zone with no leader refuses it —
                    // and #344 is what that looked like: this line at 18:00:24, a
                    // write rejected with "no reachable leader?" at 18:00:36. The
                    // client did exactly what the line invited it to do.
                    //
                    // "serving client requests" is the one observable every harness
                    // and embedder waits on, so it has to mean a write will be
                    // admitted. Hold it until the zones this node has MATERIALIZED
                    // report a leader.
                    //
                    // Only materialized ones: an idle zone deliberately has no raft
                    // node (#269), so demanding a leader for every catalogued zone
                    // would hold this line shut forever on a node that is working
                    // perfectly. A write to such a zone materializes it, and
                    // leadership is that path's business.
                    //
                    // But EVERY materialized one, `__control__` included, and that is
                    // the deliberate part. A node could in principle be ready for the
                    // zones it leads while blind to one it does not — a joiner
                    // restarting while its founder is down leads `root` and is a
                    // learner in `__control__`, where auth records live. One line
                    // cannot say "writes to A yes, B no": either it means a write will
                    // be admitted or it means nothing, and per-zone readiness
                    // observables are a larger contract change (#344's option 2) that
                    // no client asks for yet.
                    //
                    // The cost is that such a joiner stays un-ready until its peer
                    // returns. That is not a regression: before this it announced
                    // readiness and then refused the write with "no reachable leader?",
                    // which is the same outage plus a false promise. And it self-heals
                    // — the loop keeps ticking, so readiness follows the election.
                    if !ready_for_loop.is_ready() {
                        let leaderless = zm_for_loop.registry().resident_zones_without_leader();
                        if !leaderless.is_empty() {
                            // Say what we are waiting for, every time, because the
                            // alternative to this line is a harness that times out
                            // with nothing in the log explaining why — and a joiner
                            // waiting for quorum is a legitimate long wait, not a
                            // hang. Naming the voters is the part that distinguishes
                            // "my peer is not up" from "my own zone is broken".
                            for zone in &leaderless {
                                let voters = zm_for_loop.zone_peers(zone).len();
                                tracing::warn!(
                                    zone = %zone,
                                    voters = voters,
                                    "holding the data plane closed: no leader yet. A write \
                                     to this zone replicates through raft and would be \
                                     refused, so readiness is not announced until a leader \
                                     exists. With more than one voter this waits for the \
                                     others to be reachable, and clears by itself the \
                                     moment one is",
                                );
                            }
                            tokio::time::sleep(TOPOLOGY_TICK).await;
                            continue;
                        }
                        ready_for_loop.mark_ready();
                        tracing::info!(
                            "VFS data plane ready — kernel wired and declared topology applied, \
                             serving client requests"
                        );
                        report_published_federation_zones(&zm_for_loop).await;
                    }
                    tokio::time::sleep(TOPOLOGY_TICK * 6).await;
                }
                Ok(false) => tokio::time::sleep(TOPOLOGY_TICK).await,
                Err(err) => {
                    tracing::warn!(%err, "apply_topology error; will retry");
                    tokio::time::sleep(TOPOLOGY_TICK).await;
                }
            }
        }
    });

    // Node certificate renewal: checked now and hourly, renewed through the CA
    // holder once a third of the leaf's lifetime remains, and served without a
    // restart. `renew-certificate` asks the same renewal through the slot.
    let renewal_handle = (!common.no_tls).then(|| {
        let renewal = node_renewal::NodeRenewal::new(Arc::clone(&zm), common.clone());
        *zm.local_node_renewer_slot().write() = Some(renewal.clone());
        tokio::spawn(renewal.run())
    });

    // R12 runtime self-heal: re-run the deletion purge on a timer. The
    // boot sweep only sees the LOCAL control-zone replica; a node whose
    // replica was behind at boot can have resumed a deleted zone in that
    // window, and the materialize gate only stops COLD zones from coming
    // back — only this sweep catches a zone that slipped through
    // RESIDENT. Runs forever; the purge itself is a cheap catalog scan
    // when there is nothing to do.
    let sweep_zm = Arc::clone(&zm);
    let sweep_handle = tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(DELETION_SWEEP_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let zm = Arc::clone(&sweep_zm);
            if let Err(e) = tokio::task::spawn_blocking(move || zm.purge_deleted_zones()).await {
                tracing::warn!(error = %e, "periodic deletion sweep task failed");
            }
        }
    });

    wait_for_shutdown().await;
    tracing::info!("nexusd-cluster shutting down");

    // Stop the convergence loop first — it's a best-effort reconciler,
    // safe to abort mid-tick. The deletion sweep is the same kind of
    // best-effort background pass.
    topology_handle.abort();
    sweep_handle.abort();
    if let Some(handle) = renewal_handle {
        handle.abort();
    }

    // The whole daemon has one grace period. Keep Raft available to admitted
    // renames, then join its original tasks within the remaining time.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let origin = Arc::clone(&kernel);
    let rename_drain = tokio::task::spawn_blocking(move || {
        origin.drain_renames(deadline.saturating_duration_since(tokio::time::Instant::now()))
    })
    .await;
    let zone_drain = tokio::time::timeout_at(deadline, zm.shutdown_async()).await;

    // Drop Kernel (which owns a nested tokio Runtime) on a blocking
    // thread — dropping it inside the current async context panics with
    // "Cannot drop a runtime in a context where blocking is not allowed".
    tokio::task::spawn_blocking(move || {
        drop(kernel);
        drop(zm);
    })
    .await
    .ok();

    rename_drain??;
    zone_drain.context("timed out draining zone tasks during shutdown")?;
    tracing::info!("ZoneManager drain complete");
    Ok(())
}

async fn run_share(
    common: CommonArgs,
    parent_zone: &str,
    path: &str,
    new_zone_id: &str,
    mount_at: Option<&str>,
    allow_empty: bool,
) -> Result<()> {
    let ZoneManagerBundle { zm, node_id, .. } = open_zone_manager(
        &common,
        open_local_node(&common)?,
        None,
        ZoneLoadPolicy::OnDemand,
        ListenerBind::Advertised,
    )?;
    // R12 on the CLI path too: wire the deletion registry so the guard
    // below actually consults replicated state (without this the CLI-side
    // guards would silently see "no record" forever).
    wire_deletion_registry(&zm, common.no_tls, node_id);
    // The wire bound a registry over THIS replica of the epoch zone — a
    // replica that stopped when this node's daemon stopped. A deletion
    // recorded on another member since then is invisible until the replica
    // catches up, so prove the replica current BEFORE the guard reads it
    // (same call the daemon's own boot makes). A no-op when the epoch zone
    // is not hosted here. Off the async worker, the same wrap the daemon's
    // boot uses: the catch-up blocks the calling thread for up to one
    // proposal deadline.
    let epoch_zone = control_home(common.no_tls);
    let zm_catchup = std::sync::Arc::clone(&zm);
    tokio::task::spawn_blocking(move || catch_up_epoch_zone(&zm_catchup, epoch_zone, node_id))
        .await
        .ok();
    // `share` names a brand-new zone, so the id is being chosen here and the
    // format is refused rather than warned about: unlike a resumed node, there
    // is no existing data whose only migration path is a copy.
    contracts::zone_id::validate_zone_id(new_zone_id).map_err(|e| {
        anyhow::anyhow!(
            "--new-zone {new_zone_id:?} is not a valid zone id: {e}.              The id becomes the first path segment of everything under it and              cannot be changed afterwards."
        )
    })?;

    // R12: never create over a deprovisioned zone id (same epoch judgment
    // as the boot guards — an id re-founded via --force carries a fresh
    // creation epoch and is NOT refused here).
    if zm.deleted_newer_than_disk(new_zone_id) {
        anyhow::bail!(
            "--new-zone '{new_zone_id}' was deprovisioned (recorded deletion outranks \
             this replica); refusing to create. Re-use of the id requires an \
             operator-supervised recovery (founder boot with --force)."
        );
    }

    // Look before leaping: a local, leader-free count of what is actually under
    // `path`. Zero is almost always a wrong path rather than an empty one, and the
    // path shown is what this process RECEIVED — which is where the answer usually
    // is, because Git Bash rewrites a leading-slash argument (`/conversations`
    // arrives as `C:/Program Files/Git/conversations`) and shares a subtree that was
    // never there. That case used to create the zone, mount the parent's path onto
    // it, print "Shared … (0 entries copied)" and exit 0.
    //
    // Checked BEFORE `create_zone` so a refusal leaves nothing behind.
    //
    // "Is the source there at all" comes first, because the answer is a different
    // sentence: a data dir with no `root` is not a wrong path, it is a data dir
    // nothing has ever run against — usually a `--data-dir` typo. Catalog-only
    // (`hosts_zone` never materializes), so asking costs nothing.
    if !zm.hosts_zone(parent_zone) {
        anyhow::bail!(
            "this node does not host zone {parent_zone:?}, so there is nothing to \
             share from.\n\n\
             Data dir: {}\n\n\
             `share` copies an existing subtree out of a zone that is already here; it \
             does not create the source. A data dir gets its root zone from the \
             daemon's first boot (or an offline `auth mint`). Check --data-dir points \
             at the node you meant, and --parent-zone at a zone it hosts.",
            common.data_dir.display(),
        );
    }
    let present = zm
        .subtree_entry_count(parent_zone, path)
        .map_err(|e| anyhow::anyhow!("count {path:?} in zone {parent_zone:?}: {e}"))?;
    if present == 0 && !allow_empty {
        anyhow::bail!(
            "refusing to share {path:?}: nothing is under it in zone {parent_zone:?}, \
             so there would be nothing to join.\n\n\
             The path above is what this process RECEIVED. If it is not what you \
             typed, your shell rewrote it — Git Bash / MSYS rewrites leading-slash \
             arguments, so prefix the command with MSYS_NO_PATHCONV=1.\n\n\
             Otherwise check that the path exists in that zone. To pre-create an \
             empty zone deliberately, pass --allow-empty.\n\n\
             Nothing was created."
        );
    }

    if zm.get_zone(new_zone_id).is_none() {
        zm.create_zone_async(new_zone_id)
            .await
            .map_err(|e| anyhow::anyhow!("create_zone({}): {}", new_zone_id, e))?;
    }

    // No leader-wait dance here — ``share_subtree_core`` owns its
    // leadership precondition internally (waits on ``new_zone_id``,
    // the actual write target).  Reads on ``parent_zone`` are local
    // sequential-consistency, no leader required.
    let copied = zm
        .share_subtree_core_async(parent_zone, path, new_zone_id)
        .await
        .map_err(|e| anyhow::anyhow!("share_subtree: {}", e))?;

    println!(
        "Shared '{}' from zone '{}' as new zone '{}' ({} entries copied)",
        path, parent_zone, new_zone_id, copied
    );

    // Optional self-mount in the same operation. zm.mount writes a
    // DT_MOUNT entry via the parent zone's raft state machine, so the
    // entry replicates to every member — both the sharer's later writes
    // to `mount_path` and any future joiner see the same mount with no
    // extra coordination. Without this step `share` only creates the
    // raft group; the sharer's own writes keep routing to the original
    // (local) mount until some peer's `join` happens to add the entry.
    // Idempotent re-mount to the same target is a no-op (see
    // `zm.mount`).
    if let Some(mount_path) = mount_at {
        zm.mount_async(parent_zone, mount_path, new_zone_id, true)
            .await
            .map_err(|e| anyhow::anyhow!("mount({mount_path}): {e}"))?;
        println!("Mounted zone '{new_zone_id}' at '{mount_path}' in parent zone '{parent_zone}'");
    }
    Ok(())
}

/// Say, once, what this node offers a peer — and when the answer is "nothing", how to
/// change that.
///
/// "Is your zone up?" is the first question a second machine asks, and the rest of boot
/// cannot answer it: every other line describes a step this node took, and reading
/// "Static topology applied: 0 mounts" as "a joiner would discover nothing" requires
/// already knowing that `DiscoverZones` reports the root zone's DT_MOUNT entries.
///
/// Logged at the convergence gate rather than the end of synchronous boot, because that
/// is when the answer stops changing: declared mounts land through raft tens of
/// milliseconds later, so an earlier count would under-report exactly when an operator
/// is watching. Read through the accessor the RPC answers from
/// ([`nexus_raft::raft::ZoneRaftRegistry::published_federation_mounts`]), so the log and
/// the wire cannot disagree.
async fn report_published_federation_zones(zm: &Arc<ZoneManager>) {
    let published = match zm.registry().published_federation_mounts().await {
        Ok(mounts) => mounts,
        Err(error) => {
            tracing::warn!(%error, "Could not read the local federation mount inventory");
            return;
        }
    };
    if published.is_empty() {
        tracing::info!(
            "this node publishes NO federation zone — a peer's DiscoverZones gets an \
             empty list, so a joiner pointed here discovers nothing and gives up. A \
             zone becomes discoverable by being MOUNTED in the root zone: \
             {HOW_TO_PUBLISH_A_ZONE}. Nothing to do if this node is meant to be \
             standalone.",
        );
    } else {
        // Each entry reads `<path>=<zone>:<subtree>`. The subtree is shown
        // because without it this report was actively misleading: three mounts
        // onto one zone were listed as three separate publishes while being
        // one tree with three names (nexi-lab/nexus-vfs#361). `:/` says "the
        // whole zone", so an operator can see when two entries share one.
        tracing::info!(
            zones = ?published
                .iter()
                .map(|(path, decl)| format!("{path}={}:{}", decl.zone, decl.subtree))
                .collect::<Vec<_>>(),
            "this node publishes {} federation zone(s) — a joiner pointed here \
             discovers exactly these",
            published.len(),
        );
    }
}

/// How long a fresh joiner keeps retrying `DiscoverZones` for its founder to
/// become reachable (and past its `Static topology applied` gate) before giving
/// up and coming up rootless-with-peers. Bounded so a founder that never
/// appears still yields an observable daemon; generous enough that the common
/// "both started within a minute, either order" case always auto-joins.
const JOINER_DISCOVERY_BUDGET: Duration = Duration::from_secs(60);

/// Cadence between `DiscoverZones` retries while a fresh joiner waits for its
/// founder. Matches the calm poll interval a first-timer expects from `mount -a`
/// / an etcd-style client — not a busy spin.
const JOINER_DISCOVERY_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// How long a joiner waits for its PARENT zone to elect before proposing the
/// declared mounts into it.
///
/// A raft election is campaign + votes + a term — tens to hundreds of
/// milliseconds on a reachable quorum — so this is generous by two orders of
/// magnitude and still finite. Flat on purpose: unlike log replay, an election
/// does not take longer because the cluster has been busy, so a timeout here is
/// evidence about reachability rather than about size.
const PARENT_ZONE_ELECTION_BUDGET: Duration = Duration::from_secs(30);

type FederationMounts = std::collections::BTreeMap<String, nexus_raft::zone_manager::MountDecl>;

enum JoinMounts {
    Resolved(FederationMounts),
    FromPeers,
}

#[derive(Default)]
struct PeerPublications {
    // Preserve first-response order for the initial per-zone admission.
    zones: Vec<String>,
    mounts: FederationMounts,
}

async fn peer_publications(
    zm: &ZoneManager,
    peers: &[NodeAddress],
) -> Result<Option<PeerPublications>> {
    let mut reports = None;
    let mut seen_zones = std::collections::BTreeSet::new();
    for peer in peers {
        match nexus_raft::transport::call_discover_zones_rpc(
            &peer.endpoint,
            zm.registry().tls_config().map_err(anyhow::Error::msg)?,
            /* timeout */ 10,
        )
        .await
        {
            Ok(entries) if entries.is_empty() => {
                reports.get_or_insert_with(PeerPublications::default);
                // A reachable peer can have an empty publication set at this instant.
                tracing::info!(
                    peer = %peer.endpoint,
                    "DiscoverZones: peer is reachable but publishes NO federation \
                     zone — nothing for this node to join, and no joiner-side setting \
                     changes that. The peer becomes joinable when a path in its root \
                     zone is MOUNTED at a zone (on THAT node: \
                     {HOW_TO_PUBLISH_A_ZONE}); a founder's own root zone is never \
                     discoverable.",
                );
            }
            Ok(entries) => {
                tracing::info!(
                    peer = %peer.endpoint,
                    discovered = entries.len(),
                    "DiscoverZones: peer reported federation zones",
                );
                let published = reports.get_or_insert_with(PeerPublications::default);
                for entry in entries {
                    if seen_zones.insert(entry.zone_id.clone()) {
                        published.zones.push(entry.zone_id.clone());
                    }
                    published.mounts.insert(
                        entry.mount_path,
                        nexus_raft::zone_manager::MountDecl::subtree_of(
                            &entry.zone_id,
                            &entry.target_subtree,
                        ),
                    );
                }
            }
            // Per-peer reachability detail (debug). A boot-time joiner whose
            // founder isn't up yet retries at the STAGE level (see the
            // `JOINER_DISCOVERY_BUDGET` loop at the fresh-`Join` call site),
            // which emits the single user-facing "waiting for a founder…"
            // guidance — so a transient miss here is expected, not a warning.
            Err(e) => tracing::debug!(
                peer = %peer.endpoint,
                error = %e,
                "DiscoverZones: peer not reachable this attempt",
            ),
        }
    }
    Ok(reports)
}

/// Re-derive this joiner's federation topology from its peers and (re)wire it,
/// idempotently.  Returns the number of zones reconciled (0 when no peer
/// reported any topology — e.g. all peers unreachable at boot, or `peers`
/// empty).
///
/// A federation mount (`/agents -> sharedzone`) is NOT raft state — it is
/// LOCAL DERIVED state cached from a peer's `DiscoverZones` topology (the
/// SSOT), persisted only as a convenience into this node's per-node SOLO root.
/// So, exactly like `mount -a` re-reading `/etc/fstab` on every boot, it must
/// be re-established every boot from the SSOT rather than trusted from disk.
/// A joiner dropped mid-join — after "Zone registered" but before
/// `join_zones_for_boot`'s `mount_async` persisted the DT_MOUNT — otherwise
/// resumes with the zone fully replicated yet the mount MISSING, leaving
/// `/agents/*` permanently unroutable because `BootAction::Resume` treats the
/// on-disk state as complete.  This is the shared re-derivation the fresh
/// `Join` branch and `Resume` both call.
///
/// Safe to re-run (idempotent): `bootstrap_or_join_zone` short-circuits a
/// zone already loaded from persisted storage (no ConfChange, no membership
/// perturbation — raft §4), and `mount_async` is get-before-put idempotent, so
/// on the happy path re-running is a cheap no-op and on the interrupted-join
/// path it self-heals.
async fn reconcile_federation_from_peers(
    zm: Arc<ZoneManager>,
    node_id: u64,
    self_address: String,
    data_dir: PathBuf,
    peers: Vec<NodeAddress>,
    roles: &std::collections::BTreeMap<String, nexus_raft::identity::IdentityZoneRole>,
) -> Result<usize> {
    if peers.is_empty() {
        return Ok(0);
    }
    let Some(PeerPublications {
        zones: mut discovered_zone_order,
        mounts: mut discovered_mounts,
    }) = peer_publications(&zm, &peers).await?
    else {
        return Ok(0);
    };
    if !roles.is_empty() {
        discovered_mounts.retain(|_, mount| roles.contains_key(&mount.zone));
    }
    // Multiple seeds may report the same path. Admit only targets that still
    // have a route after the per-path merge and membership filter.
    let targets: std::collections::BTreeSet<_> = discovered_mounts
        .values()
        .map(|mount| &mount.zone)
        .collect();
    discovered_zone_order.retain(|zone| targets.contains(zone));
    if discovered_zone_order.is_empty() {
        return Ok(0);
    }
    // An original discovery without federation membership keeps its default
    // admission policy. A resumed zone uses its saved role.
    let learners = discovered_zone_order
        .iter()
        .map(|zone| {
            matches!(
                roles.get(zone),
                Some(nexus_raft::identity::IdentityZoneRole::Learner)
            )
        })
        .collect();
    let reconciled = discovered_zone_order.len();
    join_zones_for_boot(
        zm,
        node_id,
        self_address,
        peers,
        contracts::ROOT_ZONE_ID.to_string(),
        data_dir,
        discovered_zone_order,
        JoinMounts::Resolved(discovered_mounts),
        learners,
    )
    .await?;
    Ok(reconciled)
}

/// Boot-time joiner primitive shared by the offline `join` sidecar
/// (single-zone) and the future daemon federation-branch joiner path
/// (multi-zone from `--cluster-init-mount` / identity.zones).
///
/// For each zone in `zone_ids`:
///   1. If `parent_zone` is not on disk, bootstrap it as SOLO (empty
///      peers — parent is per-node by design; the DT_MOUNT entry lands
///      in this zone's metastore).  Idempotent: `bootstrap_or_join_zone`
///      Branch 1 resumes when ConfState is on disk.
///   2. `bootstrap_or_join_zone(zone, peers, bootstrap_new=false,
///      max_attempts=Some(BOUNDED_JOIN_ATTEMPTS), as_learner)` against the leader.
///   3. If `mounts` maps a `local_path -> zone`, propose the DT_MOUNT
///      entry via `zm.mount_async(parent_zone, local_path, zone, true)`.
///
/// `BOUNDED_JOIN_ATTEMPTS` is the bound every terminating join shares — ~30 s,
/// long enough to absorb a leader election on the remote, short enough that a
/// stuck boot terminates with a clear error.
///
/// Runs `bootstrap_or_join_zone` inside `tokio::task::spawn_blocking`
/// because that helper spins a nested tokio runtime for its JoinZone
/// RPCs; nested runtime creation panics on a worker thread of the outer
/// `#[tokio::main]` unless we move it onto the blocking pool.
#[allow(
    clippy::too_many_arguments,
    reason = "wraps `bootstrap_or_join_zone` (8 params) plus a data_dir + mounts map \
     without bundling — a Params struct here just re-shuffles the field \
     list without adding a semantic grouping."
)]
async fn join_zones_for_boot(
    zm: Arc<ZoneManager>,
    node_id: u64,
    self_address: String,
    peers: Vec<NodeAddress>,
    parent_zone: String,
    data_dir: PathBuf,
    zone_ids: Vec<String>,
    mounts: JoinMounts,
    as_learner_per_zone: Vec<bool>,
) -> Result<()> {
    assert_eq!(
        zone_ids.len(),
        as_learner_per_zone.len(),
        "join_zones_for_boot: zone_ids/as_learner_per_zone length mismatch \
         ({} vs {}) — caller violated Phase H parallel-vec invariant",
        zone_ids.len(),
        as_learner_per_zone.len(),
    );
    let parent_zone_dir = parent_zone_storage_path(&data_dir, &parent_zone);
    let parent_zone_loaded = parent_zone_dir.exists();
    if !parent_zone_loaded {
        tracing::info!(
            parent_zone = %parent_zone,
            data_dir = %data_dir.display(),
            "boot joiner: parent zone not in data dir — bootstrapping as SOLO",
        );
        let zm_for_parent = zm.clone();
        let self_addr_for_parent = self_address.clone();
        let parent_zone_for_bootstrap = parent_zone.clone();
        tokio::task::spawn_blocking(move || {
            nexus_raft::distributed_coordinator::bootstrap_or_join_zone(
                zm_for_parent.as_ref(),
                &parent_zone_for_bootstrap,
                node_id,
                &self_addr_for_parent,
                /* peers */ &[],
                /* bootstrap_new */ false,
                /* max_attempts  */ None,
                /* as_learner */ false,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("boot joiner parent-zone bootstrap task panicked: {}", e))?
        .map_err(|e| {
            anyhow::anyhow!(
                "boot joiner bootstrap_or_join_zone(parent={}): {}",
                parent_zone,
                e
            )
        })?;
    }

    for (zone_id, &as_learner) in zone_ids.iter().zip(as_learner_per_zone.iter()) {
        let zm_for_join = zm.clone();
        let self_addr_for_join = self_address.clone();
        let zone_id_for_join = zone_id.clone();
        let peers_for_join = peers.clone();
        tracing::info!(
            zone = %zone_id,
            as_learner,
            "boot joiner: dispatching bootstrap_or_join_zone with per-zone role",
        );
        tokio::task::spawn_blocking(move || {
            nexus_raft::distributed_coordinator::bootstrap_or_join_zone(
                zm_for_join.as_ref(),
                &zone_id_for_join,
                node_id,
                &self_addr_for_join,
                &peers_for_join,
                /* bootstrap_new */ false,
                /* max_attempts  */
                Some(nexus_raft::distributed_coordinator::BOUNDED_JOIN_ATTEMPTS),
                as_learner,
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("boot joiner join task panicked ({zone_id}): {}", e))?
        .map_err(|e| anyhow::anyhow!("bootstrap_or_join_zone({zone_id}): {}", e))?;
    }

    let mounts = match mounts {
        JoinMounts::Resolved(mounts) => mounts,
        JoinMounts::FromPeers => {
            // Membership admission above uses the saved role. A peer can publish
            // mount paths for additional zones which this node did not join.
            let mut mounts = peer_publications(&zm, &peers)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "No peer answered federation mount discovery for the joined zones"
                    )
                })?
                .mounts;

            let joined: std::collections::BTreeSet<_> = zone_ids.iter().collect();
            mounts.retain(|_, mount| joined.contains(&mount.zone));
            mounts
        }
    };
    // Mounts are raft PROPOSALS into the parent zone, so they need a leader to
    // propose to. On a fresh boot the parent is newly bootstrapped and is leader
    // immediately, which is why this never showed up there; on a RESTART the
    // parent resumes from its persisted ConfState and has to re-elect, and a
    // proposal issued inside that window fails with `not leader, leader hint:
    // None`.
    //
    // That failure used to be fatal here, one `?` per mount — so a restarting
    // joiner hard-exited, and because the loop is sequential and mounting is
    // idempotent, each restart got exactly one more mount in. A Mac joining a
    // Windows founder took FIVE boots: died on /agents, then /conversations,
    // then /sessions, then succeeded.
    //
    // Gating on leadership asks up front what the proposal was asking
    // implicitly. The budget is flat because an election is bounded work, and a
    // parent zone that cannot elect inside it is a real failure worth reporting
    // as one.
    if !zm
        .registry()
        .wait_for_zone_leader(&parent_zone, PARENT_ZONE_ELECTION_BUDGET)
    {
        anyhow::bail!(
            "parent zone '{parent_zone}' elected no leader within \
             {PARENT_ZONE_ELECTION_BUDGET:?}, so the declared mounts ({}) have nothing to \
             propose to. The zone is resident but leaderless — check peer reachability and \
             quorum for it.",
            mounts.len(),
        );
    }

    for (local_path, decl) in &mounts {
        zm.mount_subtree_async(&parent_zone, local_path, &decl.zone, &decl.subtree, true)
            .await
            .map_err(|e| {
                anyhow::anyhow!("mount({local_path} -> {}:{}): {e}", decl.zone, decl.subtree)
            })?;
    }

    Ok(())
}

async fn run_join(
    common: CommonArgs,
    peer_addr: &str,
    remote_zone_id: &str,
    local_path: &str,
    parent_zone: &str,
    as_learner: bool,
) -> Result<()> {
    let ZoneManagerBundle {
        zm,
        node_id,
        self_address,
        ..
    } = open_zone_manager(
        &common,
        open_local_node(&common)?,
        None,
        ZoneLoadPolicy::OnDemand,
        ListenerBind::Advertised,
    )?;
    // R12 on the CLI path too: wire the deletion registry so the D9 guard
    // inside `bootstrap_or_join_zone` actually consults replicated state
    // (without this the guard would silently see "no record" forever).
    wire_deletion_registry(&zm, common.no_tls, node_id);
    // A rejoining node's epoch-zone replica stopped with its daemon: catch
    // it up BEFORE the joiner's D9 guard reads it, or a deletion the
    // founder recorded while this node was down stays invisible and the
    // joiner would re-found the deleted zone (same call the daemon's boot
    // makes; no-op when the epoch zone is not hosted here). Off the async
    // worker, the same wrap the daemon's boot uses: the catch-up blocks the
    // calling thread for up to one proposal deadline.
    let epoch_zone = control_home(common.no_tls);
    let zm_catchup = std::sync::Arc::clone(&zm);
    tokio::task::spawn_blocking(move || catch_up_epoch_zone(&zm_catchup, epoch_zone, node_id))
        .await
        .ok();

    // Pre-#3996 (and pre-this commit) ``run_join`` only invoked
    // ``zm.join_zone(remote_zone_id, false)`` — that registers
    // the zone locally with ``skip_bootstrap=true`` but never tells
    // the leader on ``peer_addr`` "I want in".  No JoinZone RPC fires,
    // no AddNode commits, the joiner waits forever after restart.
    //
    // Drive the same SSOT machinery ``run_daemon`` uses for the root
    // zone: ``bootstrap_or_join_zone`` with ``bootstrap_new=false``.  That
    // (a) registers the zone locally with ``skip_bootstrap=true`` so
    // the local gRPC server can serve append-entries from the leader
    // once the membership change commits, then (b) sends ``JoinZone``
    // RPC to ``peer_addr``, then (c) returns once the leader's response
    // confirms the change + the snapshot has installed authoritative
    // ConfState locally.
    //
    // ``BOUNDED_JOIN_ATTEMPTS`` (≈ 30 s) bounds the operator command —
    // long enough to absorb a leader election round on the remote, short
    // enough that a stuck command terminates with a clear error rather
    // than hanging forever like the daemon-boot path does.
    let use_tls = !common.no_tls;
    // Operator-facing strict parse: rejects `<id>@host:port`, forces
    // bare `host:port`.  See PeerAddress::parse_operator_addr for the
    // retirement rationale.
    let peer = NodeAddress::parse_operator_addr(peer_addr, use_tls)
        .map_err(|e| anyhow::anyhow!("--peer-addr parse '{}': {}", peer_addr, e))?;
    // Cache the operator peer string (bare `host:port`) before moving
    // `peer_addrs` into the spawn_blocking closure below — identity
    // persistence must round-trip through `parse_operator_addr` on
    // next cold-boot, so we serialize in that form.
    let peer_str_for_identity = peer.to_operator_str();
    let peer_addrs = vec![peer];

    // Delegate to the shared boot-time joiner primitive.  Sidecar
    // semantics = single zone + single mount + parent bootstrap under
    // the run_join contract (parent_zone user-configurable).  The
    // daemon federation-branch will call the same primitive with the
    // multi-zone federation map in a follow-up commit.
    // The offline `join <peer>:/<zone> <local-path>` CLI mounts a remote zone
    // at an operator-chosen path, which means the WHOLE zone.
    let mut mounts = std::collections::BTreeMap::new();
    mounts.insert(
        local_path.to_string(),
        nexus_raft::zone_manager::MountDecl::whole_zone(remote_zone_id),
    );
    join_zones_for_boot(
        zm.clone(),
        node_id,
        self_address.clone(),
        peer_addrs.clone(),
        parent_zone.to_string(),
        common.data_dir.clone(),
        vec![remote_zone_id.to_string()],
        JoinMounts::Resolved(mounts),
        vec![as_learner],
    )
    .await?;

    // Persist the leader address in identity so subsequent daemon
    // restarts (with `--peers` unset — the routine `restart` container
    // mode) still have a transport-layer seed to contact this peer.
    // Without this, every join sidecar would leave identity empty and
    // the daemon's `open_zone_manager` would lose the peer address as
    // soon as the entrypoint script unsets `NEXUS_PEERS` on restart.
    // Merge, not overwrite — identity may already carry other peers
    // from earlier joins.
    let identity_dir = common
        .identity_dir
        .clone()
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    let ident = nexus_raft::identity::load(&identity_dir)
        .map_err(|e| anyhow::anyhow!("identity load: {}", e))?;
    nexus_raft::identity::persist_peers(
        &identity_dir,
        &ident,
        std::slice::from_ref(&peer_str_for_identity),
    )
    .map_err(|e| anyhow::anyhow!("identity persist_peers: {}", e))?;

    let role = if as_learner { "learner" } else { "voter" };
    println!(
        "Joined remote zone '{}' as {} (via {}); mounted at '{}' inside zone '{}'; \
         peer '{}' persisted to identity '{}'",
        remote_zone_id,
        role,
        peer_addr,
        local_path,
        parent_zone,
        peer_str_for_identity,
        identity_dir.display(),
    );
    Ok(())
}

/// Handler for `nexusd-cluster reset` — make a truly-fresh node by clearing
/// BOTH the data-dir and the identity file. The data-dir holds regenerable
/// raft/metastore state; `identity.json` (at the platform path unless
/// overridden) carries the seed addresses + per-zone role intent and SURVIVES
/// a data-dir wipe by design — so `rm -rf <data-dir>` alone leaves a node that
/// auto-rejoins its OLD cluster with stale identity (the phantom-voter deadlock
/// this change set addresses). Destructive → requires `--yes`.
fn run_reset(
    data_dir: &std::path::Path,
    identity_dir: Option<&std::path::Path>,
    yes: bool,
) -> Result<()> {
    let identity_dir = identity_dir
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    let identity_file = identity_dir.join(nexus_raft::identity::IDENTITY_FILE);

    let data_exists = data_dir.exists();
    let identity_exists = identity_file.exists();
    if !data_exists && !identity_exists {
        println!(
            "Nothing to reset — neither {} nor {} exists.",
            data_dir.display(),
            identity_file.display()
        );
        return Ok(());
    }
    if !yes {
        println!("`reset` would REMOVE (re-run with --yes to proceed):");
        if data_exists {
            println!("  data-dir : {}", data_dir.display());
        }
        if identity_exists {
            println!("  identity : {}", identity_file.display());
        }
        println!(
            "\nidentity.json survives a data-dir wipe by design, so clearing it too is what a\n\
             re-found actually needs — otherwise this node auto-rejoins its old cluster stale."
        );
        return Ok(());
    }
    if data_exists {
        std::fs::remove_dir_all(data_dir)
            .with_context(|| format!("removing data-dir {}", data_dir.display()))?;
        println!("removed data-dir : {}", data_dir.display());
    }
    if identity_exists {
        std::fs::remove_file(&identity_file)
            .with_context(|| format!("removing identity {}", identity_file.display()))?;
        println!("removed identity : {}", identity_file.display());
    }
    println!("reset complete — this node is now fresh.");
    Ok(())
}

#[cfg(test)]
mod reset_tests {
    use super::run_reset;
    use std::fs;

    #[test]
    fn dry_run_keeps_files_then_yes_removes_both() {
        // Unique scratch dir; ALWAYS pass an explicit identity_dir so the test
        // never touches the real platform identity.json.
        let salt = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("nexus-reset-test-{}-{salt}", std::process::id()));
        let data_dir = base.join("data");
        let identity_dir = base.join("identity");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&identity_dir).unwrap();
        let identity_file = identity_dir.join("identity.json");
        fs::write(&identity_file, b"{}").unwrap();

        // Dry-run (no --yes): nothing removed.
        run_reset(&data_dir, Some(&identity_dir), false).unwrap();
        assert!(data_dir.exists(), "dry-run must NOT remove the data-dir");
        assert!(
            identity_file.exists(),
            "dry-run must NOT remove identity.json"
        );

        // --yes: both gone (a truly-fresh node).
        run_reset(&data_dir, Some(&identity_dir), true).unwrap();
        assert!(!data_dir.exists(), "--yes removes the data-dir");
        assert!(!identity_file.exists(), "--yes removes identity.json");

        // Best-effort temp cleanup at the end of a test that has already
        // asserted everything it cares about; a leftover temp dir is not a
        // test failure.
        drop(fs::remove_dir_all(&base));
    }
}

/// Install the global tracing subscriber with a non-blocking stdout
/// writer. The returned [`WorkerGuard`] MUST be held for the lifetime of
/// the process — dropping it flushes buffered lines and stops the writer
/// thread, so logs emitted after the drop are lost.
///
/// The non-blocking writer hands every log line to a dedicated thread
/// instead of writing stdout inline. Under a slow or stalled stdout sink
/// the default `fmt()` writer blocks the calling tokio worker in a
/// `write()` syscall; at high log frequency that can stall enough workers
/// to starve the gRPC server's accept/handshake path. Decoupling the I/O
/// keeps the runtime responsive regardless of log volume.
/// Operational-verbosity base for the tracing filter applied when
/// `RUST_LOG` is unset. This carries only the daemon's own routine
/// chatter levels — it deliberately says nothing about *criticality*.
///
/// Privacy/audit-critical targets (which the default filter would
/// otherwise drop to ERROR and silently swallow) are declared once in
/// [`contracts::constants::PRIVACY_CRITICAL_LOG_TARGETS`] and folded on
/// top by [`default_log_filter`]. Adding another critical target is a
/// one-line change *there*, not here — the composition root never names
/// which target is privacy-critical.
/// What `Ping` reports as the running build.
///
/// The field is named `version` and used to be the literal string
/// `"nexusd-cluster"` — the binary's NAME. A consumer asking "did my upgrade
/// land?" got the same answer before and after, which is worse than no field:
/// it reads as an answer.
///
/// Report the crate version plus the plugin ABI version, because the ABI is
/// the number that actually decides whether a given plugin dylib can be
/// loaded by this daemon at all — a deployment pairing pinned plugins with a
/// pinned daemon needs to read it off the wire, not infer it from a filename.
fn daemon_version_string() -> &'static str {
    // `NEXUSD_BUILD_VERSION` is stamped by the release workflow from the tag
    // it is releasing. Without it, `--version` reports the version of the
    // crate that owns the clap derive — which is THIS crate for both the
    // nexus-vfs daemon and the nexus assembly that composes it, so the same
    // number came out of two different binaries and did not move when either
    // was re-tagged. A consumer confirming an upgrade got a false negative.
    //
    // Stamp the VERSION, not the ref name. Whatever lands here is what clap
    // prints *after* the binary name it prefixes on its own, so a tag that
    // carries the binary's name prints it twice — the nexus assembly, whose
    // tags are `nexusd-cluster-v*`, shipped
    // `nexusd-cluster nexusd-cluster-v0.1.3 (…)` until its workflow stripped
    // the prefix. A releaser whose tag is bare (`v0.7.4`) can pass it through.
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        let build = option_env!("NEXUSD_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        format!(
            "{build} (nexus-cluster {}, plugin-abi {})",
            env!("CARGO_PKG_VERSION"),
            kernel::kernel::PLUGIN_API_VERSION,
        )
    })
}

const DEFAULT_LOG_FILTER_BASE: &str = "nexus_cluster=info,nexusd_cluster=info,nexus_raft=info";

/// The effective default filter: [`DEFAULT_LOG_FILTER_BASE`] with every
/// privacy-critical target directive folded on top. Built at startup
/// assembly time (criticality is compile-time, so perf is irrelevant).
/// The `default_filter_admits_transport_observer_warn` test guards that
/// the transport-observer's relay WARN survives the result.
fn default_log_filter() -> String {
    let mut filter = String::from(DEFAULT_LOG_FILTER_BASE);
    for critical in contracts::constants::PRIVACY_CRITICAL_LOG_TARGETS {
        filter.push(',');
        filter.push_str(&critical.directive());
    }
    filter
}

/// Install the log subscriber.
///
/// `logs_to_stderr` for subcommands, whose **stdout is data**: `auth mint`
/// prints a credential and `auth list` prints records, and both are meant to
/// be captured (`KEY=$(nexusd-collaboration auth mint …)`). A log line landing
/// on that stream corrupts the value silently — the caller ends up with a key
/// that has a WARN glued to the front of it.
///
/// The daemon keeps stdout, which is where systemd and Docker look for it.
fn install_tracing(logs_to_stderr: bool) -> tracing_appender::non_blocking::WorkerGuard {
    let sink: Box<dyn std::io::Write + Send> = if logs_to_stderr {
        Box::new(std::io::stderr())
    } else {
        Box::new(std::io::stdout())
    };
    let (non_blocking, guard) = tracing_appender::non_blocking(sink);
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_log_filter())),
        )
        .with_writer(non_blocking)
        .init();
    guard
}

/// Filesystem path the daemon (and `bootstrap_or_join_zone`) uses to
/// detect whether `<zone_id>` has persisted raft state in `data_dir`.
/// Mirrors the `data_dir_has_root` check in `run_daemon` so the join
/// sidecar's "should I bootstrap this parent zone?" decision aligns
/// with the daemon's later "should I resume from disk?" check.
fn parent_zone_storage_path(data_dir: &std::path::Path, zone_id: &str) -> PathBuf {
    data_dir.join(zone_id).join("raft")
}

fn resolve_hostname(cli: Option<&str>) -> String {
    if let Some(h) = cli {
        return h.to_string();
    }
    gethostname::gethostname().to_string_lossy().into_owned()
}

/// Resolve the address this node advertises to peers as its raft
/// endpoint.  Decouples advertise identity from the display-only
/// `hostname` so cross-machine federation over overlay networks
/// (Tailscale / VPN) can pin the overlay IP independently.
///
/// Precedence:
///   1. `advertise_cli` — explicit `--advertise-addr` / NEXUS_ADVERTISE_ADDR.
///      Empty string treated as unset (operator templating slip-through).
///   2. Fallback `<hostname>:<bind_port>` — matches pre-PR behaviour.
///      Single-node tests work unchanged; cross-machine setups MUST
///      pin advertise_cli to the overlay IP.
///
/// When the resolved address is one a remote peer cannot dial (`0.0.0.0:*`,
/// loopback, bare hostname, or missing `:port`) **and** a peer is on another
/// machine, boot is refused — see [`validate_self_address`]. The Mac↔Win duet
/// wedge (`duetrt826` recorded a voter at `localhost:12022`, lost quorum hours
/// later with only a buried `not leader`) is exactly what warning-not-failing
/// let through, so a joiner must fail loud at boot instead.
fn resolve_self_address(
    advertise_cli: Option<&str>,
    hostname: &str,
    bind_port: u16,
    has_remote_peer: bool,
    peer_count: usize,
) -> anyhow::Result<String> {
    let resolved = match advertise_cli {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => format!("{hostname}:{bind_port}"),
    };
    validate_self_address(&resolved, has_remote_peer, peer_count)?;
    Ok(resolved)
}

/// A remote peer must be able to DIAL this node's advertised `self_address`.
/// When it demonstrably cannot — loopback / wildcard / bare-hostname / no
/// `:port` while a peer is on another machine — boot is refused with a hard
/// error, **not** a warning: otherwise the joiner forms a zone membership at an
/// unreachable address and the zone silently wedges (loses quorum) hours later
/// with only a buried `not leader`. (Mac↔Win duet post-mortem: `duetrt826`
/// recorded a voter at `localhost:12022`.) Cases that are only *probably* wrong
/// — a dotted FQDN that might resolve — stay a warning.
///
/// Same-machine multi-node tests are unaffected: with every peer on loopback
/// (`has_remote_peer == false`) a loopback advertise is genuinely reachable, so
/// it is allowed.
fn validate_self_address(
    self_address: &str,
    has_remote_peer: bool,
    peer_count: usize,
) -> anyhow::Result<()> {
    match classify_self_address(self_address, has_remote_peer, peer_count) {
        SelfAddrVerdict::Ok => Ok(()),
        SelfAddrVerdict::Warn(why) => {
            tracing::warn!(target: "nexusd_cluster", self_address = %self_address, "{why}");
            Ok(())
        }
        SelfAddrVerdict::Refuse(why) => Err(anyhow::anyhow!(
            "refusing to boot: advertise self_address `{self_address}` {why} Set \
             --advertise-addr to this machine's overlay/network IP (e.g. its \
             Tailscale 100.x address) with an explicit :port.",
        )),
        SelfAddrVerdict::RefuseHostnameUnlessAsserted(why) if hostname_advertise_asserted() => {
            tracing::warn!(
                target: "nexusd_cluster",
                self_address = %self_address,
                "{why} — allowed by NEXUS_ALLOW_HOSTNAME_ADVERTISE=1; it MUST resolve \
                 for EVERY peer (e.g. Docker/k8s service DNS), else the zone silently \
                 wedges at an unreachable address"
            );
            Ok(())
        }
        SelfAddrVerdict::RefuseHostnameUnlessAsserted(why) => Err(anyhow::anyhow!(
            "refusing to boot: advertise self_address `{self_address}` {why} Set \
             --advertise-addr to this machine's overlay/network IP (e.g. its \
             Tailscale 100.x address) with an explicit :port — or, if it DOES resolve \
             for every peer (Docker/k8s private DNS), set NEXUS_ALLOW_HOSTNAME_ADVERTISE=1.",
        )),
    }
}

/// Verdict for an advertised `self_address` given the peer set. Pure + total so
/// the reachability contract is unit-tested without a running daemon.
#[derive(Debug, PartialEq, Eq)]
enum SelfAddrVerdict {
    Ok,
    /// Probably-wrong but not provably unreachable (e.g. a dotted FQDN that may
    /// resolve on the operator's network).
    Warn(&'static str),
    /// Provably undialable by a remote peer — fail loud. Wrong in EVERY
    /// environment (wildcard / loopback-to-remote / no `:port`); can never be
    /// asserted away.
    Refuse(&'static str),
    /// A bare (non-dotted) hostname: refused by default because it does not
    /// resolve across an overlay (Tailscale/VPN) — the common misconfig. But it
    /// DOES resolve in some environments (Docker/k8s service DNS, private LAN),
    /// so the operator can assert "this resolves for every peer" via
    /// `NEXUS_ALLOW_HOSTNAME_ADVERTISE=1`, downgrading it to a warning.
    RefuseHostnameUnlessAsserted(&'static str),
}

/// Whether the operator asserted (via `NEXUS_ALLOW_HOSTNAME_ADVERTISE=1`) that a
/// bare-hostname advertise DOES resolve for every peer — the sanctioned escape
/// for Docker/k8s/private-DNS clusters. Read here at the boot-policy boundary so
/// [`classify_self_address`] stays pure + unit-testable.
fn hostname_advertise_asserted() -> bool {
    matches!(
        std::env::var("NEXUS_ALLOW_HOSTNAME_ADVERTISE").as_deref(),
        Ok("1") | Ok("true")
    )
}

fn classify_self_address(
    self_address: &str,
    has_remote_peer: bool,
    peer_count: usize,
) -> SelfAddrVerdict {
    let host = match self_address.rsplit_once(':') {
        Some((h, _port)) => h,
        // No `:port` — nobody can dial it once peers exist.
        None => {
            return if peer_count > 0 {
                SelfAddrVerdict::Refuse("has no :port — peers cannot dial it.")
            } else {
                SelfAddrVerdict::Ok
            };
        }
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    // Wildcard is a BIND address, never a dialable advertise — wrong for ANY peer.
    if host == "0.0.0.0" || host == "::" || host.is_empty() {
        return if peer_count > 0 {
            SelfAddrVerdict::Refuse("binds a wildcard address peers cannot dial.")
        } else {
            SelfAddrVerdict::Ok
        };
    }
    // Loopback is reachable only from the same machine — fatal iff a peer is remote.
    if host_is_loopback(host) {
        return if has_remote_peer {
            SelfAddrVerdict::Refuse("is a loopback address a peer on another machine cannot reach.")
        } else {
            SelfAddrVerdict::Ok
        };
    }
    // Classify the remaining host shape.
    let looks_like_ipv4 = host.split('.').count() == 4
        && host
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    let dotted_or_ip = host.contains('.') || host.contains(':') || looks_like_ipv4;
    // Bare (non-dotted) OS hostname — does not resolve across an overlay by
    // default, but MAY resolve via Docker/k8s/private DNS, so it is refused
    // unless the operator asserts it (see `hostname_advertise_asserted`).
    if !dotted_or_ip && has_remote_peer {
        return SelfAddrVerdict::RefuseHostnameUnlessAsserted(
            "is a bare hostname that does not resolve across an overlay (Tailscale/VPN).",
        );
    }
    // A dotted FQDN (not an IP) with a remote peer *might* resolve — warn only.
    if host.contains('.') && !looks_like_ipv4 && has_remote_peer {
        return SelfAddrVerdict::Warn(
            "advertise self_address is a hostname; if peers reach this node via an \
             overlay (Tailscale/VPN), set --advertise-addr to the overlay IP — \
             hostnames rarely resolve across overlays",
        );
    }
    SelfAddrVerdict::Ok
}

/// True for the literal `localhost` or any IP whose address is loopback.
/// `auth_posture::is_loopback_bind` only recognises numeric IPs; the federation
/// contract must also catch `localhost` (the Mac wedge advertised exactly
/// `localhost:12022`).
fn host_is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Host portion of a peer address, accepting BOTH the raft
/// `<node_id>@host:port` form (what `NodeAddress::to_raft_peer_str` emits) and a
/// plain `host:port` (IPv6-bracket aware). Skipping the `@`-strip is what made
/// the first cut read same-machine `<id>@127.0.0.1` peers as "remote" and wrongly
/// refuse a loopback advertise — breaking every same-machine federation test.
fn peer_host(addr: &str) -> Option<&str> {
    let hostport = addr.rsplit_once('@').map(|(_, a)| a).unwrap_or(addr);
    hostport
        .rsplit_once(':')
        .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
}

#[cfg(test)]
mod self_address_tests {
    use super::{classify_self_address, host_is_loopback, peer_host, SelfAddrVerdict};

    #[test]
    fn loopback_advertise_with_remote_peer_refuses() {
        // THE Mac↔Win wedge: `localhost:12022` advertised into a cross-machine zone.
        assert!(matches!(
            classify_self_address("localhost:12022", /* has_remote_peer */ true, 1),
            SelfAddrVerdict::Refuse(_)
        ));
        assert!(matches!(
            classify_self_address("127.0.0.1:2126", true, 1),
            SelfAddrVerdict::Refuse(_)
        ));
        assert!(matches!(
            classify_self_address("[::1]:2126", true, 1),
            SelfAddrVerdict::Refuse(_)
        ));
    }

    #[test]
    fn loopback_advertise_same_machine_is_allowed() {
        // All peers on loopback (same-machine multi-node test) → reachable, OK.
        assert_eq!(
            classify_self_address("127.0.0.1:2126", false, 2),
            SelfAddrVerdict::Ok
        );
        // Single node / founder (no peers) → OK regardless.
        assert_eq!(
            classify_self_address("127.0.0.1:2126", false, 0),
            SelfAddrVerdict::Ok
        );
    }

    #[test]
    fn wildcard_and_missing_port_refuse_once_peers_exist() {
        assert!(matches!(
            classify_self_address("0.0.0.0:2126", false, 1),
            SelfAddrVerdict::Refuse(_)
        ));
        assert!(matches!(
            classify_self_address("[::]:2126", true, 1),
            SelfAddrVerdict::Refuse(_)
        ));
        assert!(matches!(
            classify_self_address("host-no-port", false, 1),
            SelfAddrVerdict::Refuse(_)
        ));
        // No peers → wildcard / no-port are harmless single-node binds.
        assert_eq!(
            classify_self_address("0.0.0.0:2126", false, 0),
            SelfAddrVerdict::Ok
        );
    }

    #[test]
    fn bare_hostname_is_refusable_but_assertable_with_a_remote_peer() {
        // A bare hostname is refused by default (won't resolve over an overlay),
        // but is the assertable variant — the operator can opt in for Docker/k8s.
        assert!(matches!(
            classify_self_address("DESKTOP-K2PHFNR:2126", true, 1),
            SelfAddrVerdict::RefuseHostnameUnlessAsserted(_)
        ));
        // Same-machine: the OS hostname resolves locally, allow.
        assert_eq!(
            classify_self_address("DESKTOP-K2PHFNR:2126", false, 1),
            SelfAddrVerdict::Ok
        );
    }

    #[test]
    fn bare_hostname_opt_out_allows_boot_only_when_asserted() {
        use super::{hostname_advertise_asserted, validate_self_address};
        // Self-contained env toggle (no other test touches this var).
        std::env::remove_var("NEXUS_ALLOW_HOSTNAME_ADVERTISE");
        assert!(!hostname_advertise_asserted());
        // Default: a bare hostname with a remote peer refuses boot (fail-loud kept).
        assert!(validate_self_address("founder:2126", true, 1).is_err());

        std::env::set_var("NEXUS_ALLOW_HOSTNAME_ADVERTISE", "1");
        assert!(hostname_advertise_asserted());
        // Asserted: same address now boots (Docker/k8s DNS resolves it).
        assert!(validate_self_address("founder:2126", true, 1).is_ok());
        // But the opt-out NEVER rescues a genuinely-undialable address.
        assert!(validate_self_address("0.0.0.0:2126", true, 1).is_err());
        assert!(validate_self_address("127.0.0.1:2126", true, 1).is_err());

        std::env::remove_var("NEXUS_ALLOW_HOSTNAME_ADVERTISE");
    }

    #[test]
    fn routable_ip_is_ok_and_fqdn_only_warns() {
        assert_eq!(
            classify_self_address("100.64.0.21:2126", true, 1),
            SelfAddrVerdict::Ok
        );
        assert!(matches!(
            classify_self_address("node.example.com:2126", true, 1),
            SelfAddrVerdict::Warn(_)
        ));
    }

    #[test]
    fn host_is_loopback_covers_localhost_and_ip_literals() {
        assert!(host_is_loopback("localhost"));
        assert!(host_is_loopback("127.0.0.1"));
        assert!(host_is_loopback("127.1.2.3"));
        assert!(host_is_loopback("::1"));
        assert!(!host_is_loopback("100.64.0.21"));
        assert!(!host_is_loopback("example.com"));
    }

    #[test]
    fn peer_host_extracts_host_from_both_forms() {
        // Plain operator form.
        assert_eq!(peer_host("100.64.0.27:2126"), Some("100.64.0.27"));
        assert_eq!(peer_host("[::1]:2126"), Some("::1"));
        assert_eq!(peer_host("no-port"), None);
        // Raft `<node_id>@host:port` form — the one `to_raft_peer_str` emits.
        assert_eq!(peer_host("12345@127.0.0.1:2126"), Some("127.0.0.1"));
        assert_eq!(peer_host("9988@[::1]:2126"), Some("::1"));
        assert_eq!(peer_host("42@100.64.0.21:2126"), Some("100.64.0.21"));
    }

    #[test]
    fn same_machine_raft_peer_strings_are_not_remote() {
        // Regression for the CI break: real raft peer strings carry a
        // `<node_id>@` prefix, and the same-machine federation tests dial
        // `<id>@127.0.0.1:<port>`. `has_remote_peer` must read that as LOCAL,
        // else a loopback advertise is wrongly refused and every same-machine
        // federation test fails to boot.
        let peers = ["9988@127.0.0.1:2126", "7766@127.0.0.1:2200"];
        let has_remote_peer = peers
            .iter()
            .any(|s| peer_host(s).map(|h| !host_is_loopback(h)).unwrap_or(false));
        assert!(
            !has_remote_peer,
            "same-machine loopback peers must not be 'remote'"
        );
        // And the loopback advertise they pair with is then allowed.
        assert_eq!(
            classify_self_address("127.0.0.1:2126", has_remote_peer, peers.len()),
            SelfAddrVerdict::Ok
        );
    }
}

/// Metastore mode resolved from the environment (#4343).
#[derive(Debug, PartialEq, Eq)]
enum MetastoreMode {
    /// Open a durable redb at this path (the production default).
    Durable(PathBuf),
    /// Keep the kernel's boot tempfile metastore — the namespace dies
    /// with the process. Debug-only escape hatch, must be requested
    /// with the explicit literal `ephemeral`.
    Ephemeral,
}

/// Resolve the durable metastore mode for this node (#4343).
///
/// `override_path` is the `--metastore-path` flag (env:
/// `NEXUS_KERNEL_METASTORE_PATH` — see the arg docs for why it is NOT
/// `NEXUS_METASTORE_PATH`).
///
/// Precedence:
///   * unset → `<data_dir>/metastore.redb` (durable default).
///   * the literal `ephemeral` → tempfile metastore (explicit opt-out).
///   * any other non-empty value → that file path. Relative paths are
///     resolved against `data_dir`, NOT the process cwd — a cwd-relative
///     store would silently re-anchor when a wrapper or restart changes
///     the working directory, which presents as namespace loss.
///   * set but EMPTY → hard error. An empty value usually means broken
///     templating or an unset secret, and silently degrading to the
///     ephemeral store would reintroduce the exact restart data-loss
///     this wiring exists to prevent. Fail closed.
///   * non-UTF-8 values pass through here and fail closed at the
///     explicit UTF-8 check in `wire_durable_metastore`.
fn resolve_metastore_path(
    override_path: Option<&std::path::Path>,
    data_dir: &std::path::Path,
) -> Result<MetastoreMode, String> {
    let Some(p) = override_path else {
        return Ok(MetastoreMode::Durable(data_dir.join("metastore.redb")));
    };
    let anchor = |pb: PathBuf| {
        if pb.is_absolute() {
            pb
        } else {
            data_dir.join(pb)
        }
    };
    match p.to_str().map(str::trim) {
        Some("") => Err(
            "metastore path (--metastore-path / NEXUS_KERNEL_METASTORE_PATH) is set \
             but empty — refusing to guess. Set a file path, or the literal \
             'ephemeral' to explicitly opt into a non-durable metastore (the \
             namespace will NOT survive restarts)."
                .to_string(),
        ),
        Some("ephemeral") => Ok(MetastoreMode::Ephemeral),
        Some(v) => Ok(MetastoreMode::Durable(anchor(PathBuf::from(v)))),
        // Non-UTF-8: anchor as-is; wire_durable_metastore rejects it.
        None => Ok(MetastoreMode::Durable(anchor(p.to_path_buf()))),
    }
}

/// Wire the kernel's durable metastore from the flag/env + data dir
/// (#4343).
///
/// This is the real production wiring `run_daemon` uses — kept as a
/// standalone function so tests can drive the exact same path
/// (resolution, parent-dir creation, `set_metastore_path`) against a
/// temp data dir. Returns the durable path, or `None` in (explicitly
/// requested) ephemeral mode.
fn wire_durable_metastore(
    kernel: &Kernel,
    override_path: Option<&std::path::Path>,
    data_dir: &std::path::Path,
) -> Result<Option<PathBuf>> {
    match resolve_metastore_path(override_path, data_dir).map_err(|e| anyhow::anyhow!(e))? {
        MetastoreMode::Durable(ms_path) => {
            if let Some(parent) = ms_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create metastore dir {}", parent.display()))?;
            }
            let ms_str = ms_path.to_str().context("metastore path must be UTF-8")?;
            kernel.set_metastore_path(ms_str).map_err(|e| {
                anyhow::anyhow!("open durable metastore at {}: {:?}", ms_path.display(), e)
            })?;
            tracing::info!(path = %ms_path.display(), "durable metastore opened (namespace survives restarts)");
            Ok(Some(ms_path))
        }
        MetastoreMode::Ephemeral => {
            tracing::warn!(
                "NEXUS_KERNEL_METASTORE_PATH=ephemeral — tempfile metastore; \
                 the namespace will NOT survive a restart"
            );
            Ok(None)
        }
    }
}

#[cfg(unix)]
async fn wait_for_shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("Received Ctrl+C"),
        _ = sigterm.recv() => tracing::info!("Received SIGTERM"),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown() {
    // An Err here means the Ctrl+C handler could not be installed — and this
    // future is what holds the daemon open, so returning would shut a healthy
    // node down for no reason anyone could see. Say why it is going down.
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %e, "Ctrl+C handler failed; shutting down");
        return;
    }
    tracing::info!("Received Ctrl+C");
}

// -- `auth` subcommand: the useradd / passwd side ---------------------
//
// Offline by design. A credential is not a network resource, and minting one
// over the wire would need an admin credential to authorise it -- the
// bootstrap problem no system solves that way. `useradd` writes a file; this
// proposes a raft command against a stopped daemon's data directory.

/// Open this transport's credential plane against a stopped daemon's data dir:
/// the key store in its home zone ([`control_home`]) and the secret that keys
/// it ([`effective_api_key_secret`]) — the same pair the daemon's start binds.
///
/// On a fresh data directory the home zone has yet to be founded, so this
/// founds it the way boot would.
// Synchronous by design: it builds a `ZoneManager` (which owns a nested tokio
// runtime), so it must run on the blocking pool, never on an async worker of
// the outer `#[tokio::main]` — see `run_auth`. Callers reach it through
// `run_auth_blocking`, itself inside `spawn_blocking`.
fn open_auth_store(
    common: &CommonArgs,
) -> Result<(
    std::sync::Arc<ZoneManager>,
    std::sync::Arc<dyn kernel::hal::auth_key_store::AuthKeyStore>,
    String,
)> {
    // The secret comes from the function the daemon's start resolves it with
    // (`effective_api_key_secret`), for the same transport: under TLS the
    // persisted `tls/api-key-secret` (written by a founder's first start, or by
    // enrollment), with `NEXUS_API_KEY_SECRET` standing in on a home that has
    // yet to start; under `--no-tls` `NEXUS_API_KEY_SECRET`. A key is looked up
    // by its HMAC under this secret, so the command and the daemon agree on it
    // by construction.
    let secret = effective_api_key_secret(common).ok_or_else(|| {
        if common.no_tls {
            anyhow::anyhow!(
                "no API-key secret for this --no-tls home: set NEXUS_API_KEY_SECRET to the \
                 value its daemon starts with. A --no-tls start takes its secret from that \
                 variable alone, and a key is looked up by its HMAC under it"
            )
        } else {
            anyhow::anyhow!(
                "no cluster API-key secret found: set NEXUS_API_KEY_SECRET, or start this \
                 node's daemon once (a founder's first start writes tls/api-key-secret). A \
                 key is looked up by its HMAC under that secret, so a mismatch mints a key \
                 the daemon will never recognise"
            )
        }
    })?;

    // Which zone holds the credential store follows the transport, exactly as
    // the daemon binds it (B2, `control_home`):
    //   * TLS → the replicated CONTROL zone, founder-founded sole-voter. An
    //     offline mint here is the FOUNDER cold-start / DR path — safe because
    //     the founder is the zone's only voter (no concurrent voter to diverge
    //     against).
    //   * `--no-tls` → per-node `root` (no cluster, nothing to replicate).
    // We open ONLY that one zone: loading the federated shares would spin each up
    // as a lone node and mutate its term/vote so the real daemon resumes DIVERGED
    // (the #24 hazard). See `ZoneLoadPolicy`.
    //
    // Refuse offline auth on an ENROLLED JOINER — precisely `node.pem` present
    // (a cluster-issued cert) AND `ca-key.pem` absent (not the CA holder). Such a
    // node founding a control zone offline would split-brain the cluster's auth
    // state, so it must forward to the live daemon instead. This is the SAME
    // signal the `run_auth` intercept uses. A CA holder (`ca-key.pem` present)
    // AND a fresh founder-to-be dir (neither file — `open_local_node`
    // bootstraps its CA below) are BOTH allowed: the latter is a founder's
    // legitimate cold-start (`auth mint` before the first daemon boot).
    if !common.no_tls {
        let tls_dir = common.data_dir.join("tls");
        let enrolled_joiner =
            tls_dir.join("node.pem").exists() && !tls_dir.join("ca-key.pem").exists();
        if enrolled_joiner {
            return Err(anyhow::anyhow!(
                "this node is an enrolled joiner (holds a node cert but not the cluster CA \
                 key); offline `auth` cannot write cluster auth state here. Run the mint \
                 against the live daemon (start it — the write forwards to the founder over \
                 consensus), or run it on the founder."
            ));
        }
    }
    let auth_zone = control_home(common.no_tls);

    let ZoneManagerBundle { zm, .. } = open_zone_manager(
        common,
        open_local_node(common)?,
        None,
        ZoneLoadPolicy::Only(vec![auth_zone.to_string()]),
        // Solo zone, one command, no peer that needs to reach us — see
        // `ListenerBind`. Taking the daemon's port here made `auth mint` fail on
        // any machine already running a node.
        ListenerBind::Private,
    )?;
    // Found-on-demand as a SOLO voter: correct for both `root` (per-node, always
    // solo) and the founder's control zone (founder = sole voter). Idempotent
    // with a later daemon boot, which resumes the on-disk zone rather than
    // re-founding it.
    if zm.get_zone(auth_zone).is_none() {
        zm.create_zone(auth_zone)
            .map_err(|e| zone_manager_error(common, format!("open {auth_zone} zone"), e))?;
    }
    let cred_zone = zm
        .get_zone(auth_zone)
        .ok_or_else(|| anyhow::anyhow!("{auth_zone} zone did not open"))?;

    // Writes go through consensus, so this node has to be able to commit. The
    // zone is SOLO here (root per-node, or the founder's sole-voter control
    // zone), so leadership is immediate -- but wait for it rather than race the
    // campaign and fail with a confusing `not leader`.
    if !cred_zone.wait_for_leader(std::time::Duration::from_secs(10)) {
        return Err(anyhow::anyhow!(
            "{auth_zone} zone has no leader after 10s -- cannot commit a credential"
        ));
    }

    let store = nexus_raft::auth_key_store::RaftAuthKeyStore::new_arc(
        cred_zone.consensus_node(),
        cred_zone.runtime_handle(),
    );
    Ok((zm, store, secret))
}

/// Parse `--zone sharedzone:rw` into the `(zone_id, perms)` pair the
/// permission gate reads. A bare `--zone eng` grants read-write.
fn parse_zone_grant(spec: &str) -> Result<(String, String)> {
    match spec.split_once(':') {
        Some((zone, perms)) if !zone.is_empty() && !perms.is_empty() => {
            Ok((zone.to_string(), perms.to_string()))
        }
        Some(_) => Err(anyhow::anyhow!(
            "--zone {spec}: expected ZONE:PERMS (e.g. sharedzone:rw)"
        )),
        None if !spec.is_empty() => Ok((spec.to_string(), "rw".to_string())),
        None => Err(anyhow::anyhow!("--zone: empty grant")),
    }
}

/// Write an agent's signed bundle under `<data_dir>/agents/<subject_id>/` and return
/// the directory. The one on-disk layout the local mint (`run_auth_action`) and the
/// remote mint (`mint_agent_via_founder`) share — extracted so the two paths cannot
/// drift.
///
/// The bundle is a CREDENTIAL, not three files plus folklore: alongside the PEMs it
/// carries the manifest naming them and the TLS server name to verify, so a client
/// points at this directory and needs nothing else — no layout knowledge, no
/// `nexus-node` literal of its own, and no second credential, since a verified agent
/// cert authenticates on its own. See
/// [`nexus_raft::transport::AgentCredential`], which defines that format for the
/// clients that read it as well as for this writer.
fn write_agent_bundle(
    data_dir: &std::path::Path,
    subject_id: &str,
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
) -> Result<std::path::PathBuf> {
    let out_dir = data_dir.join("agents").join(subject_id);
    std::fs::create_dir_all(&out_dir).with_context(|| format!("create {}", out_dir.display()))?;
    std::fs::write(out_dir.join("agent.pem"), cert_pem)
        .with_context(|| format!("write {}/agent.pem", out_dir.display()))?;
    lib::transport_primitives::write_secret(&out_dir.join("agent-key.pem"), key_pem)
        .with_context(|| format!("write {}/agent-key.pem", out_dir.display()))?;
    std::fs::write(out_dir.join("ca.pem"), ca_pem)
        .with_context(|| format!("write {}/ca.pem", out_dir.display()))?;
    nexus_raft::transport::AgentCredential::for_bundle(subject_id)
        .write_to(&out_dir)
        .with_context(|| format!("write credential manifest in {}", out_dir.display()))?;
    Ok(out_dir)
}

/// Founder-side [`nexus_raft::ca_issuer::CaIssuer`]: signs agent identity
/// certs with the cluster CA and records them in the replicated auth store,
/// serving a remote `MintAgent` call from another node, and re-issues Node
/// certificates for `RenewNodeCertificate`. Installed ONLY on the CA holder
/// (see the founder-install block in `run_daemon`).
///
/// This is the SAME two reusable units the local CLI agent-mint path calls
/// (`generate_agent_cert` + `mint_agent_authz`), so the remote and local paths
/// stay byte-identical by construction — they differ only in WHERE the CA key
/// is read and the bundle is written. The caller is gated to a cluster NODE:
/// Recheck the client leaf against the current LOCAL cluster CA and its Node
/// role; the listener may also admit foreign CA leaves for VFS. An agent can never
/// be leveraged into minting further agents (privilege confinement).
#[derive(Clone)]
struct FounderCaIssuer {
    store: Arc<dyn kernel::hal::auth_key_store::AuthKeyStore>,
    tls_dir: PathBuf,
    /// Where the CA-plane revocation list lives. `tls_dir`'s parent in
    /// practice, carried explicitly rather than derived so the one place that
    /// knows the layout stays `revoked_serials_path`.
    data_dir: PathBuf,
    /// The session-mint allow-list, bound after the control zone comes up.
    ///
    /// Late-bound because the CA key — which is what decides whether this node
    /// mints at all — is known at boot, while the control-zone consensus the
    /// list is replicated through is not ready until later. Same late-binding
    /// idiom as the CA issuer slot this struct is installed into.
    ///
    /// Unbound means session minting is CLOSED, not open: a gate that cannot
    /// read its policy denies.
    session_allow: nexus_raft::session_mint_allow_store::SessionMintAllowSlot,
    /// One boot binding to the original control-zone consensus.
    replica_store: replica_rpc::StoreSlot,
    /// The live verifier also used by handshake admission and VFS attribution.
    peer_verifier: transport::grpc::ForeignCaVerifierSlot,
}

enum OwnerCredentialKind {
    Session,
    UserRuntime,
}

impl FounderCaIssuer {
    fn session_minter_caller(
        &self,
        caller_cert_der: Option<Vec<u8>>,
    ) -> std::result::Result<String, String> {
        let der = caller_cert_der.ok_or("session signing requires an mTLS client certificate")?;
        let verifier = self
            .peer_verifier
            .get()
            .ok_or("session signer peer verifier is unavailable")?;
        let anchors = verifier.foreign_anchors();
        let peer = transport::peer_identity::classify_current_peer_cert(
            &der,
            verifier.cluster_ca_der(),
            &anchors,
        )
        .ok_or("session signing requires a current trusted peer certificate")?;
        let revoked = nexus_raft::transport::read_revoked_serials_checked(
            &nexus_raft::transport::revoked_serials_path(&self.data_dir),
        )?;
        if revoked.contains(&peer.serial) {
            return Err("session signing refused for a revoked caller".into());
        }
        gate_allowlisted_session_minter(&peer, &self.session_allow)
    }

    fn mint_owner_credential(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        owner_id: &str,
        validity_secs: u64,
        kind: OwnerCredentialKind,
    ) -> std::result::Result<nexus_raft::ca_issuer::AgentBundle, String> {
        let caller = self.session_minter_caller(caller_cert_der)?;
        let subject_id = nexus_raft::transport::session_agent_name(&uuid_v4());
        let ca_pem = std::fs::read(self.tls_dir.join("ca.pem"))
            .map_err(|e| format!("read cluster CA: {e}"))?;
        let ca_key_pem = std::fs::read(self.tls_dir.join("ca-key.pem"))
            .map_err(|e| format!("read cluster CA key: {e}"))?;
        let signer = match kind {
            OwnerCredentialKind::Session => nexus_raft::transport::generate_session_agent_cert,
            OwnerCredentialKind::UserRuntime => nexus_raft::transport::generate_user_runtime_cert,
        };
        let (cert_pem, key_pem) =
            signer(&subject_id, owner_id, validity_secs, &ca_pem, &ca_key_pem)?;
        tracing::info!(caller = %caller, owner = %owner_id, subject = %subject_id, validity_secs, "minted owner credential");
        // Owner and lifetime are signed facts; issuing a credential creates no record.
        Ok(nexus_raft::ca_issuer::AgentBundle {
            cert_pem,
            key_pem,
            ca_pem,
            subject_id,
        })
    }
}

#[tonic::async_trait]
impl nexus_raft::ca_issuer::CaIssuer for FounderCaIssuer {
    async fn replica_control_v1(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        request: nexus_raft::transport::proto::ReplicaControlRequest,
    ) -> nexus_raft::transport::proto::ReplicaControlResponse {
        replica_control_rpc::respond(self.clone(), caller_cert_der, request).await
    }

    async fn replica_csr_v1(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        request: nexus_raft::transport::proto::ReplicaCsrRequest,
        query_only: bool,
    ) -> nexus_raft::transport::proto::ReplicaCsrResponse {
        replica_rpc::respond(self.clone(), caller_cert_der, request, query_only).await
    }

    #[cfg(feature = "experimental-managed-agent-csr")]
    fn csr_capabilities(&self) -> nexus_raft::transport::proto::AgentCsrCapabilitiesResponse {
        managed_csr::capabilities(self)
    }

    #[cfg(feature = "experimental-managed-agent-csr")]
    async fn agent_csr_v1(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        request: nexus_raft::transport::proto::AgentCsrRequest,
        query_only: bool,
    ) -> nexus_raft::transport::proto::AgentCsrResponse {
        let issuer = self.clone();
        match tokio::task::spawn_blocking(move || {
            managed_csr::execute(&issuer, caller_cert_der, request, query_only)
        })
        .await
        {
            Ok(response) => response,
            Err(_) => managed_csr::failure(
                nexus_raft::transport::proto::AgentCsrState::Unknown,
                "Agent CSR issuer worker did not return",
            ),
        }
    }

    async fn mint(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        subject_id: &str,
        display_name: &str,
        allow_existing: bool,
    ) -> std::result::Result<nexus_raft::ca_issuer::AgentBundle, String> {
        // Gate: node-only. An agent cert carries no authorization, so a valid
        // agent cert must never be leverageable into minting more agents.
        gate_node_caller(caller_cert_der, &self.peer_verifier, "MintAgent")?;

        let ca_pem = std::fs::read(self.tls_dir.join("ca.pem"))
            .map_err(|e| format!("read {}/ca.pem: {e}", self.tls_dir.display()))?;
        let ca_key_pem = std::fs::read(self.tls_dir.join("ca-key.pem"))
            .map_err(|e| format!("read {}/ca-key.pem: {e}", self.tls_dir.display()))?;
        let (cert_pem, key_pem) =
            nexus_raft::transport::generate_agent_cert(subject_id, &ca_pem, &ca_key_pem)
                .map_err(|e| format!("generate agent cert: {e}"))?;

        // The record is uniqueness + audit only for agents (the cert itself
        // governs authentication and its own lifetime), so the remote path
        // carries no expiry — matching the local mint, whose `--expires-in-days`
        // sets only this audit field and never the cert validity.
        let record = auth::AuthKeyRecord {
            key_id: uuid_v4(),
            name: display_name.to_string(),
            subject_type: auth::SubjectType::Agent,
            subject_id: subject_id.to_string(),
            is_admin: false,
            revoked: false,
            expires_at_ms: None,
            zone_perms: Vec::new(),
        };
        auth::mint_agent_authz(&self.store, record, allow_existing)
            .map_err(|e| format!("record agent: {e}"))?;

        Ok(nexus_raft::ca_issuer::AgentBundle {
            cert_pem,
            key_pem,
            ca_pem,
            subject_id: subject_id.to_string(),
        })
    }

    async fn mint_session(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        owner_id: &str,
        validity_secs: u64,
    ) -> std::result::Result<nexus_raft::ca_issuer::AgentBundle, String> {
        self.mint_owner_credential(
            caller_cert_der,
            owner_id,
            validity_secs,
            OwnerCredentialKind::Session,
        )
    }

    async fn mint_user_runtime(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        owner_id: &str,
        validity_secs: u64,
    ) -> std::result::Result<nexus_raft::ca_issuer::AgentBundle, String> {
        self.mint_owner_credential(
            caller_cert_der,
            owner_id,
            validity_secs,
            OwnerCredentialKind::UserRuntime,
        )
    }

    async fn renew_session(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        renewal: nexus_raft::ca_issuer::SessionRenewal<'_>,
    ) -> std::result::Result<nexus_raft::ca_issuer::AgentBundle, String> {
        let caller = self.session_minter_caller(caller_cert_der.clone())?;
        let caller_der = caller_cert_der.ok_or("session renewal requires mTLS")?;
        let ca_pem = std::fs::read(self.tls_dir.join("ca.pem"))
            .map_err(|e| format!("read cluster CA: {e}"))?;
        if renewal.cert_pem.len() > 16 * 1024 {
            return Err("session renewal certificate exceeds its size bound".into());
        }
        let serial = nexus_raft::transport::serial_from_cert_pem(renewal.cert_pem)?;
        let ca_key_pem = std::fs::read(self.tls_dir.join("ca-key.pem"))
            .map_err(|e| format!("read cluster CA key: {e}"))?;
        let (cert_pem, key_pem, subject_id) = nexus_raft::transport::with_unrevoked_serial(
            &nexus_raft::transport::revoked_serials_path(&self.data_dir),
            &serial,
            || {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| "session renewal clock precedes epoch")?
                    .as_millis();
                let verified = nexus_raft::transport::verify_session_renewal(
                    &renewal,
                    &caller_der,
                    &ca_pem,
                    u64::try_from(now_ms).map_err(|_| "session renewal clock overflow")?,
                )?;
                let signer = if verified.runtime_server_name.is_some() {
                    nexus_raft::transport::generate_user_runtime_cert
                } else {
                    nexus_raft::transport::generate_session_agent_cert
                };
                let (cert_pem, key_pem) = signer(
                    &verified.subject_id,
                    &verified.owner_id,
                    renewal.validity_secs,
                    &ca_pem,
                    &ca_key_pem,
                )?;
                Ok((cert_pem, key_pem, verified.subject_id))
            },
        )?;
        tracing::info!(caller = %caller, subject = %subject_id, "renewed session credential");
        Ok(nexus_raft::ca_issuer::AgentBundle {
            cert_pem,
            key_pem,
            ca_pem,
            subject_id,
        })
    }

    async fn revoke_cert(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        agent_cert_pem: &[u8],
    ) -> std::result::Result<(), String> {
        const OP: &str = "RevokeAgentCert";

        // Who may revoke: a cluster node, or an allow-listed session minter.
        //
        // The second is what makes a session credential revocable at all — the
        // front door that minted it is the party that knows when the session
        // ended, and it holds only an agent cert. A node caller covers the
        // operator path.
        let caller = match gate_node_caller(caller_cert_der.clone(), &self.peer_verifier, OP) {
            Ok(_) => "node".to_string(),
            Err(node_err) => self
                .session_minter_caller(caller_cert_der)
                .map_err(|agent_err| format!("{node_err}; {agent_err}"))?,
        };

        // The certificate must chain to THIS cluster's CA before anything is
        // recorded. Without this check the CRL is a list anyone can write to:
        // flooding it with unrelated serials costs every legitimate credential
        // the cost of being checked against them.
        let ca_pem = std::fs::read(self.tls_dir.join("ca.pem"))
            .map_err(|e| format!("read {}/ca.pem: {e}", self.tls_dir.display()))?;
        let peer = transport::peer_identity::classify_peer_cert_pem(agent_cert_pem, &ca_pem, &[])
            .map_err(|_| format!("{OP}: certificate does not chain to this cluster's CA"))?;

        // Record the serial WITH the certificate's expiry, so the entry can be
        // dropped once it stops deciding anything. Both come from the verified
        // certificate, never from the request.
        let serial = nexus_raft::transport::serial_from_cert_pem(agent_cert_pem)
            .map_err(|e| format!("{OP}: read serial: {e}"))?;
        let not_after = transport::peer_identity::not_after_unix_from_pem(agent_cert_pem);
        let path = nexus_raft::transport::revoked_serials_path(&self.data_dir);
        nexus_raft::transport::add_revoked_serial_with_expiry(&path, &serial, not_after)
            .map_err(|e| format!("{OP}: record revoked serial: {e}"))?;

        tracing::info!(
            caller = %caller,
            subject = %peer.display_id(),
            not_after,
            "revoked a certificate (recorded in the CA-plane CRL)"
        );
        Ok(())
    }

    async fn renew_node(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        csr_pem: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        const OP: &str = "RenewNodeCertificate";
        // The caller's current leaf is the whole admission and the whole
        // identity: the CSR names nothing the issuer reads.
        let node = gate_node_caller(caller_cert_der, &self.peer_verifier, OP)?;
        let revoked = nexus_raft::transport::read_revoked_serials_checked(
            &nexus_raft::transport::revoked_serials_path(&self.data_dir),
        )?;
        if revoked.contains(&node.serial) {
            return Err(format!("{OP} refused for a revoked Node certificate"));
        }
        let ca_pem = std::fs::read(self.tls_dir.join("ca.pem"))
            .map_err(|e| format!("read {}/ca.pem: {e}", self.tls_dir.display()))?;
        let ca_key_pem = std::fs::read(self.tls_dir.join("ca-key.pem"))
            .map_err(|e| format!("read {}/ca-key.pem: {e}", self.tls_dir.display()))?;
        let cert = nexus_raft::transport::sign_node_csr(
            csr_pem,
            node.node_id,
            &node.zone_id,
            &ca_pem,
            &ca_key_pem,
            &[],
            None,
        )
        .map_err(|e| format!("{OP}: {e}"))?;
        tracing::info!(peer_node_id = node.node_id, "renewed a Node certificate");
        Ok(cert)
    }
}

/// Gate a session mint to an allow-listed AGENT caller, returning its resolved
/// display id for the audit line.
///
/// Fails closed at every step that cannot produce a definite "yes": no client
/// cert, a cert that does not parse, a caller that is not an agent, an unarmed
/// allow-list, an allow-list that cannot be read, or an id that is not on it.
/// Only the last of those is an ordinary refusal; the rest are logged at warn
/// because they mean the gate could not do its job, which an operator needs to
/// see rather than read as a quiet denial.
fn gate_allowlisted_session_minter(
    peer: &transport::auth::PeerIdentity,
    slot: &nexus_raft::session_mint_allow_store::SessionMintAllowSlot,
) -> std::result::Result<String, String> {
    const OP: &str = "MintSessionAgent";
    // An agent identity, not a node: a node holds the CA and mints directly.
    if peer.agent_name.is_none() {
        return Err(format!(
            "{OP} is for agent callers; {} presented a non-agent certificate",
            peer.display_id(),
        ));
    }
    // The id this agent is known by everywhere else — bare for a local agent,
    // org-qualified for a foreign one — so an operator can allow-list the id
    // they read in a log, and allow-listing a local `moss` can never admit
    // another org's `moss`.
    let caller = peer
        .resolved_agent_id()
        .ok_or_else(|| format!("{OP}: caller presented no agent identity"))?;

    let store = slot.read().as_ref().cloned();
    let Some(store) = store else {
        tracing::warn!(
            caller = %caller,
            "{OP} refused: the session-mint allow-list is not armed on this node"
        );
        return Err(format!("{OP} is not available on this node"));
    };
    match store.is_allowed(&caller) {
        Ok(true) => Ok(caller),
        Ok(false) => Err(format!(
            "{OP}: {caller} is not permitted to mint session credentials"
        )),
        Err(e) => {
            // Unreadable policy is not permission. Loud, because a denial that
            // comes from a broken store looks exactly like a correct refusal.
            tracing::warn!(
                caller = %caller,
                error = %e,
                "{OP} refused: the allow-list could not be read"
            );
            Err(format!("{OP}: allow-list unavailable"))
        }
    }
}

/// Daemon-side [`nexus_raft::session_mint_admin::SessionMintAdmin`]: administers
/// the replicated session-mint allow-list for a remote CLI caller.
///
/// Node-gated on every operation, including `list`. Reading the policy is not
/// the same as reading data: it names which identities hold a delegated
/// authority, which is reconnaissance for anyone deciding what to steal.
struct DaemonSessionMintAdmin {
    store: Arc<nexus_raft::session_mint_allow_store::RaftSessionMintAllowStore>,
    peer_verifier: transport::grpc::ForeignCaVerifierSlot,
}

#[tonic::async_trait]
impl nexus_raft::session_mint_admin::SessionMintAdmin for DaemonSessionMintAdmin {
    async fn allow(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        agent_id: &str,
    ) -> std::result::Result<(), String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "AllowSessionMinter")?;
        if agent_id.is_empty() {
            return Err("AllowSessionMinter: agent_id must not be empty".to_string());
        }
        self.store.allow(agent_id).map_err(|e| e.to_string())?;
        tracing::info!(agent_id, "allowed an agent to mint session credentials");
        Ok(())
    }

    async fn deny(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        agent_id: &str,
    ) -> std::result::Result<bool, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "DenySessionMinter")?;
        let was_present = self.store.deny(agent_id).map_err(|e| e.to_string())?;
        tracing::info!(
            agent_id,
            was_present,
            "withdrew an agent's session-mint permission"
        );
        Ok(was_present)
    }

    async fn list(
        &self,
        caller_cert_der: Option<Vec<u8>>,
    ) -> std::result::Result<Vec<String>, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "ListSessionMinters")?;
        self.store.list().map_err(|e| e.to_string())
    }
}

/// Gate a control-plane mint RPC to a cluster NODE caller: the mTLS client leaf
/// must parse to a node identity. Minting a credential (agent cert or sk- key)
/// is a node/admin operation, so a bare agent cert — a pure identity — must
/// never be leverageable into it. Shared by `FounderCaIssuer` and
/// `DaemonKeyMinter` so both gates read identically. Returns the Node the
/// caller's leaf names.
fn gate_node_caller(
    caller_cert_der: Option<Vec<u8>>,
    verifier: &transport::grpc::ForeignCaVerifierSlot,
    op: &str,
) -> std::result::Result<nexus_raft::transport::LocalNodeCertificate, String> {
    let der = caller_cert_der.ok_or_else(|| format!("{op} requires an mTLS client certificate"))?;
    let verifier = verifier
        .get()
        .ok_or_else(|| format!("{op} node-only authority is not ready"))?;
    nexus_raft::transport::current_local_node_certificate(&der, verifier.cluster_ca_der())
        .map_err(|e| format!("{op} is a node-only operation: {e}"))
}

/// Validate + build an `sk-` (user/service) auth record from the raw mint
/// params. The ONE place the subject-type parse, zone-grant parse, and the
/// "no grants ⇒ refused" rule live — shared by the offline path
/// (`run_auth_action`) and the live-daemon [`DaemonKeyMinter`], so they cannot
/// drift. Rejects `agent` (cert-only, minted via [`FounderCaIssuer`]).
fn build_sk_record(
    subject_type: &str,
    subject_id: String,
    zones: &[String],
    admin: bool,
    expires_at_ms: Option<u64>,
    name: String,
) -> Result<auth::AuthKeyRecord> {
    let subject_type = match subject_type {
        "user" => auth::SubjectType::User,
        "service" => auth::SubjectType::Service,
        "agent" => {
            return Err(anyhow::anyhow!(
                "an agent's credential is a CA-signed cert, not an sk- key — mint it with \
                 `--subject-type agent` (handled on the cert plane), not here"
            ))
        }
        other => {
            return Err(anyhow::anyhow!(
                "--subject-type {other}: expected user, agent or service"
            ))
        }
    };
    let zone_perms = zones
        .iter()
        .map(|z| parse_zone_grant(z))
        .collect::<Result<Vec<_>>>()?;
    if zone_perms.is_empty() && !admin {
        return Err(anyhow::anyhow!(
            "a key with no zone grants reaches nothing and is refused at authentication \
             time. Pass --zone ZONE:PERMS, or --admin for a global admin (the only \
             principal allowed a zoneless key)."
        ));
    }
    Ok(auth::AuthKeyRecord {
        key_id: uuid_v4(),
        name,
        subject_type,
        subject_id,
        is_admin: admin,
        revoked: false,
        expires_at_ms,
        zone_perms,
    })
}

/// Live-daemon [`nexus_raft::key_minter::KeyMinter`]: mints / revokes `sk-`
/// credentials against the running daemon's control-zone auth store, so
/// `auth mint --subject-type user|service` and `auth revoke` work WITHOUT
/// stopping the daemon. The write goes through consensus (the store's `put` /
/// `delete` forwards to the control-zone leader), so an install on ANY auth-on
/// node serves it. Node-cert gated (an admin op). Installed on every auth-on
/// daemon (see the install block in `run_daemon`).
struct DaemonKeyMinter {
    store: Arc<dyn kernel::hal::auth_key_store::AuthKeyStore>,
    secret: String,
    peer_verifier: transport::grpc::ForeignCaVerifierSlot,
}

#[tonic::async_trait]
impl nexus_raft::key_minter::KeyMinter for DaemonKeyMinter {
    async fn mint_key(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        params: nexus_raft::key_minter::MintKeyParams,
    ) -> std::result::Result<String, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "MintKey")?;
        let expires_at_ms = if params.expires_at_ms == 0 {
            None
        } else {
            Some(params.expires_at_ms)
        };
        let record = build_sk_record(
            &params.subject_type,
            params.subject_id,
            &params.zones,
            params.admin,
            expires_at_ms,
            params.name,
        )
        .map_err(|e| e.to_string())?;
        let minted = auth::mint_key(&self.store, &self.secret, record, params.allow_existing)
            .map_err(|e| e.to_string())?;
        Ok(minted.key)
    }

    async fn revoke_key(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        key: Option<String>,
        key_hash: Option<String>,
    ) -> std::result::Result<bool, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "RevokeKey")?;
        match (key, key_hash) {
            (Some(key), None) => auth::revoke_key(&self.store, &self.secret, &key),
            (None, Some(hash)) => auth::revoke_key_hash(&self.store, &hash),
            _ => return Err("revoke: pass exactly one of --key or --key-hash".to_string()),
        }
        .map_err(|e| e.to_string())
    }

    async fn list_keys(
        &self,
        caller_cert_der: Option<Vec<u8>>,
    ) -> std::result::Result<Vec<(String, Vec<u8>)>, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "ListKeys")?;
        // A read of the local applied replica (no leader round-trip); on a
        // learner it returns that node's replicated records.
        self.store.list().map_err(|e| e.to_string())
    }
}

/// Live-daemon [`nexus_raft::foreign_ca_registrar::ForeignCaRegistrar`]:
/// register / unregister / list cross-org CA anchors against the running
/// daemon's control-zone store, so `foreign-ca register` works WITHOUT stopping
/// the daemon and the anchor replicates + hot-swaps the client-cert verifier on
/// every node. Holds the SAME `Arc<RaftForeignCaStore>` the apply-observer reads
/// (one store view). Node-cert gated (a cross-org trust decision is an admin op).
struct DaemonForeignCaRegistrar {
    store: Arc<nexus_raft::foreign_ca_store::RaftForeignCaStore>,
    peer_verifier: transport::grpc::ForeignCaVerifierSlot,
}

#[tonic::async_trait]
impl nexus_raft::foreign_ca_registrar::ForeignCaRegistrar for DaemonForeignCaRegistrar {
    async fn register(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        trust_domain_id: &str,
        ca_cert_pem: &[u8],
        expected_fingerprint: &str,
    ) -> std::result::Result<String, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "RegisterForeignCa")?;
        let anchor =
            nexus_raft::transport::ForeignCaAnchor::from_pem(trust_domain_id, ca_cert_pem)?;
        // Out-of-band anti-swap: registering an anchor IS the trust-bootstrap
        // moment, so the operator-supplied fingerprint (from the sudoedge triple)
        // must equal the one computed from the CA bytes — else a swapped CA would
        // be silently trusted.
        let fingerprint = anchor.fingerprint_hex();
        if fingerprint != expected_fingerprint {
            return Err(format!(
                "foreign CA fingerprint mismatch — computed {fingerprint}, operator supplied \
                 {expected_fingerprint}; refusing to register"
            ));
        }
        self.store.register(&anchor).map_err(|e| e.to_string())?;
        Ok(fingerprint)
    }

    async fn unregister(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        fingerprint: &str,
    ) -> std::result::Result<bool, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "UnregisterForeignCa")?;
        self.store
            .unregister(fingerprint)
            .map_err(|e| e.to_string())
    }

    async fn list(
        &self,
        caller_cert_der: Option<Vec<u8>>,
    ) -> std::result::Result<Vec<(String, String)>, String> {
        gate_node_caller(caller_cert_der, &self.peer_verifier, "ListForeignCas")?;
        let anchors = self.store.list().map_err(|e| e.to_string())?;
        Ok(anchors
            .into_iter()
            .map(|a| {
                // fingerprint_hex() borrows `a`, so compute it BEFORE moving
                // `trust_domain_id` out.
                let fingerprint = a.fingerprint_hex();
                (a.trust_domain_id, fingerprint)
            })
            .collect())
    }
}

/// mTLS endpoint URLs to try for a remote agent mint: the union of `--peers`
/// and the persisted `identity.json` peer address book, parsed the same way the
/// daemon seeds its transport peer map. The founder is whichever one holds the
/// CA (its `MintAgent` slot is armed); the rest reply "does not hold the cluster
/// CA" and the caller moves on.
fn founder_candidate_endpoints(common: &CommonArgs) -> Result<Vec<String>> {
    let mut seed: Vec<String> = common
        .peers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let identity_dir = common
        .identity_dir
        .clone()
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    if let Ok(ident) = nexus_raft::identity::load(&identity_dir) {
        for p in ident.peers {
            if !seed.iter().any(|s| s == &p) {
                seed.push(p);
            }
        }
    }
    if seed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed = NodeAddress::parse_peer_list_operator(&seed.join(","), /* use_tls */ true)
        .map_err(|e| anyhow::anyhow!("parse peers for remote agent mint: {e}"))?;
    Ok(parsed.into_iter().map(|p| p.endpoint).collect())
}

/// This node's OWN daemon data-plane endpoint: its bind address, loopback for a
/// wildcard bind. Prepended to the CA-holder candidates so a request reaches
/// the local daemon first — it is armed on a founder (so the founder serves
/// itself through its own running daemon, no store lock) and declines on a
/// joiner (falls through to a founder peer). The discriminator is thus
/// daemon-reachability, not "do I hold the CA key".
///
/// The address is resolved from `effective_bind_addr` — the daemon's env or the
/// `2126` default — a kubectl-style ops contract: run `auth` in the same
/// environment the daemon booted with (`NEXUS_ADVERTISE_ADDR`/`NEXUS_BIND_ADDR`),
/// or on the default port. If the daemon runs on a NON-default port and the CLI's
/// env omits it, the self-dial misses and (for a CA holder) falls back to an
/// offline sign, which then fails loud on the daemon's redb lock — never a silent
/// wrong result. A runtime addr sidecar would drop even that env dependency, but
/// the daemon's live listen addr is ephemeral runtime state that has no business
/// in the persistent data dir (principle 5); the env contract is the deliberate
/// trade.
fn self_daemon_endpoint(common: &CommonArgs) -> Option<String> {
    let bind = common.effective_bind_addr();
    // A daemon bound to one address answers only there; a wildcard bind
    // answers on loopback.
    if let Ok(mut addr) = bind.parse::<std::net::SocketAddr>() {
        if addr.ip().is_unspecified() {
            addr.set_ip(if addr.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        return Some(format!("https://{addr}"));
    }
    let port = bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())?;
    Some(format!("https://127.0.0.1:{port}"))
}

/// How asking the CA holder ended, so a caller can decide between surfacing
/// the error and falling back (an agent mint's offline cold-start sign).
enum CaHolderError {
    /// A CA-holder daemon was reached and authoritatively refused (name already
    /// taken, caller not a node, `--zone`/`--admin` misuse). Never retried, never
    /// fallen back — the answer is final.
    Refused(String),
    /// No CA-holder daemon was reachable (every candidate was unreachable or
    /// replied "not the CA holder"). An agent mint MAY fall back to an offline
    /// sign — but only if it holds the CA key itself (a founder at cold-start,
    /// daemon down); otherwise this is terminal.
    Unreachable(String),
}

/// Where a CA-holder operation is asked, in order: this node's own daemon over
/// loopback first (armed on the CA holder, which so serves itself; declining
/// elsewhere), then `--peers` ∪ identity peers. The one locator every client of
/// a CA-holder RPC uses (agent mint, Node certificate renewal).
fn ca_holder_candidates(common: &CommonArgs) -> Result<Vec<String>> {
    let mut candidates: Vec<String> = self_daemon_endpoint(common).into_iter().collect();
    for endpoint in founder_candidate_endpoints(common)? {
        if !candidates.contains(&endpoint) {
            candidates.push(endpoint);
        }
    }
    Ok(candidates)
}

/// Ask `candidates` in order until the CA holder answers. A candidate that is
/// unreachable or replies [`nexus_raft::ca_issuer::NOT_CA_HOLDER`] passes to
/// the next; any other refusal is authoritative. Returns the answering
/// endpoint and its reply.
async fn ask_ca_holder<T, E, F, Fut>(
    candidates: &[String],
    mut ask: F,
) -> std::result::Result<(String, T), CaHolderError>
where
    E: std::fmt::Display,
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<std::result::Result<T, String>, E>>,
{
    if candidates.is_empty() {
        return Err(CaHolderError::Unreachable(
            "no local daemon or peer known to reach the CA holder through".to_string(),
        ));
    }
    let mut last_err = String::new();
    for endpoint in candidates {
        match ask(endpoint.clone()).await {
            Ok(Ok(reply)) => return Ok((endpoint.clone(), reply)),
            Ok(Err(msg)) if msg.contains(nexus_raft::ca_issuer::NOT_CA_HOLDER) => {
                last_err = format!("{endpoint}: {msg}");
            }
            Ok(Err(msg)) => {
                return Err(CaHolderError::Refused(format!("{endpoint} refused: {msg}")))
            }
            Err(e) => last_err = format!("{endpoint}: {e}"),
        }
    }
    Err(CaHolderError::Unreachable(format!(
        "no reachable CA-holder daemon (last: {last_err}); tried: {}",
        candidates.join(", ")
    )))
}

/// Mint an agent cert through a live cluster daemon over mTLS: the local daemon
/// first (armed on a founder → mints via itself, no store lock; declines on a
/// joiner), then founder peers. The CA holder signs + records the agent through
/// its running raft (cluster-wide name uniqueness + audit live there); this node
/// writes the returned bundle to `<data_dir>/agents/<subject_id>/`, byte-
/// identical to an offline local mint. Works whether or not THIS node's own
/// daemon is up. See [`CaHolderError`] for how the outcome is classified.
async fn mint_agent_via_founder(
    common: &CommonArgs,
    action: &AuthCmd,
) -> std::result::Result<(), CaHolderError> {
    let AuthCmd::Mint {
        subject_id,
        zones,
        admin,
        name,
        allow_existing,
        ..
    } = action
    else {
        unreachable!("mint_agent_via_founder called with a non-Mint action");
    };
    // Same pure-identity refusal as the local agent-mint path — an authoritative
    // user error, surfaced before any RPC (never a fallback).
    if !zones.is_empty() || *admin {
        return Err(CaHolderError::Refused(
            "an agent cert is a pure identity and carries no authorization; \
             --zone / --admin do not apply. Mint a --subject-type user or service \
             key for a principal that needs zone grants."
                .to_string(),
        ));
    }
    let display_name = if name.is_empty() {
        subject_id.as_str()
    } else {
        name.as_str()
    };

    // The client identity is this node's cluster node cert; the daemon's
    // MintAgent gate requires a NODE caller. A read failure here is local
    // misconfiguration, not "unreachable" — surface it (no offline fallback).
    let tls = load_node_tls(&common.data_dir).map_err(|e| CaHolderError::Refused(e.to_string()))?;
    // A malformed --peers is a user error → Refused.
    let candidates =
        ca_holder_candidates(common).map_err(|e| CaHolderError::Refused(e.to_string()))?;
    let (endpoint, result) = ask_ca_holder(&candidates, |endpoint| {
        let tls = tls.clone();
        async move {
            nexus_raft::transport::call_mint_agent_rpc(
                &endpoint,
                subject_id,
                display_name,
                *allow_existing,
                Some(tls),
                /* timeout_secs */ 15,
            )
            .await
            .map(|result| {
                if result.success {
                    Ok(result)
                } else {
                    Err(result.error.unwrap_or_default())
                }
            })
        }
    })
    .await?;
    nexus_raft::transport::AgentCredential::verify_issued_material(
        subject_id,
        &tls.ca_pem,
        &result.ca_pem,
        &result.agent_cert_pem,
        &result.agent_key_pem,
    )
    .map_err(CaHolderError::Refused)?;
    let out_dir = write_agent_bundle(
        &common.data_dir,
        subject_id,
        &result.agent_cert_pem,
        &result.agent_key_pem,
        &result.ca_pem,
    )
    .map_err(|e| CaHolderError::Refused(e.to_string()))?;

    // The bundle directory on stdout alone, identical to the local
    // path so `DIR=$(nexusd-cluster auth mint --subject-type agent
    // NAME ...)` captures it on any node.
    println!("{}", out_dir.display());
    eprintln!(
        "minted agent cert subject=agent:{subject_id} via {endpoint} -> {}",
        out_dir.display()
    );
    eprintln!(
        "That directory IS the credential: it carries the cert, the key, \
         the CA and the TLS server name to verify, so a client needs only \
         this one path plus the endpoint to dial. An agent cert \
         authenticates on its own — no API key alongside it."
    );
    Ok(())
}

/// Load this node's cluster node-cert TLS bundle (`node.pem` / `node-key.pem` /
/// `ca.pem`) — the mTLS client identity the CLI presents when dialing a live
/// daemon's node-cert-gated admin RPCs (`MintAgent` / `MintKey` / `RevokeKey`).
/// Shared by every daemon-routed `auth` path.
fn load_node_tls(data_dir: &std::path::Path) -> Result<nexus_raft::transport::TlsConfig> {
    let tls_dir = data_dir.join("tls");
    let read =
        |p: std::path::PathBuf| std::fs::read(&p).with_context(|| format!("read {}", p.display()));
    Ok(nexus_raft::transport::TlsConfig {
        cert_pem: read(tls_dir.join("node.pem"))?,
        key_pem: read(tls_dir.join("node-key.pem"))?,
        ca_pem: read(tls_dir.join("ca.pem"))?,
    })
}

/// Lowercase-hex SHA-256 over a PEM bundle's first certificate (DER): the
/// cluster CA fingerprint operator grants pin and `doctor` reports.
fn certificate_sha256_hex(pem: &[u8]) -> Result<String> {
    let der = lib::transport_primitives::first_certificate_der(pem, "certificate")
        .map_err(anyhow::Error::msg)?;
    Ok(lib::transport_primitives::cert_fingerprint(&der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// This node's own daemon loopback endpoint and how to dial it as this node:
/// the node certificate under `data_dir` under mTLS, plaintext under
/// `--no-tls`.
fn local_daemon_dial(
    common: &CommonArgs,
    data_dir: &std::path::Path,
) -> Result<(String, Option<nexus_raft::transport::TlsConfig>)> {
    let endpoint = self_daemon_endpoint(common)
        .ok_or_else(|| anyhow::anyhow!("cannot derive the local daemon endpoint from bind addr"))?;
    if common.no_tls {
        return Ok((endpoint.replacen("https://", "http://", 1), None));
    }
    Ok((endpoint, Some(load_node_tls(data_dir)?)))
}

/// This node's own daemon loopback endpoint + its node-cert mTLS identity — the
/// target for a CLI that drives the live daemon's node-cert-gated admin RPCs
/// (sk- `MintKey`/`RevokeKey`/`ListKeys`, `RegisterForeignCa` + siblings). One
/// place for the "dial my own daemon as a node" setup, shared by `sk_via_daemon`
/// and `run_foreign_ca`.
fn local_daemon_target(common: &CommonArgs) -> Result<(String, nexus_raft::transport::TlsConfig)> {
    let endpoint = self_daemon_endpoint(common)
        .ok_or_else(|| anyhow::anyhow!("cannot derive the local daemon endpoint from bind addr"))?;
    let tls = load_node_tls(&common.data_dir)?;
    Ok((endpoint, tls))
}

/// `renew-certificate`: ask this node's running daemon to renew its Node
/// certificate now, through the same renewal its schedule runs. Prints the new
/// certificate's notAfter (Unix seconds) on stdout.
async fn run_renew_certificate(common: &CommonArgs) -> Result<()> {
    if common.no_tls {
        anyhow::bail!("a --no-tls node has no certificate to renew");
    }
    let (endpoint, tls) = local_daemon_target(common)?;
    let not_after =
        nexus_raft::transport::call_renew_local_node_certificate_rpc(&endpoint, tls, 120)
            .await
            .with_context(|| {
                format!(
                    "RenewLocalNodeCertificate: could not reach the local daemon at {endpoint} \
                     — is it running?"
                )
            })?
            .map_err(|e| anyhow::anyhow!("the daemon could not renew its certificate: {e}"))?;
    println!("{not_after}");
    eprintln!(
        "renewed: the daemon now serves a Node certificate valid until Unix time {not_after}"
    );
    Ok(())
}

/// `foreign-ca` subcommand: register / unregister / list cross-org CA anchors
/// against the LIVE local daemon (the anchor replicates + hot-swaps the verifier;
/// there is no offline path — registering a foreign CA is a live-cluster admin
/// op that must go through the control-zone leader). Node-cert gated at the
/// daemon.
async fn run_foreign_ca(common: CommonArgs, action: ForeignCaCmd) -> Result<()> {
    if common.no_tls {
        return Err(anyhow::anyhow!(
            "cross-org trust needs mTLS; a --no-tls cluster has no foreign-CA plane"
        ));
    }
    let (endpoint, tls) = local_daemon_target(&common)?;
    match action {
        ForeignCaCmd::Register {
            domain,
            ca_pem,
            fingerprint,
        } => {
            let pem = std::fs::read(&ca_pem)
                .with_context(|| format!("read CA PEM {}", ca_pem.display()))?;
            match nexus_raft::transport::call_register_foreign_ca_rpc(
                &endpoint,
                &domain,
                &pem,
                &fingerprint,
                Some(tls),
                15,
            )
            .await
            .with_context(|| format!("RegisterForeignCa: could not reach the local daemon at {endpoint} — is it running?"))?
            {
                Ok(fp) => {
                    // The fingerprint on stdout alone (scriptable); prose to stderr.
                    println!("{fp}");
                    eprintln!("registered foreign CA domain={domain} fingerprint={fp} via {endpoint}");
                    Ok(())
                }
                Err(msg) => Err(anyhow::anyhow!("{endpoint} refused RegisterForeignCa: {msg}")),
            }
        }
        ForeignCaCmd::Unregister { fingerprint } => {
            match nexus_raft::transport::call_unregister_foreign_ca_rpc(
                &endpoint,
                &fingerprint,
                Some(tls),
                15,
            )
            .await
            .with_context(|| {
                format!("UnregisterForeignCa: could not reach the local daemon at {endpoint}")
            })? {
                Ok(removed) => {
                    println!(
                        "{}",
                        if removed {
                            "unregistered"
                        } else {
                            "no such anchor (already gone?)"
                        }
                    );
                    Ok(())
                }
                Err(msg) => Err(anyhow::anyhow!(
                    "{endpoint} refused UnregisterForeignCa: {msg}"
                )),
            }
        }
        ForeignCaCmd::List => {
            match nexus_raft::transport::call_list_foreign_cas_rpc(&endpoint, Some(tls), 15)
                .await
                .with_context(|| {
                    format!("ListForeignCas: could not reach the local daemon at {endpoint}")
                })? {
                Ok(anchors) => {
                    if anchors.is_empty() {
                        println!("no foreign CAs registered");
                    }
                    for (domain, fp) in anchors {
                        println!("{domain}  {fp}");
                    }
                    Ok(())
                }
                Err(msg) => Err(anyhow::anyhow!("{endpoint} refused ListForeignCas: {msg}")),
            }
        }
    }
}

/// Outcome of trying an `sk-` mint/revoke against the LOCAL live daemon.
enum DaemonOutcome {
    /// The daemon handled it (success already printed).
    Handled,
    /// The local daemon was unreachable — the caller may fall back to the
    /// offline path (founder cold-start). Carries context for logging.
    Unreachable(String),
}

/// Route an `sk-` mint / revoke through this node's LIVE daemon over loopback
/// mTLS (`MintKey` / `RevokeKey`). The daemon HMACs + writes through consensus
/// (the write forwards to the control-zone leader), so it works on any auth-on
/// node without stopping the daemon. `Err` = the daemon reached us and refused
/// authoritatively (never fall back); `Ok(Unreachable)` = no daemon (fall back
/// to offline). Dials the local daemon only — propose-forwarding reaches the
/// leader, so no founder discovery is needed for the sk- plane.
async fn sk_via_daemon(common: &CommonArgs, action: &AuthCmd) -> Result<DaemonOutcome> {
    let (endpoint, tls) = local_daemon_target(common)?;
    match action {
        #[cfg(feature = "experimental-managed-agent-csr")]
        AuthCmd::Csr { .. } => anyhow::bail!("CSR operations cannot use legacy credential routing"),
        AuthCmd::Mint {
            subject_type,
            subject_id,
            zones,
            admin,
            expires_in_days,
            name,
            allow_existing,
        } => {
            let expires_at_ms = expires_in_days
                .map(|days| {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    now_ms + days * 24 * 60 * 60 * 1000
                })
                .unwrap_or(0);
            let args = nexus_raft::transport::MintKeyArgs {
                subject_type,
                subject_id,
                zones: zones.clone(),
                admin: *admin,
                expires_at_ms,
                name,
                allow_existing: *allow_existing,
            };
            match nexus_raft::transport::call_mint_key_rpc(&endpoint, args, Some(tls), 15).await {
                Ok(Ok(key)) => {
                    // The one moment the key exists in the clear — stdout alone,
                    // so `KEY=$(nexusd-cluster auth mint ...)` captures it.
                    println!("{key}");
                    eprintln!("minted sk- key via the local daemon {endpoint} (replicated to the cluster control zone)");
                    eprintln!("This key will not be shown again - it is stored only as an HMAC.");
                    Ok(DaemonOutcome::Handled)
                }
                Ok(Err(msg)) => Err(anyhow::anyhow!("{endpoint} refused mint: {msg}")),
                Err(e) => Ok(DaemonOutcome::Unreachable(format!("{endpoint}: {e}"))),
            }
        }
        AuthCmd::Revoke { key, key_hash, .. } => {
            match nexus_raft::transport::call_revoke_key_rpc(
                &endpoint,
                key.clone(),
                key_hash.clone(),
                Some(tls),
                15,
            )
            .await
            {
                Ok(Ok(removed)) => {
                    println!(
                        "{}",
                        if removed {
                            "revoked"
                        } else {
                            "no such key (already revoked?)"
                        }
                    );
                    Ok(DaemonOutcome::Handled)
                }
                Ok(Err(msg)) => Err(anyhow::anyhow!("{endpoint} refused revoke: {msg}")),
                Err(e) => Ok(DaemonOutcome::Unreachable(format!("{endpoint}: {e}"))),
            }
        }
        AuthCmd::List => {
            match nexus_raft::transport::call_list_keys_rpc(&endpoint, Some(tls), 15).await {
                Ok(Ok(records)) => {
                    print_key_records(records);
                    Ok(DaemonOutcome::Handled)
                }
                Ok(Err(msg)) => Err(anyhow::anyhow!("{endpoint} refused list: {msg}")),
                Err(e) => Ok(DaemonOutcome::Unreachable(format!("{endpoint}: {e}"))),
            }
        }
    }
}

async fn run_auth(common: CommonArgs, action: AuthCmd) -> Result<()> {
    #[cfg(feature = "experimental-managed-agent-csr")]
    let action = match action {
        AuthCmd::Csr { action } => return csr_cli::run(common, action).await,
        other => other,
    };
    // Agent-cert mint (task #40): route through a LIVE cluster daemon whenever
    // one is reachable, so `auth mint --subject-type agent NAME` just-works on
    // ANY enrolled node — founder or joiner — regardless of whether the local
    // daemon is up. The discriminator is daemon-reachability, NOT "do I hold the
    // CA key": `mint_agent_via_founder` tries this node's own daemon first (armed
    // on a founder → mints via itself with no store lock; declines on a joiner)
    // then founder peers. It dials RPCs only (no local store / ZoneManager), so
    // it runs HERE in the async context and never contends the redb lock.
    //
    // Only an ENROLLED node (has a cluster-issued `node.pem`) can present the
    // node identity the mint gate requires, so a fresh/unenrolled dir (no
    // node.pem) and an auth-off (`--no-tls`) node fall through to the offline
    // path, where `open_local_node` bootstraps this node's own CA as a
    // founder-to-be. `ca-key.pem` is no longer a routing input — it only decides
    // whether an UNREACHABLE forward may fall back to an offline cold-start sign
    // (legal solely for the CA holder, and only while no daemon is up).
    let enrolled = !common.no_tls && common.data_dir.join("tls").join("node.pem").exists();
    let has_ca_key = common.data_dir.join("tls").join("ca-key.pem").exists();
    match &action {
        // Agent-cert mint: try the daemon (self → founder peers), else offline
        // cold-start sign (CA holder only).
        AuthCmd::Mint { subject_type, .. } if subject_type == "agent" && enrolled => {
            match mint_agent_via_founder(&common, &action).await {
                Ok(()) => return Ok(()),
                Err(CaHolderError::Refused(msg)) => return Err(anyhow::anyhow!("{msg}")),
                Err(CaHolderError::Unreachable(ctx)) => {
                    if has_ca_key {
                        tracing::info!(
                            reason = %ctx,
                            "no reachable cluster daemon; signing the agent offline as the CA holder (cold-start)"
                        );
                        // fall through to the offline path
                    } else {
                        return Err(anyhow::anyhow!(
                            "{ctx}; and this node holds no CA key to sign the agent offline"
                        ));
                    }
                }
            }
        }
        // sk- (user/service) mint + sk- revoke: route through the LOCAL daemon
        // (the write forwards to the control-zone leader), so it works without
        // stopping the daemon. Unreachable ⇒ fall back to the offline path
        // (founder cold-start; a joiner is refused there). Agent revoke
        // (`--agent`) is CRL-file-based and handled offline below.
        AuthCmd::Mint { subject_type, .. } if subject_type != "agent" && enrolled => {
            match sk_via_daemon(&common, &action).await? {
                DaemonOutcome::Handled => return Ok(()),
                DaemonOutcome::Unreachable(ctx) => {
                    tracing::info!(reason = %ctx, "no reachable local daemon; minting sk- key offline");
                }
            }
        }
        AuthCmd::Revoke { agent: None, .. } if enrolled => {
            match sk_via_daemon(&common, &action).await? {
                DaemonOutcome::Handled => return Ok(()),
                DaemonOutcome::Unreachable(ctx) => {
                    tracing::info!(reason = %ctx, "no reachable local daemon; revoking sk- key offline");
                }
            }
        }
        // list reads the LOCAL daemon's replica (no leader round-trip), so an
        // enrolled joiner can inspect its own replicated records without opening
        // the store offline (which its gate refuses). Unreachable ⇒ offline
        // (works on a founder; a joiner is refused there, pointing at the daemon).
        AuthCmd::List if enrolled => match sk_via_daemon(&common, &action).await? {
            DaemonOutcome::Handled => return Ok(()),
            DaemonOutcome::Unreachable(ctx) => {
                tracing::info!(reason = %ctx, "no reachable local daemon; listing keys offline");
            }
        },
        _ => {}
    }

    // The offline body is synchronous and disk-bound end to end — redb opens,
    // key-store reads and writes, and a `zm.shutdown()` that blocks on the raft
    // drain — so it belongs on the blocking pool rather than parked on an async
    // worker for the whole command, as in `join_zones_for_boot`.
    tokio::task::spawn_blocking(move || run_auth_blocking(common, action))
        .await
        .context("auth subcommand task panicked")?
}

/// Synchronous body of the offline `auth` subcommand — see `run_auth` for why it runs
/// on the blocking pool. Owns the ZoneManager start to finish, so the data-dir lock is
/// taken and released inside this one call.
fn run_auth_blocking(common: CommonArgs, action: AuthCmd) -> Result<()> {
    #[cfg(feature = "experimental-managed-agent-csr")]
    if matches!(action, AuthCmd::Csr { .. }) {
        anyhow::bail!("CSR operations are remote-only; no offline store may be opened");
    }
    // Agent-cert revocation is file-based (no redb): it appends the cert's
    // serial to the founder's revoked-serial file, which the running GetCrl
    // endpoint reads live. So it takes no store lock and works while the daemon
    // is up — unlike the `sk-` paths below, which open the replicated store.
    if let AuthCmd::Revoke {
        agent: Some(name), ..
    } = &action
    {
        return revoke_agent_cert(&common.data_dir, name);
    }
    let (zm, store, secret) = open_auth_store(&common)?;
    let result = run_auth_action(&store, &secret, &common.data_dir, action);
    // Release the data directory's lock before returning, or a daemon started
    // right after this exits fails to open redb.
    zm.shutdown();
    result
}

/// Keep the auth provider's revoked-serial set current from the cluster CRL —
/// the CA's own trust plane, orthogonal to raft. The founder reads its
/// revoked-serial file directly (it is the SSOT); a joiner fetches the
/// CA-signed CRL from the founder's enroll addr and verifies it against its own
/// CA before applying it, so a forged CRL can neither un-revoke nor falsely
/// revoke. A fetch or verify failure keeps the last known set rather than
/// clearing it — a transient founder outage must not un-revoke an agent.
async fn crl_refresh_loop(
    provider: std::sync::Arc<auth::ApiKeyAuthProvider>,
    data_dir: std::path::PathBuf,
    ca_key_holder: bool,
    founder_enroll: Option<String>,
) {
    const REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
    /// How far past a certificate's `notAfter` its revocation entry is kept.
    ///
    /// A verifier with a slow clock can still be inside the validity window
    /// after this node thinks it closed; dropping the entry at exactly
    /// `notAfter` would un-revoke the certificate for that verifier. An hour is
    /// far beyond any plausible skew between nodes that are already running
    /// mTLS against a shared CA, and the cost of being generous is one stale
    /// line.
    const REVOCATION_PRUNE_SKEW_MARGIN_SECS: i64 = 60 * 60;
    let ca_path = data_dir.join("tls").join("ca.pem");
    loop {
        let serials: Option<Vec<Vec<u8>>> = if ca_key_holder {
            let path = nexus_raft::transport::revoked_serials_path(&data_dir);
            // Prune before reading: an entry for a certificate that expired long
            // ago decides nothing — every verifier already refuses it on
            // validity — so keeping it grows this list without bound for
            // credentials that live minutes. Here, on the refresh timer, rather
            // than at revoke time: it is periodic housekeeping, and it must stay
            // off the per-request path that `serial_revoked` sits on.
            //
            // Only the CA holder prunes. A follower reconstructs its set from a
            // fetched X.509 CRL, whose entries carry a revocation date and not
            // the certificate's expiry, so it has nothing to prune by.
            match nexus_raft::transport::prune_expired_serials(
                &path,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                REVOCATION_PRUNE_SKEW_MARGIN_SECS,
            ) {
                Ok(0) => {}
                Ok(n) => tracing::debug!(dropped = n, "pruned expired revocation entries"),
                // Never fatal: failing to prune costs disk, failing to serve the
                // CRL costs revocation.
                Err(e) => tracing::warn!(error = %e, "could not prune the revocation list"),
            }
            match nexus_raft::transport::read_revoked_serials_checked(&path) {
                Ok(serials) => Some(serials),
                Err(error) => {
                    tracing::warn!(%error, "revocation list unreadable; keeping current set");
                    None
                }
            }
        } else if let Some(addr) = &founder_enroll {
            match nexus_raft::transport::call_get_crl(addr, 10).await {
                Ok(crl) => match std::fs::read(&ca_path) {
                    Ok(ca) => match nexus_raft::transport::crl_revoked_serials(&crl, &ca) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            tracing::warn!(error = %e, "CRL failed CA verification; keeping current set");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::debug!(error = %e, "CRL refresh: CA cert unreadable");
                        None
                    }
                },
                Err(e) => {
                    tracing::debug!(error = %e, "CRL fetch failed; keeping current set");
                    None
                }
            }
        } else {
            None
        };
        if let Some(serials) = serials {
            provider.set_revoked_serials(serials.into_iter().collect());
        }
        tokio::time::sleep(REFRESH_INTERVAL).await;
    }
}

/// Revoke an agent's cert: read its serial from the minted bundle and append it
/// to the founder's revoked-serial file (the CA-plane CRL source). File-based,
/// so it needs no store lock; the founder's GetCrl serves the updated CRL and
/// every node drops the agent after its next CRL refresh. Runs on the founder,
/// where the bundle was minted and the CA lives.
fn revoke_agent_cert(data_dir: &std::path::Path, name: &str) -> Result<()> {
    let bundle = data_dir.join("agents").join(name);
    let cert_pem = nexus_raft::transport::AgentCredential::load(&bundle)
        .map_err(|e| {
            anyhow::anyhow!(
                "revoke agent {name}: {e} — revocation runs on the founder, where the \
                 credential was minted"
            )
        })?
        .cert_pem;
    let serial = nexus_raft::transport::serial_from_cert_pem(&cert_pem)
        .map_err(|e| anyhow::anyhow!("read the serial in the {name} credential: {e}"))?;
    let path = nexus_raft::transport::revoked_serials_path(data_dir);
    nexus_raft::transport::add_revoked_serial(&path, &serial)
        .map_err(|e| anyhow::anyhow!("record revoked serial: {e}"))?;
    let serial_hex: String = serial.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!(
        "revoked agent cert subject=agent:{name} serial={serial_hex} -> {}",
        path.display()
    );
    println!("revoked");
    Ok(())
}

fn run_auth_action(
    store: &std::sync::Arc<dyn kernel::hal::auth_key_store::AuthKeyStore>,
    secret: &str,
    data_dir: &std::path::Path,
    action: AuthCmd,
) -> Result<()> {
    match action {
        #[cfg(feature = "experimental-managed-agent-csr")]
        AuthCmd::Csr { .. } => anyhow::bail!("CSR operations cannot use the offline issuer"),
        AuthCmd::Mint {
            subject_type,
            subject_id,
            zones,
            admin,
            expires_in_days,
            name,
            allow_existing,
        } => {
            let subject_type = match subject_type.as_str() {
                "user" => auth::SubjectType::User,
                "agent" => auth::SubjectType::Agent,
                "service" => auth::SubjectType::Service,
                other => {
                    return Err(anyhow::anyhow!(
                        "--subject-type {other}: expected user, agent or service"
                    ))
                }
            };
            let expires_at_ms = expires_in_days.map(|days| {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                now_ms + days * 24 * 60 * 60 * 1000
            });

            // An agent's credential IS a CA-signed identity cert, never an
            // `sk-` token: the cert both authenticates it over mTLS and signs
            // its messages, so a consumer on another node — a different trust
            // domain — verifies the `from` against the cluster CA without
            // trusting whoever ingested it (Nexus Auth Architecture §5). One
            // subject type, one credential kind: `--subject-type agent` issues a
            // cert; `user` / `service` keep the `sk-` token plane below.
            //
            // The cert is a pure identity (a DID): it carries no authorization,
            // so a valid agent cert is simply a mailbox principal (rw the A2A
            // area — the resolver grants that fixed scope). `--zone` / `--admin`
            // do not apply; a principal that needs zone grants holds a `user` /
            // `service` key instead. The founder-local record below exists for
            // cluster-wide name uniqueness + audit, not for resolution.
            //
            // Placement: the reusable units live in libraries — `generate_agent_cert`
            // (raft::transport) and `mint_agent_authz` (auth). Only this operator-CLI
            // glue (on-disk bundle layout + the stdout path contract) is
            // profile-resident, because it is CLI-specific. A runtime service that
            // provisions agents programmatically calls those two units directly and
            // returns the bytes in memory rather than writing a bundle.
            if subject_type == auth::SubjectType::Agent {
                if !zones.is_empty() || admin {
                    return Err(anyhow::anyhow!(
                        "an agent cert is a pure identity and carries no authorization; \
                         --zone / --admin do not apply. Mint a --subject-type user or \
                         service key for a principal that needs zone grants."
                    ));
                }
                let name_id = subject_id.clone();
                let record = auth::AuthKeyRecord {
                    key_id: uuid_v4(),
                    name,
                    subject_type,
                    subject_id,
                    is_admin: false,
                    revoked: false,
                    expires_at_ms,
                    zone_perms: Vec::new(),
                };
                let tls_dir = data_dir.join("tls");
                let ca_pem = std::fs::read(tls_dir.join("ca.pem")).with_context(|| {
                    format!(
                        "agent certs are issued on the founder (it holds the CA): reading {}/ca.pem",
                        tls_dir.display()
                    )
                })?;
                let ca_key_pem = std::fs::read(tls_dir.join("ca-key.pem")).with_context(|| {
                    format!(
                        "agent certs need the CA private key, present only on the founder: reading {}/ca-key.pem",
                        tls_dir.display()
                    )
                })?;
                let (cert_pem, key_pem) =
                    nexus_raft::transport::generate_agent_cert(&name_id, &ca_pem, &ca_key_pem)
                        .map_err(|e| anyhow::anyhow!("generate agent cert: {e}"))?;
                auth::mint_agent_authz(store, record, allow_existing)
                    .map_err(|e| anyhow::anyhow!("mint agent: {e}"))?;

                let out_dir = write_agent_bundle(data_dir, &name_id, &cert_pem, &key_pem, &ca_pem)?;

                // The bundle directory on stdout alone, so
                // `DIR=$(nexusd-cluster auth mint --subject-type agent NAME ...)`
                // captures it and nothing else.
                println!("{}", out_dir.display());
                eprintln!(
                    "minted agent cert subject=agent:{name_id} -> {}",
                    out_dir.display()
                );
                eprintln!(
                    "That directory IS the credential: it carries the cert, the key, \
                     the CA and the TLS server name to verify, so a client needs only \
                     this one path plus the endpoint to dial. An agent cert \
                     authenticates on its own — no API key alongside it."
                );
                return Ok(());
            }

            // The `sk-` token plane: user / service keys. Built through the same
            // `build_sk_record` the live-daemon `DaemonKeyMinter` uses, so the
            // offline and daemon-up paths validate + shape the record identically.
            let record = build_sk_record(
                subject_type.as_str(),
                subject_id,
                &zones,
                admin,
                expires_at_ms,
                name,
            )?;

            let minted = auth::mint_key(store, secret, record, allow_existing)
                .map_err(|e| anyhow::anyhow!("mint: {e}"))?;

            // The one moment the key exists in the clear. On stdout alone, so
            // `KEY=$(nexusd-collaboration auth mint ...)` captures the key and
            // nothing else.
            println!("{}", minted.key);
            eprintln!(
                "minted key_id={} hash={} subject={}:{} zones={:?}",
                minted.record.key_id,
                minted.key_hash,
                minted.record.subject_type.as_str(),
                minted.record.subject_id,
                minted.record.zone_perms,
            );
            eprintln!("This key will not be shown again - it is stored only as an HMAC.");
            Ok(())
        }
        // `agent` is handled file-based in `run_auth_blocking` before the store
        // opens, so here it is always `None`.
        AuthCmd::Revoke {
            key,
            key_hash,
            agent: _,
        } => {
            let removed = match (key, key_hash) {
                (Some(key), None) => auth::revoke_key(store, secret, &key),
                (None, Some(hash)) => auth::revoke_key_hash(store, &hash),
                _ => {
                    return Err(anyhow::anyhow!(
                        "revoke: pass exactly one of --key, --key-hash, or --agent"
                    ))
                }
            }
            .map_err(|e| anyhow::anyhow!("revoke: {e}"))?;
            if removed {
                println!("revoked");
            } else {
                println!("no such key (already revoked?)");
            }
            Ok(())
        }
        AuthCmd::List => {
            let records = store.list().map_err(|e| anyhow::anyhow!("list: {e}"))?;
            print_key_records(records);
            Ok(())
        }
    }
}

/// Render `(key_hash, record_bytes)` pairs to stdout — the one `auth list`
/// output format, shared by the offline store path (`run_auth_action`) and the
/// live-daemon `ListKeys` path so the two cannot drift.
fn print_key_records(records: Vec<(String, Vec<u8>)>) {
    if records.is_empty() {
        println!("no keys");
        return;
    }
    for (hash, bytes) in records {
        match auth::AuthKeyRecord::decode(&bytes) {
            Ok(r) => println!(
                "{hash}  {}:{}  admin={}  zones={:?}  expires_at_ms={:?}  name={}",
                r.subject_type.as_str(),
                r.subject_id,
                r.is_admin,
                r.zone_perms,
                r.expires_at_ms,
                r.name,
            ),
            // A record this build cannot parse still exists and still
            // authenticates somebody -- say so rather than hide it.
            Err(e) => println!("{hash}  <undecodable record: {e}>"),
        }
    }
}

/// The API-key HMAC secret of this start's credential plane.
///
/// A credential plane is a key store plus the secret that keys it, and each
/// transport has its own:
///
/// | transport  | key store ([`control_home`]) | secret                 |
/// |------------|------------------------------|------------------------|
/// | TLS        | control zone                 | `tls/api-key-secret`   |
/// | `--no-tls` | per-node `root`              | `NEXUS_API_KEY_SECRET` |
///
/// A key authenticates in the plane that minted it: its record lives in that
/// plane's store, under its HMAC by that plane's secret. The daemon's start and
/// the offline `auth` commands both take the secret from here, so the two sides
/// of a plane agree on it.
///
/// `None` ⇒ this start has no `sk-` plane, and [`auth_posture::decide`] picks
/// the posture from the bind and the transport.
fn effective_api_key_secret(common: &CommonArgs) -> Option<String> {
    resolve_api_key_secret(
        &common.data_dir.join("tls"),
        common.no_tls,
        std::env::var("NEXUS_API_KEY_SECRET").ok(),
    )
}

/// Pure decision behind [`effective_api_key_secret`]: `env_secret` is passed in
/// so the resolution is unit-testable without mutating process env — mirroring
/// `auth_posture::decide`.
///
/// Under TLS the persisted `<tls_dir>/api-key-secret` is the secret: the CA
/// holder's start provisions it ([`provision_api_key_secret`]) and the
/// enrollment client writes it on a joiner (`join_cluster_and_provision_tls`),
/// so keys minted under it keep resolving across restarts, exactly as the
/// persisted CA is authoritative over any env. A TLS home that holds no file
/// takes `env_secret`. Under `--no-tls` the secret is `env_secret` and the file
/// stays unread.
///
/// Read-only: the file's writers are the daemon's start on a CA holder
/// ([`provision_api_key_secret`]) and enrollment on a joiner, so an offline
/// `auth mint` that passes a throwaway `NEXUS_API_KEY_SECRET` leaves the home's
/// secret as it found it.
fn resolve_api_key_secret(
    tls_dir: &std::path::Path,
    no_tls: bool,
    env_secret: Option<String>,
) -> Option<String> {
    if !no_tls {
        if let Ok(s) = std::fs::read_to_string(tls_dir.join("api-key-secret")) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    env_secret.filter(|s| !s.is_empty())
}

/// Project the CLI and this start's secret onto the pure decision in
/// [`auth_posture`].
///
/// The rule itself lives in that module and is a pure function of these four
/// inputs, so it is testable without a daemon and cannot drift with boot order.
/// `api_key_secret` is the value [`effective_api_key_secret`] resolved for this
/// start; the caller resolves it once and hands the same value to every
/// consumer.
fn auth_posture(common: &CommonArgs, api_key_secret: Option<String>) -> Result<AuthPosture> {
    auth_posture::decide(&AuthPostureInputs {
        bind_addr: common.effective_bind_addr(),
        api_key_secret,
        tls_enabled: !common.no_tls,
        insecure_no_auth: common.insecure_no_auth,
    })
}

/// Minimal uuid-v4 for `key_id`. The daemon carries no uuid dep and this is
/// its only caller; a random 128-bit id in the canonical shape is all it needs.
fn uuid_v4() -> String {
    use rand::Rng;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// A random 128-bit cluster api-key HMAC secret as 32 lowercase hex chars.
/// The founder mints one at bootstrap when the operator supplies no
/// `NEXUS_API_KEY_SECRET`; it is distributed to joiners verbatim over the
/// enroll plane and powers sk- token HMACs. Agents never see it (cert-only).
fn generate_api_key_secret() -> String {
    use rand::Rng;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Idempotent: persist the TLS plane's durable API-key HMAC secret on the node
/// that holds the cluster CA key (`<tls_dir>/ca-key.pem`); a joiner inherits the
/// secret over the enroll plane instead. The daemon boot calls it once the
/// node's TLS bundle is loaded ([`open_local_node`]) — the step where a node
/// founding its own cluster comes to hold the CA — so a first start and a
/// restart act on the same fact. The daemon boot is its one caller: the offline
/// `auth mint` / `share` / `join` commands leave the file as they found it, so a
/// throwaway env stays out of the node SSOT (the regression #186 guarded). A
/// no-op when a secret already exists (resume) or on a node without the CA key.
/// `env_secret` wins (BYO / vault); else a random 128-bit secret is minted.
/// Returns whether it wrote one. `resolve_api_key_secret` is the read-only side.
fn provision_api_key_secret(
    tls_dir: &std::path::Path,
    env_secret: Option<String>,
) -> std::io::Result<bool> {
    let secret_path = tls_dir.join("api-key-secret");
    if secret_path.exists() || !tls_dir.join("ca-key.pem").exists() {
        return Ok(false);
    }
    let secret = env_secret
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(generate_api_key_secret);
    lib::transport_primitives::write_secret(&secret_path, secret.as_bytes())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// Serializes the env-mutating tests in THIS module.
    ///
    /// `std::env::set_var` is process-global while `cargo test` runs these in
    /// parallel, so two tests toggling the same name interleave and one reads
    /// the other's value. Scoped to this module because that is the boundary it
    /// can actually enforce — a different `mod tests` in this file holds no
    /// relation to this lock, which is fine only as long as the names do not
    /// overlap. They do not today: the other one touches
    /// `NEXUS_ALLOW_HOSTNAME_ADVERTISE`, this one touches `RETIRED_ENV_VARS`.
    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        // A test that panicked while holding it poisoned nothing we care about:
        // the guard protects ordering, not data.
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn mounts(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(p, z)| ((*p).to_string(), (*z).to_string()))
            .collect()
    }

    /// An operator who SPELLS OUT a replicated prefix gets the same subtree the
    /// injection would have given it.
    ///
    /// The documented duet recipe writes all three out
    /// (`NEXUS_CLUSTER_INIT_MOUNTS='/agents=sharedzone,/conversations=sharedzone,…'`)
    /// and so do the federation integration tests, so "operator wrote it" is
    /// the COMMON case, not an exotic one. Treating those lines as whole-zone
    /// left them aliasing exactly as before while the injected ones were
    /// disjoint — and the boot guard refused the mixture, which is how this was
    /// caught, in CI, on the commit that introduced it.
    #[test]
    fn a_spelled_out_prefix_gets_the_same_subtree_as_an_injected_one() {
        let spelled = with_default_replicated_mounts(
            &mounts(&[
                (a2a::A2A_INBOX_BASE, "sharedzone"),
                (a2a::CONVERSATIONS_BASE, "sharedzone"),
                (contracts::SESSIONS_BASE, "sharedzone"),
            ]),
            &["sharedzone".to_string()],
        );
        for prefix in default_replicated_prefixes() {
            assert_eq!(
                spelled.get(prefix).map(|d| d.subtree.as_str()),
                Some(prefix),
                "{prefix} written out by an operator must get its own subtree, \
                 not the whole zone"
            );
        }
        // And the whole thing must therefore boot.
        refuse_aliased_subtrees(&spelled).expect("the documented recipe must not be refused");

        // A path that is NOT a replicated prefix still means the whole zone.
        let other = with_default_replicated_mounts(&mounts(&[("/scratch", "other-zone")]), &[]);
        assert_eq!(
            other.get("/scratch").map(|d| d.subtree.as_str()),
            Some("/"),
            "an ordinary mount is still the whole zone"
        );
    }

    /// Two operator mounts of ONE zone are refused, and the shipped topology is
    /// accepted.
    ///
    /// The injected prefixes are disjoint by construction, so the guard exists
    /// for what an operator can still write: two `--cluster-init-mount` lines
    /// naming the same zone both mean the whole zone, and the two paths then
    /// share one key space with nothing erroring anywhere.
    ///
    /// Both directions are asserted because a guard that refuses everything
    /// also passes the first half — the shipped configuration going through is
    /// the half that proves it discriminates.
    #[test]
    fn aliased_subtrees_on_one_zone_refuse_to_boot() {
        // The configuration we actually ship: one zone, three prefixes, each
        // declaring its own subtree.
        let shipped = with_default_replicated_mounts(&mounts(&[]), &["sharedzone".to_string()]);
        refuse_aliased_subtrees(&shipped).expect("the shipped topology is disjoint and must boot");

        // Two operator lines naming one zone: both whole-zone, so they alias.
        let aliased = with_default_replicated_mounts(
            &mounts(&[("/x", "sharedzone"), ("/y", "sharedzone")]),
            &[],
        );
        let err = refuse_aliased_subtrees(&aliased)
            .expect_err("two whole-zone mounts of one zone must refuse to boot");
        let msg = err.to_string();
        assert!(
            msg.contains("/x") && msg.contains("/y") && msg.contains("sharedzone"),
            "the error must name both mounts and the zone: {msg}"
        );

        // Different zones at the same subtree is fine — nothing is shared.
        let distinct =
            with_default_replicated_mounts(&mounts(&[("/x", "zone-a"), ("/y", "zone-b")]), &[]);
        refuse_aliased_subtrees(&distinct).expect("different zones do not share a key space");

        // NESTED subtrees of one zone overlap too: everything under `/a/b` is
        // NESTED subtrees of one zone are ALLOWED, and that boundary was drawn
        // by a real deployment: `--cluster-init-mount /shared=sharedzone`
        // beside the injected `/agents` means "the whole zone here, and its
        // `/agents` subtree there too". Two paths to one object, both of which
        // the operator wrote. Refusing it rejected a working configuration —
        // the integration suite caught that.
        let nested: std::collections::BTreeMap<String, nexus_raft::zone_manager::MountDecl> = [
            (
                "/shared".to_string(),
                nexus_raft::zone_manager::MountDecl::whole_zone("sharedzone"),
            ),
            (
                a2a::A2A_INBOX_BASE.to_string(),
                nexus_raft::zone_manager::MountDecl::subtree_of("sharedzone", a2a::A2A_INBOX_BASE),
            ),
        ]
        .into_iter()
        .collect();
        refuse_aliased_subtrees(&nested)
            .expect("a whole-zone mount beside a subtree mount of it is deliberate nesting");
    }

    /// A joiner must come back UNCHANGED, and this is not a "nothing to do".
    ///
    /// Injecting for a joiner would make `federation_mounts` non-empty, which
    /// flips `zones_set` inside `plan_boot_action` and trips its row-6
    /// split-brain arm ("both `--peers` AND founder intent") — turning an
    /// operator-transparent convenience into "every joiner refuses to boot".
    /// A joiner does not need it regardless: it re-derives the whole topology
    /// from its peers' `DiscoverZones` on each boot.
    #[test]
    fn a_joiner_gets_no_injected_mounts() {
        assert!(
            with_default_replicated_mounts(&mounts(&[]), &[]).is_empty(),
            "a node with no declared zones is a joiner — injecting would trip \
             plan_boot_action's row-6 split-brain guard"
        );
    }

    /// The common case: declare a zone, get a working A2A without knowing the
    /// prefix list.
    ///
    /// Asserted by ITERATING `default_replicated_prefixes()` rather than
    /// spelling the paths out, so a prefix added to a subsystem's declaration
    /// is covered here the moment it is added — a hardcoded pair would keep
    /// passing while the new prefix silently went unmounted.
    #[test]
    fn a_single_declared_zone_mounts_every_declared_prefix() {
        let resolved = with_default_replicated_mounts(&mounts(&[]), &["sharedzone".to_string()]);
        for prefix in default_replicated_prefixes() {
            let decl = resolved
                .get(prefix)
                .unwrap_or_else(|| panic!("{prefix} must be mounted automatically"));
            assert_eq!(
                decl.zone, "sharedzone",
                "{prefix} must be mounted on the declared zone automatically"
            );
            // And it must say WHICH subtree of that zone. Every injected prefix
            // lands on the same zone, so without this they expose the zone's
            // root three times over and `/agents/win-ai` and
            // `/conversations/win-ai` become one key (nexi-lab/nexus-vfs#361).
            assert_eq!(
                decl.subtree, prefix,
                "{prefix} must expose only its own subtree of the shared zone"
            );
        }
        // Stated as a set, so the aliasing is impossible by construction rather
        // than by three separate assertions that could each be right alone.
        let subtrees: std::collections::BTreeSet<&str> =
            resolved.values().map(|d| d.subtree.as_str()).collect();
        assert_eq!(
            subtrees.len(),
            resolved.len(),
            "two mounts of one zone sharing a subtree is the aliasing itself: {resolved:?}"
        );
        // The A2A addresses and the session store are all covered by that loop;
        // name one of each so a reader sees what the list actually contains.
        assert!(resolved.contains_key(a2a::A2A_INBOX_BASE));
        assert!(resolved.contains_key(a2a::CONVERSATIONS_BASE));
        assert!(resolved.contains_key(contracts::SESSIONS_BASE));
    }

    /// Several zones ⇒ unchanged. Guessing would silently route agent traffic
    /// into the wrong tenant's zone, which is worse than making the operator
    /// write it out.
    #[test]
    fn several_declared_zones_are_left_alone() {
        let declared = mounts(&[]);
        let resolved = with_default_replicated_mounts(
            &declared,
            &["tenant-a".to_string(), "tenant-b".to_string()],
        );
        assert!(
            resolved.is_empty(),
            "with two candidate zones there is no principled choice: {resolved:?}"
        );
    }

    /// An explicit operator entry wins; injection only fills gaps.
    #[test]
    fn an_explicit_operator_mount_is_never_overridden() {
        let declared = mounts(&[(a2a::A2A_INBOX_BASE, "other-zone")]);
        let resolved = with_default_replicated_mounts(&declared, &["sharedzone".to_string()]);
        assert_eq!(
            resolved.get(a2a::A2A_INBOX_BASE).map(|d| d.zone.as_str()),
            Some("other-zone"),
            "the operator said where /agents goes; injection must not move it"
        );
        // …while the prefixes they did NOT mention are still filled in.
        assert_eq!(
            resolved
                .get(a2a::CONVERSATIONS_BASE)
                .map(|d| d.zone.as_str()),
            Some("sharedzone"),
        );
    }

    /// `resolve_api_key_secret` under TLS — the (persisted-file, env) decision.
    /// The file is the secret (stability, like the persisted CA); a home that
    /// holds no file takes the env, used READ-ONLY; neither ⇒ `None`. Env
    /// passed as a param, so no process-env mutation (no parallel-test
    /// flakiness).
    #[test]
    fn resolve_api_key_secret_tls_plane() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path();
        let secret_file = p.join("api-key-secret");

        // 1. Neither file nor env ⇒ None, and nothing is written.
        assert_eq!(resolve_api_key_secret(p, false, None), None);
        assert!(!secret_file.exists(), "None case must not create the file");

        // 2. No file + env ⇒ returns env, and is READ-ONLY: nothing is written.
        //    An offline `auth mint` passes a throwaway secret; persisting it would
        //    flip a later daemon boot's auth posture (the joiner-restart regress).
        assert_eq!(
            resolve_api_key_secret(p, false, Some("from-env".into())).as_deref(),
            Some("from-env")
        );
        assert!(
            !secret_file.exists(),
            "resolve must be read-only — env must not be persisted"
        );

        // 3. File present ⇒ file WINS even if env differs — keys minted under the
        //    persisted secret must keep resolving; env cannot silently rotate it.
        //    In production the CA holder's start or enrollment writes the file;
        //    seed it directly here.
        std::fs::write(&secret_file, "from-file\n").expect("seed persisted secret");
        assert_eq!(
            resolve_api_key_secret(p, false, Some("different-env".into())).as_deref(),
            Some("from-file")
        );

        // 4. Empty env is treated as unset.
        let empty = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            resolve_api_key_secret(empty.path(), false, Some(String::new())),
            None
        );
    }

    /// `resolve_api_key_secret` under `--no-tls` — the secret is the env and
    /// nothing else. A home that also ran with TLS holds that plane's
    /// `api-key-secret`; a plaintext start resolves exactly as a home without
    /// the file does, so it serves open without the env and authenticates
    /// under the env's value with it.
    #[test]
    fn resolve_api_key_secret_no_tls_plane() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path();
        let secret_file = p.join("api-key-secret");
        std::fs::write(&secret_file, "tls-plane-secret\n").expect("seed the TLS plane's secret");

        // 1. The TLS plane's file alone ⇒ None: this start has no `sk-` plane.
        assert_eq!(resolve_api_key_secret(p, true, None), None);

        // 2. Env ⇒ the env's value, whatever the TLS plane's file holds.
        assert_eq!(
            resolve_api_key_secret(p, true, Some("from-env".into())).as_deref(),
            Some("from-env")
        );

        // 3. Empty env is treated as unset.
        assert_eq!(resolve_api_key_secret(p, true, Some(String::new())), None);

        // 4. A home that holds no TLS directory resolves the same way.
        let fresh = tempfile::tempdir().expect("tempdir");
        let absent = fresh.path().join("tls");
        assert_eq!(resolve_api_key_secret(&absent, true, None), None);
        assert_eq!(
            resolve_api_key_secret(&absent, true, Some("from-env".into())).as_deref(),
            Some("from-env")
        );

        // 5. The file stays the TLS plane's secret: the same directory resolves
        //    to it once the transport is TLS, and to the env's value under
        //    `--no-tls`, so the two planes hold separate secrets side by side.
        assert_eq!(
            resolve_api_key_secret(p, false, Some("from-env".into())).as_deref(),
            Some("tls-plane-secret")
        );
        assert_eq!(
            std::fs::read_to_string(&secret_file).expect("read the TLS plane's secret"),
            "tls-plane-secret\n",
            "a plaintext resolution leaves the TLS plane's file as it found it"
        );
    }

    /// The founder-side CA issuer: the node-only gate refuses a caller that
    /// is not a cluster node (no cert, or an agent cert — an agent is a pure
    /// identity and must never mint agents), and the happy path signs a real
    /// cluster-CA agent cert and records the agent with cluster-wide uniqueness.
    /// Exercises the SAME units the offline CLI and the remote MintAgent RPC
    /// drive, without a live daemon.
    #[tokio::test]
    async fn founder_ca_issuer_gates_to_nodes_and_signs() {
        use nexus_raft::ca_issuer::CaIssuer;
        use nexus_raft::transport::{generate_agent_cert, generate_node_cert, generate_zone_ca};

        // A real cluster CA on disk — the minter reads ca.pem + ca-key.pem.
        let (ca_pem, ca_key_pem) = generate_zone_ca("root").expect("ca");
        let dir = tempfile::tempdir().expect("tempdir");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(tls_dir.join("ca.pem"), &ca_pem).unwrap();
        std::fs::write(tls_dir.join("ca-key.pem"), &ca_key_pem).unwrap();

        let store: Arc<dyn AuthKeyStore> = Arc::new(MemStore::default());
        let minter = FounderCaIssuer {
            store,
            tls_dir,
            data_dir: dir.path().to_path_buf(),
            // This test exercises the node gate on `mint`; session minting is
            // unbound, which is exactly the closed default.
            session_allow: nexus_raft::session_mint_allow_store::new_session_mint_allow_slot(),
            replica_store: crate::replica_rpc::new_store_slot(),
            peer_verifier: test_peer_verifier(&ca_pem),
        };

        let der = |p: &[u8]| ::pem::parse(p).unwrap().contents().to_vec();
        let (node_cert, _k) =
            generate_node_cert(7, "root", &ca_pem, &ca_key_pem, &[], Some("box")).unwrap();
        let (agent_cert, _k2) = generate_agent_cert("intruder", &ca_pem, &ca_key_pem).unwrap();

        // No client cert ⇒ refused.
        assert!(minter.mint(None, "w1", "w1", false).await.is_err());

        // An agent cert ⇒ refused: an agent cannot mint further agents.
        // (Match rather than `expect_err`: `AgentBundle` holds a private key, so
        // it deliberately derives no `Debug` that could `{:?}`-leak the key.)
        let e = match minter.mint(Some(der(&agent_cert)), "w1", "w1", false).await {
            Err(e) => e,
            Ok(_) => panic!("an agent cert must not mint agents"),
        };
        assert!(e.contains("node-only"), "unexpected gate error: {e}");

        // A node cert ⇒ signs a bundle and records the agent.
        let bundle = minter
            .mint(Some(der(&node_cert)), "w1", "w1", false)
            .await
            .expect("a node caller mints");
        assert!(!bundle.cert_pem.is_empty() && !bundle.key_pem.is_empty());
        assert_eq!(bundle.ca_pem, ca_pem, "the bundle ships the cluster CA");
        // The minted cert is a real agent identity chaining to the cluster CA.
        let id =
            transport::peer_identity::from_der(&der(&bundle.cert_pem)).expect("minted cert parses");
        assert_eq!(id.agent_name.as_deref(), Some("w1"));

        // Cluster-wide uniqueness is enforced through the record: a second mint
        // of the same name without --allow-existing is refused.
        let dup = match minter.mint(Some(der(&node_cert)), "w1", "w1", false).await {
            Err(e) => e,
            Ok(_) => panic!("duplicate agent name must be refused"),
        };
        assert!(
            dup.contains("already has an active credential"),
            "unexpected dup error: {dup}"
        );
    }

    #[tokio::test]
    async fn remote_mint_rejects_a_registered_foreign_node() {
        use nexus_raft::ca_issuer::CaIssuer;
        use nexus_raft::transport::{generate_node_cert, generate_zone_ca};
        let (ca, key) = generate_zone_ca("root").unwrap();
        // Same issuer DN, different key: names cannot establish locality.
        let (foreign, foreign_key) = generate_zone_ca("root").unwrap();
        let (foreign_node, _) =
            generate_node_cert(7, "root", &foreign, &foreign_key, &[], None).unwrap();
        let der = |p: &[u8]| ::pem::parse(p).unwrap().into_contents();
        let verifier = test_peer_verifier(&ca);
        verifier
            .get()
            .unwrap()
            .set_foreign_cas(&[lib::transport_primitives::ForeignCaAnchor::new(
                "edge",
                der(&foreign),
            )])
            .unwrap();
        assert!(transport::peer_identity::classify_current_peer_cert(
            &der(&foreign_node),
            &der(&ca),
            &verifier.get().unwrap().foreign_anchors()
        )
        .is_none());
        let directory = tempfile::tempdir().unwrap();
        let tls = directory.path().join("tls");
        std::fs::create_dir(&tls).unwrap();
        std::fs::write(tls.join("ca.pem"), &ca).unwrap();
        std::fs::write(tls.join("ca-key.pem"), &key).unwrap();
        let minter = FounderCaIssuer {
            store: Arc::new(MemStore::default()),
            tls_dir: tls,
            data_dir: directory.path().to_path_buf(),
            session_allow: nexus_raft::session_mint_allow_store::new_session_mint_allow_slot(),
            replica_store: crate::replica_rpc::new_store_slot(),
            peer_verifier: verifier,
        };
        assert!(
            minter
                .mint(
                    Some(der(&foreign_node)),
                    "boundary-victim",
                    "boundary-victim",
                    false
                )
                .await
                .is_err(),
            "registered foreign Node must not receive a local Agent certificate"
        );
    }

    use kernel::hal::auth_key_store::{AuthKeyStore, AuthKeyStoreError};

    /// Renewal is decided by the caller's leaf alone: a CSR claiming another
    /// Node is certified for the caller (the CSR's key, the leaf's identity),
    /// and a caller that is not a current, unrevoked Node of this CA is refused.
    #[tokio::test]
    async fn founder_renews_only_the_calling_node_for_its_own_key() {
        use nexus_raft::ca_issuer::CaIssuer;
        use nexus_raft::transport::{generate_agent_cert, generate_node_cert, generate_zone_ca};
        use x509_parser::prelude::{FromDer, X509Certificate};

        let (ca_pem, ca_key_pem) = generate_zone_ca("root").expect("ca");
        let dir = tempfile::tempdir().expect("tempdir");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(tls_dir.join("ca.pem"), &ca_pem).unwrap();
        std::fs::write(tls_dir.join("ca-key.pem"), &ca_key_pem).unwrap();
        let minter = FounderCaIssuer {
            store: Arc::new(MemStore::default()),
            tls_dir,
            data_dir: dir.path().to_path_buf(),
            session_allow: nexus_raft::session_mint_allow_store::new_session_mint_allow_slot(),
            replica_store: crate::replica_rpc::new_store_slot(),
            peer_verifier: test_peer_verifier(&ca_pem),
        };
        let der = |p: &[u8]| ::pem::parse(p).unwrap().contents().to_vec();
        let (caller, _) = generate_node_cert(
            7,
            "root",
            &ca_pem,
            &ca_key_pem,
            &[],
            Some("DESKTOP-K2PHFNR"),
        )
        .unwrap();

        // Every identity field of the request claims Node 8 of another host.
        let key = rcgen::KeyPair::generate().unwrap();
        let mut claims = rcgen::CertificateParams::new(vec!["attacker.invalid".into()]).unwrap();
        claims.subject_alt_names.push(rcgen::SanType::URI(
            "nexus://zone/root/node/8".try_into().unwrap(),
        ));
        claims
            .distinguished_name
            .push(rcgen::DnType::CommonName, "nexus-zone-root-node-8");
        let csr = claims
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap()
            .into_bytes();
        let renewed = minter.renew_node(Some(der(&caller)), &csr).await.unwrap();
        let named = nexus_raft::transport::local_node_identity(&renewed, &ca_pem).unwrap();
        assert_eq!(named.identity_uri(), "nexus://zone/root/node/7");
        let renewed_der = der(&renewed);
        let (_, leaf) = X509Certificate::from_der(&renewed_der).unwrap();
        assert_eq!(
            leaf.public_key().raw,
            rcgen::PublicKeyData::subject_public_key_info(&key).as_slice(),
            "the certificate binds the CSR's key"
        );
        assert!(!leaf
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .any(|name| format!("{name:?}").contains("attacker.invalid")));

        let refused = |result: std::result::Result<Vec<u8>, String>| match result {
            Err(error) => error,
            Ok(_) => panic!("renewal must be refused"),
        };
        assert!(refused(minter.renew_node(None, &csr).await).contains("mTLS client certificate"));
        let (agent, _) = generate_agent_cert("agent", &ca_pem, &ca_key_pem).unwrap();
        assert!(refused(minter.renew_node(Some(der(&agent)), &csr).await).contains("node-only"));
        let (foreign, foreign_key) = generate_zone_ca("root").unwrap();
        let (outsider, _) =
            generate_node_cert(7, "root", &foreign, &foreign_key, &[], None).unwrap();
        assert!(refused(minter.renew_node(Some(der(&outsider)), &csr).await).contains("node-only"));
        let issuer = rcgen::Issuer::from_ca_cert_pem(
            std::str::from_utf8(&ca_pem).unwrap(),
            rcgen::KeyPair::from_pem(std::str::from_utf8(&ca_key_pem).unwrap()).unwrap(),
        )
        .unwrap();
        let mut lapsed = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        lapsed.subject_alt_names = vec![rcgen::SanType::URI(
            "nexus://zone/root/node/7".try_into().unwrap(),
        )];
        let now = std::time::SystemTime::now();
        let day = std::time::Duration::from_secs(86_400);
        (lapsed.not_before, lapsed.not_after) = ((now - 100 * day).into(), (now - day).into());
        let expired = lapsed
            .signed_by(&rcgen::KeyPair::generate().unwrap(), &issuer)
            .unwrap()
            .pem()
            .into_bytes();
        assert!(refused(minter.renew_node(Some(der(&expired)), &csr).await).contains("node-only"));
        nexus_raft::transport::add_revoked_serial(
            &nexus_raft::transport::revoked_serials_path(dir.path()),
            &nexus_raft::transport::serial_from_cert_pem(&caller).unwrap(),
        )
        .unwrap();
        assert!(refused(minter.renew_node(Some(der(&caller)), &csr).await).contains("revoked"));
    }

    fn test_peer_verifier(ca_pem: &[u8]) -> transport::grpc::ForeignCaVerifierSlot {
        let slot = Arc::new(std::sync::OnceLock::new());
        slot.set(lib::transport_primitives::FederatedClientCertVerifier::new(ca_pem).unwrap())
            .unwrap();
        slot
    }

    /// In-memory `AuthKeyStore` for the minter tests — shared by both so the
    /// "session minting writes nothing" assertion and the agent-mint record
    /// assertions are made against the same store behaviour.
    #[derive(Default)]
    struct MemStore {
        records: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    }
    impl AuthKeyStore for MemStore {
        fn get(&self, k: &str) -> Result<Option<Vec<u8>>, AuthKeyStoreError> {
            Ok(self.records.lock().unwrap().get(k).cloned())
        }
        fn put(&self, k: &str, r: &[u8]) -> Result<(), AuthKeyStoreError> {
            self.records
                .lock()
                .unwrap()
                .insert(k.to_string(), r.to_vec());
            Ok(())
        }
        fn put_if_absent_atomic(&self, k: &str, r: &[u8]) -> Result<bool, AuthKeyStoreError> {
            use std::collections::btree_map::Entry;
            match self.records.lock().unwrap().entry(k.to_string()) {
                Entry::Occupied(_) => Ok(false),
                Entry::Vacant(entry) => {
                    entry.insert(r.to_vec());
                    Ok(true)
                }
            }
        }
        fn delete(&self, k: &str) -> Result<bool, AuthKeyStoreError> {
            Ok(self.records.lock().unwrap().remove(k).is_some())
        }
        fn list(&self) -> Result<Vec<(String, Vec<u8>)>, AuthKeyStoreError> {
            Ok(self
                .records
                .lock()
                .unwrap()
                .iter()
                .map(|(h, r)| (h.clone(), r.clone()))
                .collect())
        }
    }

    /// The session-mint gate: who may ask, and what happens when it cannot tell.
    ///
    /// Runs against a real CA and a live control zone, because the interesting
    /// cases are the refusals and a mocked allow-list would prove nothing about
    /// them. Covers: closed when unarmed, closed for a caller not on the list,
    /// open for one that is, and — the case a naming shortcut would get wrong —
    /// closed for a foreign namesake of an allow-listed local agent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_mint_is_gated_to_the_allow_list_and_fails_closed() {
        use nexus_raft::ca_issuer::CaIssuer;
        use nexus_raft::session_mint_allow_store::{
            new_session_mint_allow_slot, RaftSessionMintAllowStore,
        };
        use nexus_raft::transport::{generate_agent_cert, generate_node_cert, generate_zone_ca};

        let (ca_pem, ca_key_pem) = generate_zone_ca("root").expect("ca");
        let dir = tempfile::tempdir().expect("tempdir");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(tls_dir.join("ca.pem"), &ca_pem).unwrap();
        std::fs::write(tls_dir.join("ca-key.pem"), &ca_key_pem).unwrap();

        let slot = new_session_mint_allow_slot();
        let minter = FounderCaIssuer {
            store: Arc::new(MemStore::default()) as Arc<dyn AuthKeyStore>,
            tls_dir,
            data_dir: dir.path().to_path_buf(),
            session_allow: Arc::clone(&slot),
            replica_store: crate::replica_rpc::new_store_slot(),
            peer_verifier: test_peer_verifier(&ca_pem),
        };
        let der = |p: &[u8]| ::pem::parse(p).unwrap().contents().to_vec();
        let (moss_cert, _k) = generate_agent_cert("moss", &ca_pem, &ca_key_pem).unwrap();
        let (other_cert, _k) = generate_agent_cert("stranger", &ca_pem, &ca_key_pem).unwrap();
        let (node_cert, _k) =
            generate_node_cert(7, "root", &ca_pem, &ca_key_pem, &[], Some("box")).unwrap();

        // Unarmed: closed, not open. This is the state during boot.
        let e = match minter
            .mint_session(Some(der(&moss_cert)), "alice", 3600)
            .await
        {
            Err(e) => e,
            Ok(_) => panic!("an unarmed allow-list must not mint"),
        };
        assert!(e.contains("not available"), "unexpected unarmed error: {e}");

        // Arm it against a live control zone.
        let tmp = tempfile::tempdir().unwrap();
        let registry = nexus_raft::raft::ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        let runtime = tokio::runtime::Handle::current();
        let node = registry.create_zone("root", &runtime).expect("zone");
        node.campaign().await.expect("campaign");
        let allow = Arc::new(RaftSessionMintAllowStore::new(node, runtime));
        *slot.write() = Some(Arc::clone(&allow));

        // Armed but empty: still closed.
        assert!(
            minter
                .mint_session(Some(der(&moss_cert)), "alice", 3600)
                .await
                .is_err(),
            "an empty allow-list permits nobody"
        );

        allow.allow("moss").expect("allow moss");

        // Not on the list ⇒ refused, and the message names the caller.
        let e = match minter
            .mint_session(Some(der(&other_cert)), "alice", 3600)
            .await
        {
            Err(e) => e,
            Ok(_) => panic!("a caller off the list must not mint"),
        };
        assert!(e.contains("stranger"), "unexpected refusal: {e}");

        // A node cert is not an agent caller — this door is for agents; a node
        // holds the CA and mints directly.
        assert!(
            minter
                .mint_session(Some(der(&node_cert)), "alice", 3600)
                .await
                .is_err(),
            "a node presents no agent identity to match against the list"
        );

        // No client cert at all ⇒ refused.
        assert!(minter.mint_session(None, "alice", 3600).await.is_err());

        // On the list ⇒ a session credential for the named owner.
        let bundle = minter
            .mint_session(Some(der(&moss_cert)), "alice", 3600)
            .await
            .expect("an allow-listed caller mints");
        let id = transport::peer_identity::from_der(&der(&bundle.cert_pem))
            .expect("the minted cert parses");
        assert_eq!(id.owner.as_deref(), Some("alice"), "bound to its owner");
        assert!(
            id.agent_name
                .as_deref()
                .is_some_and(|n| n.starts_with("session-")),
            "a session subject, got {:?}",
            id.agent_name
        );
        assert_eq!(id.node_id, None, "a session credential is never a node");

        // Two mints never share a subject: one session, one identity.
        let second = minter
            .mint_session(Some(der(&moss_cert)), "alice", 3600)
            .await
            .expect("mints again");
        let id2 = transport::peer_identity::from_der(&der(&second.cert_pem)).unwrap();
        assert_ne!(id.agent_name, id2.agent_name, "subjects must not repeat");

        // Renewal has no caller-selected owner or subject. The original key
        // proves continuity and binds the proof to this minter's TLS identity.
        let issued_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let message = nexus_raft::transport::session_renewal_message(
            &der(&bundle.cert_pem),
            &der(&moss_cert),
            300,
            issued_at,
        );
        let proof = lib::transport_primitives::authorship::sign(&message, &bundle.key_pem).unwrap();
        let renewal = || nexus_raft::ca_issuer::SessionRenewal {
            cert_pem: &bundle.cert_pem,
            validity_secs: 300,
            issued_at_unix_ms: issued_at,
            proof: &proof,
        };
        let renewed = minter
            .renew_session(Some(der(&moss_cert)), renewal())
            .await
            .expect("renewal");
        assert_eq!(renewed.subject_id, bundle.subject_id);
        let renewed_id = transport::peer_identity::from_der(&der(&renewed.cert_pem)).unwrap();
        assert_eq!(renewed_id.owner, id.owner);
        assert_eq!(renewed_id.agent_name, id.agent_name);
        assert_owner_runtime_renewal(&minter, &moss_cert, &ca_pem, &ca_key_pem).await;
        assert_ne!(renewed.key_pem, bundle.key_pem);
        assert_ne!(
            nexus_raft::transport::serial_from_cert_pem(&renewed.cert_pem).unwrap(),
            nexus_raft::transport::serial_from_cert_pem(&bundle.cert_pem).unwrap()
        );
        assert!(minter
            .renew_session(Some(der(&other_cert)), renewal())
            .await
            .is_err());
        assert!(minter.renew_session(None, renewal()).await.is_err());
        minter
            .revoke_cert(Some(der(&moss_cert)), &bundle.cert_pem)
            .await
            .unwrap();
        assert!(
            minter
                .renew_session(Some(der(&moss_cert)), renewal())
                .await
                .is_err(),
            "revoked key cannot renew"
        );
        let revoked_path = nexus_raft::transport::revoked_serials_path(&minter.data_dir);
        std::fs::write(&revoked_path, "invalid-base64!\n").unwrap();
        // A separate, valid credential must also fail when revocation truth
        // cannot be read.
        let message = nexus_raft::transport::session_renewal_message(
            &der(&renewed.cert_pem),
            &der(&moss_cert),
            300,
            issued_at,
        );
        let renewed_proof =
            lib::transport_primitives::authorship::sign(&message, &renewed.key_pem).unwrap();
        assert!(
            minter
                .renew_session(
                    Some(der(&moss_cert)),
                    nexus_raft::ca_issuer::SessionRenewal {
                        cert_pem: &renewed.cert_pem,
                        validity_secs: 300,
                        issued_at_unix_ms: issued_at,
                        proof: &renewed_proof,
                    }
                )
                .await
                .is_err(),
            "malformed revocation state refuses issuance"
        );

        std::fs::write(&revoked_path, "").unwrap();
        minter
            .revoke_cert(Some(der(&moss_cert)), &moss_cert)
            .await
            .unwrap();
        let revoked_caller = match minter
            .mint_session(Some(der(&moss_cert)), "alice", 300)
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("a revoked minter must not issue credentials"),
        };
        assert!(revoked_caller.contains("revoked caller"));

        // Minting wrote nothing to the auth store: a uuid subject needs no
        // uniqueness record and an expiring credential is not a durable fact.
        assert!(
            minter.store.list().expect("list").is_empty(),
            "session minting must not persist per-session state"
        );
    }

    async fn assert_owner_runtime_renewal(
        minter: &FounderCaIssuer,
        caller: &[u8],
        ca: &[u8],
        ca_key: &[u8],
    ) {
        use lib::transport_primitives::{authorship, replica_node_id_from_x509};
        use nexus_raft::ca_issuer::{CaIssuer, SessionRenewal};
        use x509_parser::prelude::*;
        for node_id in [None, Some(19)] {
            let (cert, key) = if let Some(node) = node_id {
                nexus_raft::transport::generate_user_replica_cert(
                    "session-runtime-renewal",
                    "alice",
                    node,
                    300,
                    ca,
                    ca_key,
                )
                .unwrap()
            } else {
                nexus_raft::transport::generate_user_runtime_cert(
                    "session-runtime-renewal",
                    "alice",
                    300,
                    ca,
                    ca_key,
                )
                .unwrap()
            };
            let der = ::pem::parse(&cert).unwrap();
            let caller_der = ::pem::parse(caller).unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let proof = authorship::sign(
                &nexus_raft::transport::session_renewal_message(
                    der.contents(),
                    caller_der.contents(),
                    300,
                    now,
                ),
                &key,
            )
            .unwrap();
            let renewed = minter
                .renew_session(
                    Some(caller_der.into_contents()),
                    SessionRenewal {
                        cert_pem: &cert,
                        validity_secs: 300,
                        issued_at_unix_ms: now,
                        proof: &proof,
                    },
                )
                .await;
            if node_id.is_some() {
                assert!(
                    matches!(renewed, Err(ref error) if error == "replica renewal requires current allocation authority"),
                    "ordinary session renewal must not bypass replica allocation authority"
                );
                continue;
            }
            let renewed = renewed.unwrap();
            let der = ::pem::parse(&renewed.cert_pem).unwrap();
            let (_, leaf) = X509Certificate::from_der(der.contents()).unwrap();
            assert_eq!(replica_node_id_from_x509(&leaf).unwrap(), node_id);
            let peer = transport::peer_identity::classify_peer_cert_pem(&renewed.cert_pem, ca, &[])
                .unwrap();
            assert_eq!(peer.owner.as_deref(), Some("alice"));
            assert_eq!(peer.agent_name.as_deref(), Some("session-runtime-renewal"));
            assert!(!peer.is_cluster_node());
            assert_ne!(renewed.key_pem, key);
            assert_ne!(renewed.cert_pem, cert);
        }
    }

    /// Revoking takes the certificate, because a session credential is never
    /// written to disk and its holder is the only party with the serial.
    ///
    /// The case worth the test is the refusal: a certificate from a CA we do
    /// not trust must not be recordable. Without that check this RPC is an
    /// unauthenticated way to fill the CRL, and a CRL anyone can flood is a
    /// denial of service against every credential checked against it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revoking_records_serial_and_expiry_but_only_for_our_own_ca() {
        use nexus_raft::ca_issuer::CaIssuer;
        use nexus_raft::session_mint_allow_store::new_session_mint_allow_slot;
        use nexus_raft::transport::{generate_agent_cert, generate_node_cert, generate_zone_ca};

        let (ca_pem, ca_key_pem) = generate_zone_ca("root").expect("ca");
        let dir = tempfile::tempdir().expect("tempdir");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(tls_dir.join("ca.pem"), &ca_pem).unwrap();
        std::fs::write(tls_dir.join("ca-key.pem"), &ca_key_pem).unwrap();

        let minter = FounderCaIssuer {
            store: Arc::new(MemStore::default()) as Arc<dyn AuthKeyStore>,
            tls_dir,
            data_dir: dir.path().to_path_buf(),
            session_allow: new_session_mint_allow_slot(),
            replica_store: crate::replica_rpc::new_store_slot(),
            peer_verifier: test_peer_verifier(&ca_pem),
        };
        let der = |p: &[u8]| ::pem::parse(p).unwrap().contents().to_vec();
        let (node_cert, _k) =
            generate_node_cert(7, "root", &ca_pem, &ca_key_pem, &[], Some("box")).unwrap();
        let (victim_pem, _k) = generate_agent_cert("doomed", &ca_pem, &ca_key_pem).unwrap();

        // A certificate signed by a CA that is not ours: refused, and nothing
        // is written.
        let (other_ca, other_key) = generate_zone_ca("elsewhere").unwrap();
        let (foreign_pem, _k) = generate_agent_cert("outsider", &other_ca, &other_key).unwrap();
        let e = minter
            .revoke_cert(Some(der(&node_cert)), &foreign_pem)
            .await
            .expect_err("a foreign certificate must not be recordable");
        assert!(e.contains("does not chain"), "unexpected error: {e}");

        let path = nexus_raft::transport::revoked_serials_path(dir.path());
        assert!(
            nexus_raft::transport::read_revoked_entries(&path).is_empty(),
            "a refused revocation must write nothing"
        );

        // Ours: recorded, with the expiry read off the certificate.
        minter
            .revoke_cert(Some(der(&node_cert)), &victim_pem)
            .await
            .expect("a node caller revokes one of our certificates");

        let entries = nexus_raft::transport::read_revoked_entries(&path);
        assert_eq!(entries.len(), 1, "exactly one entry");
        let expected_serial = nexus_raft::transport::serial_from_cert_pem(&victim_pem).unwrap();
        assert_eq!(entries[0].serial, expected_serial);
        assert_eq!(
            entries[0].not_after_unix,
            transport::peer_identity::not_after_unix_from_pem(&victim_pem),
            "the expiry recorded is the one the CA signed"
        );

        // Revoking again is a success: the end state is what was asked for.
        minter
            .revoke_cert(Some(der(&node_cert)), &victim_pem)
            .await
            .expect("revoking twice is not an error");
        assert_eq!(
            nexus_raft::transport::read_revoked_entries(&path).len(),
            1,
            "and does not duplicate the entry"
        );

        // No client certificate ⇒ refused by both gates.
        assert!(minter.revoke_cert(None, &victim_pem).await.is_err());
    }

    /// The node that holds the cluster CA key provisions the durable api-key
    /// secret; a node without the key leaves the dir as it found it, resume is
    /// a no-op, and an operator env is persisted verbatim. The gate is the
    /// `ca-key.pem` beside the secret, so each case seeds the dir the way the
    /// TLS bootstrap or an enrollment leaves it.
    #[test]
    fn provision_api_key_secret_follows_the_ca_key() {
        // An enrolled joiner holds `ca.pem` and its node cert ⇒ skip; nothing
        // written.
        let joiner = tempfile::tempdir().expect("tempdir");
        std::fs::write(joiner.path().join("ca.pem"), "ca").expect("seed ca.pem");
        std::fs::write(joiner.path().join("node.pem"), "node").expect("seed node.pem");
        assert!(
            !provision_api_key_secret(joiner.path(), None).expect("provision"),
            "a node without the CA key inherits the secret over enrollment"
        );
        assert!(!joiner.path().join("api-key-secret").exists());

        // A dir the TLS bootstrap has yet to fill ⇒ skip; nothing created.
        let unopened = tempfile::tempdir().expect("tempdir");
        let absent = unopened.path().join("tls");
        assert!(
            !provision_api_key_secret(&absent, Some("operator-secret".into())).expect("provision")
        );
        assert!(!absent.exists());

        // CA holder + no env ⇒ mint a random 128-bit secret.
        let fdir = tempfile::tempdir().expect("tempdir");
        let ftls = fdir.path();
        std::fs::write(ftls.join("ca-key.pem"), "ca-key").expect("seed ca-key.pem");
        assert!(
            provision_api_key_secret(ftls, None).expect("provision"),
            "the CA holder with no secret must mint one"
        );
        let minted = std::fs::read_to_string(ftls.join("api-key-secret")).expect("read");
        assert_eq!(minted.len(), 32, "random secret is 32 hex chars (128 bits)");
        assert!(minted.chars().all(|c| c.is_ascii_hexdigit()));

        // Resume: a secret already exists ⇒ no-op; value preserved, env ignored.
        assert!(
            !provision_api_key_secret(ftls, Some("different".into())).expect("provision"),
            "existing secret must be preserved on resume"
        );
        assert_eq!(
            std::fs::read_to_string(ftls.join("api-key-secret")).expect("read"),
            minted
        );

        // BYO: CA holder + env, no prior secret ⇒ env value persisted verbatim.
        let bdir = tempfile::tempdir().expect("tempdir");
        let btls = bdir.path();
        std::fs::write(btls.join("ca-key.pem"), "ca-key").expect("seed ca-key.pem");
        assert!(provision_api_key_secret(btls, Some("operator-secret".into())).expect("provision"));
        assert_eq!(
            std::fs::read_to_string(btls.join("api-key-secret")).expect("read"),
            "operator-secret"
        );

        // What a CA holder provisions is what its TLS starts resolve, whatever
        // the env holds afterwards — and a plaintext start of the same home
        // resolves from the env alone.
        assert_eq!(
            resolve_api_key_secret(btls, false, None).as_deref(),
            Some("operator-secret")
        );
        assert_eq!(resolve_api_key_secret(btls, true, None), None);
    }

    /// The transport-observer's relay data-privacy caution is a WARN under the
    /// `transport_observer` target. When `RUST_LOG` is unset the daemon builds
    /// its filter from [`DEFAULT_LOG_FILTER`]; an `EnvFilter` sends any target
    /// with no matching directive to ERROR, which would silently swallow that
    /// WARN and defeat the privacy signal. This exercises the real filter
    /// (not the directive string) and asserts the WARN survives while a
    /// directive-less dependency's INFO does not.
    #[test]
    fn default_filter_admits_transport_observer_warn() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::layer::SubscriberExt;

        // Capture the (target, level) of every event that clears the filter.
        struct Capture(Arc<Mutex<Vec<(String, tracing::Level)>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Capture {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let m = event.metadata();
                self.0
                    .lock()
                    .unwrap()
                    .push((m.target().to_string(), *m.level()));
            }
        }

        // Local copy for the runtime assertion comparisons below. The
        // `target:` positions in the macros must stay a const path (tracing
        // builds each callsite's metadata in a `static`), so they reference
        // the const directly rather than this binding.
        let target = contracts::constants::TRANSPORT_OBSERVER_LOG_TARGET;
        let seen = Arc::new(Mutex::new(Vec::new()));
        // EnvFilter installed as a layer filters events for the whole registry.
        // Exercise the *folded* default (base + privacy-critical directives),
        // proving the fold — not a hardcoded literal — admits the WARN.
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::new(default_log_filter()))
            .with(Capture(seen.clone()));

        tracing::subscriber::with_default(subscriber, || {
            // must survive
            tracing::warn!(target: contracts::constants::TRANSPORT_OBSERVER_LOG_TARGET, "relay caution");
            // below warn → dropped
            tracing::info!(target: contracts::constants::TRANSPORT_OBSERVER_LOG_TARGET, "chatter");
            tracing::info!(target: "nexusd_cluster", "boot"); // explicit info → survives
            tracing::info!(target: "nexus_cluster", "library boot");
            tracing::info!(target: "some_unlisted_dep", "noise"); // no directive → ERROR default → dropped
        });

        let seen = seen.lock().unwrap();
        for runtime in ["nexus_cluster", "nexusd_cluster"] {
            assert!(
                seen.iter()
                    .any(|(t, l)| t == runtime && *l == tracing::Level::INFO),
                "runtime startup must clear the default filter for {runtime}, saw: {seen:?}",
            );
        }
        assert!(
            seen.iter()
                .any(|(t, l)| t == target && *l == tracing::Level::WARN),
            "privacy WARN must clear the default filter, saw: {seen:?}",
        );
        assert!(
            !seen
                .iter()
                .any(|(t, l)| t == target && *l == tracing::Level::INFO),
            "the privacy target's INFO is below the warn directive and must stay filtered",
        );
        assert!(
            !seen.iter().any(|(t, _)| t == "some_unlisted_dep"),
            "a target with no directive defaults to ERROR and its INFO must be dropped",
        );
    }

    /// Pin the operator-facing flag name for the join subcommand's
    /// membership-role selector.  Clap derives `--as-role` by default
    /// from the field name `as_role` (snake-to-kebab); the
    /// `long = "as"` override on the field is what gives the natural
    /// `--as voter` / `--as learner` UX the runbook (and every doc /
    /// commit / downstream test in nexus's federation E2E) refers to.
    ///
    /// A regression that drops or renames the `long = "as"` override
    /// would surface here as a clap parse error.
    #[test]
    fn join_cli_accepts_as_voter_and_as_learner_flags() {
        let parsed_voter = Args::try_parse_from([
            "nexusd-cluster",
            "join",
            "host:2126",
            "sharedzone",
            "/shared",
            "--as",
            "voter",
        ])
        .expect("--as voter must parse");
        match parsed_voter.cmd.expect("join cmd") {
            Cmd::Join { as_role, .. } => assert!(matches!(as_role, JoinRole::Voter)),
            other => panic!("expected Join, got {other:?}"),
        }

        let parsed_learner = Args::try_parse_from([
            "nexusd-cluster",
            "join",
            "host:2126",
            "sharedzone",
            "/shared",
            "--as",
            "learner",
        ])
        .expect("--as learner must parse");
        match parsed_learner.cmd.expect("join cmd") {
            Cmd::Join { as_role, .. } => assert!(matches!(as_role, JoinRole::Learner)),
            other => panic!("expected Join, got {other:?}"),
        }

        let parsed_default = Args::try_parse_from([
            "nexusd-cluster",
            "join",
            "host:2126",
            "sharedzone",
            "/shared",
        ])
        .expect("default (no --as) must parse");
        match parsed_default.cmd.expect("join cmd") {
            Cmd::Join { as_role, .. } => assert!(matches!(as_role, JoinRole::Voter)),
            other => panic!("expected Join, got {other:?}"),
        }
    }

    /// Bare `host:port` is the preferred `peer_addr` form — operators
    /// no longer sync opaque `node_id` between peers.  Pins the CLI +
    /// docstring contract that `nexusd-cluster join <addr> <zone>
    /// <path>` alone is a valid invocation.  Legacy `<id>@<addr>` form
    /// stays supported (previous test above), so the two forms MUST
    /// both parse to `Cmd::Join`.
    #[test]
    fn join_accepts_bare_host_port_without_explicit_node_id() {
        // Preferred form — no operator id-lookup ceremony.
        let bare = Args::try_parse_from([
            "nexusd-cluster",
            "join",
            "100.64.0.27:2126",
            "sharedzone",
            "/shared",
        ])
        .expect("bare host:port must parse");
        match bare.cmd.expect("join cmd") {
            Cmd::Join {
                peer_addr,
                remote_zone_id,
                local_path,
                as_role,
                parent_zone,
            } => {
                assert_eq!(peer_addr, "100.64.0.27:2126");
                assert_eq!(remote_zone_id, "sharedzone");
                assert_eq!(local_path, "/shared");
                assert_eq!(parent_zone, "root");
                assert!(matches!(as_role, JoinRole::Voter));
            }
            other => panic!("expected Join, got {other:?}"),
        }

        // Hostname form (Docker-compose network alias) — same shape.
        let by_name = Args::try_parse_from([
            "nexusd-cluster",
            "join",
            "founder:2126",
            "sharedzone",
            "/shared",
        ])
        .expect("bare hostname:port must parse");
        match by_name.cmd.expect("join cmd") {
            Cmd::Join { peer_addr, .. } => assert_eq!(peer_addr, "founder:2126"),
            other => panic!("expected Join, got {other:?}"),
        }
    }

    #[test]
    fn metastore_path_defaults_into_data_dir() {
        let p = resolve_metastore_path(None, std::path::Path::new("/data"));
        assert_eq!(
            p,
            Ok(MetastoreMode::Durable(PathBuf::from(
                "/data/metastore.redb"
            )))
        );
    }

    #[test]
    fn metastore_path_flag_overrides() {
        let p = resolve_metastore_path(
            Some(std::path::Path::new("/elsewhere/ms.redb")),
            std::path::Path::new("/data"),
        );
        assert_eq!(
            p,
            Ok(MetastoreMode::Durable(PathBuf::from("/elsewhere/ms.redb")))
        );
    }

    #[test]
    fn metastore_path_relative_flag_resolves_against_data_dir() {
        // A cwd-relative store would silently re-anchor when a wrapper
        // changes the working directory — relative overrides must pin
        // to the data dir instead.
        let p = resolve_metastore_path(
            Some(std::path::Path::new("custom/ms.redb")),
            std::path::Path::new("/data"),
        );
        assert_eq!(
            p,
            Ok(MetastoreMode::Durable(PathBuf::from(
                "/data/custom/ms.redb"
            )))
        );
    }

    #[test]
    fn metastore_path_ephemeral_literal_opts_out() {
        assert_eq!(
            resolve_metastore_path(
                Some(std::path::Path::new("ephemeral")),
                std::path::Path::new("/data")
            ),
            Ok(MetastoreMode::Ephemeral)
        );
    }

    #[test]
    fn metastore_path_empty_flag_fails_closed() {
        // Empty usually means broken templating / unset secret — silently
        // booting ephemeral would reintroduce the #4343 data loss.
        assert!(resolve_metastore_path(
            Some(std::path::Path::new("")),
            std::path::Path::new("/data")
        )
        .is_err());
        assert!(resolve_metastore_path(
            Some(std::path::Path::new("   ")),
            std::path::Path::new("/data")
        )
        .is_err());
    }

    /// Every retired name is refused, and the refusal names its replacement.
    ///
    /// Asserted over the table rather than over one hand-picked name, so a name
    /// added to `RETIRED_ENV_VARS` without a usable replacement string fails
    /// here instead of shipping a refusal that tells the operator nothing.
    ///
    /// Serialized by `env_guard` with the other env-mutating tests in this
    /// module: `std::env::set_var` is process-global and these run in parallel.
    #[test]
    fn every_retired_env_var_is_refused_with_its_replacement() {
        let _guard = env_guard();
        for (name, replacement) in RETIRED_ENV_VARS {
            assert!(
                !replacement.is_empty(),
                "{name} must say what replaced it; a bare refusal strands the operator"
            );
            std::env::remove_var(name);
            assert!(
                refuse_retired_env_vars().is_ok(),
                "{name} unset must not trip the guard"
            );

            std::env::set_var(name, "sharedzone");
            let err = refuse_retired_env_vars()
                .expect_err("a retired name that is SET must refuse the boot")
                .to_string();
            std::env::remove_var(name);

            assert!(err.contains(name), "refusal must name the variable: {err}");
            assert!(
                err.contains(replacement),
                "refusal must carry the migration for {name}: {err}"
            );
        }
    }

    /// An empty or `0` value is someone clearing the variable, not declaring
    /// intent — refusing that would make `FOO= cmd` impossible to use as an
    /// unset.
    #[test]
    fn a_cleared_retired_env_var_does_not_refuse() {
        let _guard = env_guard();
        let (name, _) = RETIRED_ENV_VARS[0];
        for cleared in ["", "0"] {
            std::env::set_var(name, cleared);
            let result = refuse_retired_env_vars();
            std::env::remove_var(name);
            assert!(
                result.is_ok(),
                "{name}={cleared:?} is a clear, not a declaration"
            );
        }
    }

    /// Refused and timed-out must not be confusable: they send the operator to
    /// opposite places (a process vs a filter), and conflating them is what the
    /// first version of this did.
    #[test]
    fn a_connect_failure_is_diagnosed_by_its_real_kind() {
        use std::io::ErrorKind;

        let refused = enrollment_failure(
            "100.64.0.27:2126",
            "100.64.0.27:2127",
            EnrollmentBlock::Connect(ErrorKind::ConnectionRefused),
        )
        .to_string();
        assert!(
            refused.contains("REFUSED") && refused.contains("--accept-enrollments"),
            "a refusal is a process problem and must say so: {refused}"
        );
        assert!(
            !refused.contains("DROPPED") && !refused.contains("firewall"),
            "a refusal must NOT point at the firewall — that is the other \
             branch, and sending someone there costs the most time: {refused}"
        );

        let timed_out = enrollment_failure(
            "100.64.0.27:2126",
            "100.64.0.27:2127",
            EnrollmentBlock::Connect(ErrorKind::TimedOut),
        )
        .to_string();
        assert!(
            timed_out.contains("DROPPED") && timed_out.contains("fixed offset"),
            "a timeout is a filter problem and must name the port offset: {timed_out}"
        );
        assert!(
            !timed_out.contains("not running"),
            "a timeout must NOT blame the process: {timed_out}"
        );
    }

    /// A connect that SUCCEEDED means the network is exonerated, so the message
    /// must neither mention the firewall nor send the reader to the far
    /// operator — both would be misdirection.
    #[test]
    fn a_handshake_failure_exonerates_the_network() {
        let msg = enrollment_failure(
            "100.64.0.27:2126",
            "100.64.0.27:2127",
            EnrollmentBlock::Handshake("CA fingerprint mismatch".into()),
        )
        .to_string();
        assert!(
            msg.contains("ACCEPTED") && msg.contains("token"),
            "a post-connect failure points at the token: {msg}"
        );
        assert!(
            !msg.contains("0.0.0.0") && !msg.contains("firewall"),
            "the far-operator / firewall advice is misdirection once the port \
             answered: {msg}"
        );
    }

    /// Every branch names the derived port AND where it came from, because an
    /// operator who never typed `2127` can read it as a bug in the tool.
    #[test]
    fn every_enrollment_failure_shows_the_derived_port_and_its_source() {
        use std::io::ErrorKind;
        for block in [
            EnrollmentBlock::Unresolved,
            EnrollmentBlock::Connect(ErrorKind::ConnectionRefused),
            EnrollmentBlock::Connect(ErrorKind::TimedOut),
            EnrollmentBlock::Connect(ErrorKind::PermissionDenied),
            EnrollmentBlock::Handshake("boom".into()),
        ] {
            let msg = enrollment_failure("100.64.0.27:2126", "100.64.0.27:2127", block).to_string();
            assert!(
                msg.contains("100.64.0.27:2127") && msg.contains("100.64.0.27:2126"),
                "must show the derived target AND its source: {msg}"
            );
        }
    }

    /// The probe classifies against REAL sockets, which is the gap that let the
    /// string-matching version ship broken.
    ///
    /// Only the two environment-independent outcomes are asserted. A closed
    /// local port is deliberately NOT asserted to be `ConnectionRefused`: on
    /// this project's own Windows box, behind a TUN VPN, it comes back
    /// `TimedOut`, because that stack drops rather than resets. That is a fact
    /// about hosts, not a flake — and it is why the timeout branch of
    /// `enrollment_failure` tells the reader a timeout is not conclusive.
    #[test]
    fn the_probe_classifies_real_sockets() {
        let listening = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listening.local_addr().expect("addr");
        assert!(
            matches!(
                probe_enrollment_port(&addr.to_string(), std::time::Duration::from_secs(2)),
                EnrollmentBlock::Handshake(_)
            ),
            "a listening port must classify as reachable"
        );

        // A closed port is one of the two drop/reset outcomes, never reachable
        // and never a resolution failure — that much holds on every host.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let a = l.local_addr().expect("addr");
            drop(l);
            a
        };
        let got = probe_enrollment_port(&closed.to_string(), std::time::Duration::from_secs(2));
        assert!(
            matches!(
                got,
                EnrollmentBlock::Connect(
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
                )
            ),
            "a closed port must be a connect failure, got {got:?}"
        );
    }

    /// A target that cannot even be parsed into an address is `Unresolved`.
    ///
    /// Asserted with a syntactically invalid target rather than a bogus
    /// hostname: this box's DNS answers NXDOMAIN with a fake address (Clash
    /// fake-ip + TUN), so `no-such-host.invalid:2127` actually RESOLVES and
    /// connects here. A test that relied on DNS failing would pass only on
    /// machines without a hijacking resolver.
    #[test]
    fn an_unparseable_target_is_named_as_unresolved() {
        for target in ["no-port-at-all", "", "100.64.0.27:not-a-port"] {
            assert_eq!(
                probe_enrollment_port(target, std::time::Duration::from_secs(2)),
                EnrollmentBlock::Unresolved,
                "{target:?} cannot become a socket address"
            );
        }
    }

    /// An agent bundle's private key is owner-only.
    ///
    /// The case a cross-machine bring-up found by hand: `agent-key.pem` came out
    /// `0644`, readable by every local user, because this writer used a bare
    /// `std::fs::write` while other key writers each rolled their own `0600`.
    ///
    /// Only the key is asserted. The cert's mode follows the process umask, so
    /// pinning it would make this test fail on a box with `umask 077` for a
    /// reason that has nothing to do with this code.
    #[cfg(unix)]
    #[test]
    fn an_agent_bundle_key_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let td = tempfile::tempdir().expect("tempdir");
        let dir = write_agent_bundle(td.path(), "aurora", b"CERT", b"KEY", b"CA").expect("bundle");
        let mode = std::fs::metadata(dir.join("agent-key.pem"))
            .expect("agent-key.pem")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "the private key must be owner-only, got {mode:o}"
        );
    }

    #[test]
    fn wire_durable_metastore_creates_redb_in_data_dir() {
        let td = tempfile::tempdir().expect("tempdir");
        let kernel = Kernel::new();
        let wired = wire_durable_metastore(&kernel, None, td.path()).expect("wire");
        let expect = td.path().join("metastore.redb");
        assert_eq!(wired, Some(expect.clone()));
        assert!(expect.is_file(), "durable redb must exist on disk");
        kernel.release_metastores();
    }

    #[test]
    fn wire_durable_metastore_creates_missing_parent_dirs() {
        let td = tempfile::tempdir().expect("tempdir");
        let nested = td.path().join("deep/nested/ms.redb");
        let kernel = Kernel::new();
        let wired =
            wire_durable_metastore(&kernel, Some(nested.as_path()), td.path()).expect("wire");
        assert_eq!(wired, Some(nested.clone()));
        assert!(nested.is_file());
        kernel.release_metastores();
    }

    #[test]
    fn wire_durable_metastore_empty_env_refuses_to_boot() {
        let td = tempfile::tempdir().expect("tempdir");
        let kernel = Kernel::new();
        assert!(
            wire_durable_metastore(&kernel, Some(std::path::Path::new("")), td.path()).is_err()
        );
    }

    #[test]
    fn wire_durable_metastore_ephemeral_keeps_boot_store() {
        let td = tempfile::tempdir().expect("tempdir");
        let kernel = Kernel::new();
        let wired =
            wire_durable_metastore(&kernel, Some(std::path::Path::new("ephemeral")), td.path())
                .expect("wire");
        assert_eq!(wired, None);
        assert!(!td.path().join("metastore.redb").exists());
    }

    #[test]
    fn mount_driver_parses_basic_spec() {
        let spec = parse_mount_driver_spec(
            "local-connector:sharedzone:/cc-tasks/mac:{\"local_root\":\"/host/tasks-mac\"}",
        )
        .expect("valid spec");
        assert_eq!(spec.name, "local-connector");
        assert_eq!(spec.zone_id, "sharedzone");
        assert_eq!(spec.vfs_path, "/cc-tasks/mac");
        assert_eq!(spec.config_json, "{\"local_root\":\"/host/tasks-mac\"}");
    }

    #[test]
    fn mount_driver_preserves_colons_in_json() {
        // JSON object literal has 2 colons inside (key:value pairs); the
        // 4-part splitn must keep them all in `config_json`.
        let raw = "s3-conn:blob-zone:/external/blobs:{\"endpoint\":\"https://s3.example.com:9000\",\"bucket\":\"x\"}";
        let spec = parse_mount_driver_spec(raw).expect("colons in JSON survive split");
        assert_eq!(spec.name, "s3-conn");
        assert_eq!(spec.zone_id, "blob-zone");
        assert_eq!(spec.vfs_path, "/external/blobs");
        assert_eq!(
            spec.config_json,
            "{\"endpoint\":\"https://s3.example.com:9000\",\"bucket\":\"x\"}"
        );
    }

    #[test]
    fn mount_driver_rejects_root_mount_path() {
        // `/` collides with the boot-time PathLocalBackend mount and
        // trips `add_mount`'s `rebind_missing_backends` SSOT branch
        // (the operator's driver would silently re-point every
        // backend-less federation child mount at host fs).
        let err = parse_mount_driver_spec("local-connector:root:/:{\"local_root\":\"/host\"}")
            .unwrap_err();
        assert!(err.contains("reserved for the boot-time"), "got: {err}");
    }

    #[test]
    fn mount_driver_accepts_root_zone_non_root_path() {
        // Root zone with a non-`/` path is the canonical single-node
        // host-fs exposure case — same-canonical routing keeps it
        // local (no federation replication or zone create-on-mount).
        let spec =
            parse_mount_driver_spec("local-connector:root:/tasks:{\"local_root\":\"/host/tasks\"}")
                .expect("root zone is allowed for non-root paths");
        assert_eq!(spec.zone_id, "root");
        assert_eq!(spec.vfs_path, "/tasks");
    }

    #[test]
    fn mount_driver_accepts_separate_zone() {
        // Separate-zone mounts stay first-class — they're how a
        // future cross-node operator-mount substrate will compose.
        let spec = parse_mount_driver_spec(
            "local-connector:my-docs:/files:{\"local_root\":\"/home/me/docs\"}",
        )
        .expect("any non-empty zone name is accepted");
        assert_eq!(spec.zone_id, "my-docs");
        assert_eq!(spec.vfs_path, "/files");
    }

    #[test]
    fn mount_driver_rejects_relative_path() {
        let err = parse_mount_driver_spec("local-connector:myzone:relative/path:{}").unwrap_err();
        assert!(err.contains("must start with '/'"), "got: {err}");
    }

    #[test]
    fn mount_driver_rejects_empty_parts() {
        assert!(parse_mount_driver_spec(":::").is_err());
        assert!(parse_mount_driver_spec("name::/path:config").is_err());
        assert!(parse_mount_driver_spec("name:zone:/path:").is_err());
        assert!(parse_mount_driver_spec("name:zone::config").is_err());
    }

    #[test]
    fn mount_driver_rejects_too_few_parts() {
        assert!(parse_mount_driver_spec("local-connector").is_err());
        assert!(parse_mount_driver_spec("local-connector:myzone").is_err());
        assert!(parse_mount_driver_spec("local-connector:myzone:/path").is_err());
    }

    // ── --advertise-addr decoupling tests (symmetric-peer PR) ────────

    #[test]
    fn advertise_addr_explicit_wins() {
        // Cross-machine federation: advertise pins Tailscale IP
        // independently of OS hostname.
        let resolved = resolve_self_address(
            Some("100.64.0.27:2126"),
            "win",
            2126,
            /* has_remote_peer */ true,
            /* peers */ 1,
        )
        .expect("routable IP advertise is valid");
        assert_eq!(resolved, "100.64.0.27:2126");
    }

    #[test]
    fn advertise_addr_empty_string_falls_back() {
        // Operator templating slip-through (envsubst with unset variable)
        // produces empty string — fall back to hostname:port rather than
        // advertising literal "".
        let resolved = resolve_self_address(Some("   "), "myhost", 9000, false, 0)
            .expect("no peers → any fallback is valid");
        assert_eq!(resolved, "myhost:9000");
    }

    #[test]
    fn advertise_addr_unset_falls_back_to_hostname_port() {
        let resolved = resolve_self_address(None, "single-node", 2126, false, 0)
            .expect("no peers → hostname fallback is valid");
        assert_eq!(resolved, "single-node:2126");
    }

    #[test]
    fn advertise_addr_overrides_distinct_port_from_bind() {
        // operator binds 0.0.0.0:2126 but advertises an externally
        // reachable port (port-forward / load-balancer scenarios).
        let resolved = resolve_self_address(
            Some("public.example.com:443"),
            "internal",
            2126,
            /* has_remote_peer */ true,
            /* peers */ 1,
        )
        .expect("a dotted FQDN warns but is allowed (may resolve on the operator's net)");
        assert_eq!(resolved, "public.example.com:443");
    }

    // ── parent_zone_storage_path tests ────────────────────────────────

    #[test]
    fn parent_zone_storage_path_matches_run_daemon_check() {
        // The join sidecar's "should I bootstrap parent_zone?" gate
        // MUST point at the same path run_daemon uses to detect
        // `data_dir_has_root` — otherwise the two sides of the
        // contract drift and one re-creates state the other expects
        // to load.
        let data_dir = std::path::Path::new("/data");
        assert_eq!(
            parent_zone_storage_path(data_dir, "root"),
            PathBuf::from("/data/root/raft"),
            "parent zone storage path must match the run_daemon \
             data_dir_has_root probe (<data_dir>/<zone>/raft)",
        );
        assert_eq!(
            parent_zone_storage_path(data_dir, "sharedzone"),
            PathBuf::from("/data/sharedzone/raft"),
        );
    }

    // ── --advertise-addr CLI surface tests ────────────────────────────

    #[test]
    fn join_cli_accepts_advertise_addr_flag() {
        // The cross-machine fix flow: operator passes both --hostname
        // (display label) and --advertise-addr (network identity).
        let parsed = Args::try_parse_from([
            "nexusd-cluster",
            "--hostname",
            "macos",
            "--advertise-addr",
            "100.64.0.21:2126",
            "join",
            "host:2126",
            "sharedzone",
            "/shared",
        ])
        .expect("--advertise-addr must parse on join subcommand");
        assert_eq!(
            parsed.common.advertise_addr.as_deref(),
            Some("100.64.0.21:2126"),
            "advertise_addr global flag must be visible to join",
        );
        assert_eq!(
            parsed.common.hostname.as_deref(),
            Some("macos"),
            "hostname stays a separate field, not overloaded",
        );
    }

    #[test]
    fn daemon_cli_accepts_advertise_addr_flag() {
        // Daemon mode (no subcommand) also accepts the global flag.
        // Phase G: `--bootstrap-mode` deleted — the daemon now
        // auto-detects boot semantics from disk / identity / peers /
        // federation-env inputs via `plan_boot_action`.
        let parsed =
            Args::try_parse_from(["nexusd-cluster", "--advertise-addr", "100.64.0.27:2126"])
                .expect("--advertise-addr must parse on daemon mode");
        assert_eq!(
            parsed.common.advertise_addr.as_deref(),
            Some("100.64.0.27:2126"),
        );
    }

    fn common_from(args: &[&str]) -> CommonArgs {
        let mut full = vec!["nexusd-cluster"];
        full.extend_from_slice(args);
        Args::try_parse_from(full).expect("args parse").common
    }

    /// The one-address contract: `--advertise-addr` alone determines the bind
    /// (all interfaces on the advertised port), so the operator never states a
    /// second address. Explicit `--bind-addr` still wins; neither ⇒ the default.
    #[test]
    fn effective_bind_derives_from_advertise_then_honours_explicit_then_default() {
        // Advertise only → bind all interfaces on the advertised port.
        assert_eq!(
            common_from(&["--advertise-addr", "100.64.0.27:2200"]).effective_bind_addr(),
            "0.0.0.0:2200",
        );
        // Explicit --bind-addr wins over the derivation (exotic multi-NIC).
        assert_eq!(
            common_from(&[
                "--advertise-addr",
                "100.64.0.27:2200",
                "--bind-addr",
                "10.0.0.5:9999",
            ])
            .effective_bind_addr(),
            "10.0.0.5:9999",
        );
        // Neither → historical default.
        assert_eq!(common_from(&[]).effective_bind_addr(), DEFAULT_BIND);
    }

    /// The enrollment-port convention is ONE function so both sides agree:
    /// the founder binds `data + 1`, and a joiner derives the same from its
    /// first `--peer`. Guards the `+1` offset and the malformed-input errors.
    #[test]
    fn enroll_port_is_one_above_the_data_port() {
        assert_eq!(
            enroll_port_addr("100.64.0.27:2126").unwrap(),
            "100.64.0.27:2127"
        );
        assert_eq!(enroll_port_addr("0.0.0.0:2200").unwrap(), "0.0.0.0:2201");
        // Composed accessor uses the same convention on the effective bind.
        assert_eq!(
            common_from(&["--advertise-addr", "100.64.0.27:2126"])
                .effective_enroll_addr()
                .unwrap(),
            "0.0.0.0:2127",
        );
        // Malformed inputs are rejected, not silently mis-parsed.
        assert!(enroll_port_addr("no-port").is_err());
        assert!(enroll_port_addr("host:not-a-number").is_err());
        assert!(enroll_port_addr("host:65535").is_err(), "no room for +1");
    }
}
