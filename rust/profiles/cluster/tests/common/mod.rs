//! Shared black-box harness for the `nexus-cluster` e2e integration tests.
//!
//! These tests spawn the REAL `nexusd-cluster` binary (via
//! `CARGO_BIN_EXE_nexusd-cluster`) and drive it over a REAL gRPC channel. A
//! black-box binary+wire test catches what an in-process test structurally
//! can't: clap arg parsing, the boot posture, and the on-the-wire proto
//! contract a foreign client (moss/sudocode) sees. The harness keeps each test
//! a short journey.

#![allow(dead_code)] // each test file uses a different subset

pub mod plugins;
pub mod raft_peer;
pub mod search_plugin;

use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, zone_mount_request::Target as MountTarget,
    zone_runtime_service_client::ZoneRuntimeServiceClient, CallRequest, DeleteRequest,
    GetRuntimeCapabilitiesRequest, GetZoneOperationRequest, IpcPathRequest, MkdirRequest,
    PingRequest, ReadRequest, ReaddirRequest, SetattrRequest, SetattrResponse, StatRequest,
    StatResponse, StreamReadAtRequest, StreamWriteRequest, StreamWriteResponse, WatchRequest,
    WriteRequest, ZoneCreateRequest, ZoneDeprovisionRequest, ZoneJoinRequest, ZoneMountRequest,
    ZoneMutationHeader, ZoneRemoveReplicaRequest, ZoneStatusRequest, ZoneUnmountRequest,
};
use lib::transport_primitives::{AgentCredential, LoadedCredential};
use tonic::transport::Channel;

pub const DT_STREAM: i32 = 4;

/// RUST_LOG for daemons whose readiness is gated on a log line (federation
/// tests): INFO so the `Zone '...' registered` line is emitted, with the noisy
/// gRPC-stack crates pinned to warn. Pass via the daemon env (overrides the
/// spawn default). A caller can still override with `NEXUS_E2E_INHERIT_LOGS`.
pub const LOG_FILTER: &str = "info,h2=warn,hyper=warn,tower=warn,tonic=warn";

/// The daemon's `--allow-storage-upgrade`.
pub const STORAGE_UPGRADE: &str = "NEXUS_ALLOW_STORAGE_UPGRADE";

/// Suites that exercise storage formats the previous release cannot read from
/// start to end. The processes they start may take their stores out of the
/// released format, with the exceptions [`process_upgrades_storage`] names.
/// Every other suite runs as an operator who has not allowed the upgrade runs
/// a node, and names the exceptions where it starts them.
const UPGRADING_SUITES: [&str; 3] = [
    "file_byte_origin",
    "file_member_upgrade",
    "native_reference_metadata",
];

/// Whether this test binary is one of the [`UPGRADING_SUITES`].
pub fn suite_upgrades_storage() -> bool {
    UPGRADING_SUITES.contains(&env!("CARGO_CRATE_NAME"))
}

/// Whether a process started with `env` gets its suite's permission. A node
/// without TLS keeps the released format, because a zone that has left it
/// admits no member there. A test can also keep one daemon in the released
/// format by setting the variable to `false` in `env`.
fn process_upgrades_storage(env: &[(&str, &str)]) -> bool {
    suite_upgrades_storage() && !env.contains(&("NEXUS_NO_TLS", "true"))
}

/// This build's command line, with the suite's storage permission.
pub fn nexusd() -> Command {
    let mut command = Command::new(bin());
    if suite_upgrades_storage() {
        command.env(STORAGE_UPGRADE, "true");
    }
    command
}

/// Path to the built binary — Cargo sets this for the crate's integration tests.
pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nexusd-cluster")
}

/// Record the operator's voting role before a joiner opens its empty Raft disk.
pub fn declare_voter(identity_dir: &std::path::Path, zone: &str) {
    use nexus_raft::identity::{load, persist_zone_intent, IdentityZoneRole};
    let identity = load(identity_dir).expect("read joiner identity");
    persist_zone_intent(identity_dir, &identity, zone, IdentityZoneRole::Voter)
        .expect("declare voter intent");
}

mod ports;
#[allow(unused_imports)] // Each integration test uses a different subset of the harness.
pub use ports::{bind_port, free_port, free_port_pair};

/// Copy a stopped test node or zone volume to a new directory.
pub fn copy_stopped_data(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_stopped_data(&entry.path(), &target);
        } else {
            assert!(kind.is_file());
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[path = "../../../../raft/tests/common/stop_request.rs"]
mod stop_request;

/// The daemon drains for up to ten seconds once it is asked to stop.
const STOP_BUDGET: Duration = Duration::from_secs(30);

/// A spawned `nexusd-cluster`, killed on drop wherever it happens to be;
/// [`Daemon::stop`] asks it to stop first. Reader threads capture
/// stdout+stderr into a shared buffer, so `drain()` can read a refusal's prose
/// and `wait_for_log()` can gate on a readiness line — the only RELIABLE
/// "the zone is registered / ready" signal, since `readdir`/`stat` on a mount
/// point do not distinguish a live federation mount from a root-served empty
/// path (`readdir` returns non-error for any path; `stat` returns not-found for
/// a mount point).
pub struct Daemon {
    child: Child,
    /// Whether the process runs this build. [`Daemon::stop`] depends on it:
    /// this build answers each request the harness can address to one
    /// process, and a released daemon on Windows answers none of them.
    this_build: bool,
    log: Arc<Mutex<String>>,
    /// Handles of the two pipe-reader threads, so a caller that has seen the
    /// child exit can wait for them to finish draining — see [`Daemon::drain_settled`].
    pumps: Vec<std::thread::JoinHandle<()>>,
}

/// Strip ANSI SGR sequences (`ESC [ ... m`) from captured daemon output.
///
/// The daemon writes COLOURED logs, and the colouring lands INSIDE a structured
/// line: `tracing`'s formatter wraps a field name, its `=` and its value in
/// separate escapes, so the bytes between `voter_count` and `2` are not `=`.
/// A gate like `wait_for_log("voter_count=2")` then never matches a line the
/// eye can plainly read in the failure dump -- the most expensive kind of
/// mismatch, because the dump looks like it proves the gate wrong.
///
/// Stripping once, here, is what lets a gate name a FIELD rather than only a
/// prose message. Only SGR is removed; nothing else in the stream moves.
fn strip_ansi(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        // ESC '[' ... 'm' -- consume through the terminator. A truncated tail
        // (the pipe split mid-sequence) simply ends the scan.
        if chars.next() != Some('[') {
            continue;
        }
        for p in chars.by_ref() {
            if p == 'm' {
                break;
            }
        }
    }
    out
}

/// Drain a child pipe into the shared log buffer on a background thread. The
/// thread exits when the pipe closes (the child is killed on `Daemon` drop).
fn pump(
    pipe: Option<impl std::io::Read + Send + 'static>,
    log: Arc<Mutex<String>>,
) -> Option<std::thread::JoinHandle<()>> {
    let pipe = pipe?;
    let mut pipe = pipe;
    Some(std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => log
                    .lock()
                    .unwrap()
                    .push_str(&strip_ansi(&String::from_utf8_lossy(&buf[..n]))),
            }
        }
    }))
}

#[cfg(test)]
mod strip_ansi_tests {
    use super::strip_ansi;

    /// A coloured structured line reads as plain `field=value` afterwards.
    #[test]
    fn sgr_between_a_field_and_its_value_is_removed() {
        let coloured = "\u{1b}[2mvoter_count\u{1b}[0m\u{1b}[2m=\u{1b}[0m2";
        assert_eq!(strip_ansi(coloured), "voter_count=2");
    }

    /// Uncoloured input survives, and a sequence split across a pipe read does
    /// not eat the rest of the buffer.
    #[test]
    fn plain_text_survives_and_a_truncated_sequence_terminates() {
        assert_eq!(
            strip_ansi("raft.conf_change.applied"),
            "raft.conf_change.applied"
        );
        assert_eq!(strip_ansi("a\u{1b}"), "a");
    }
}

impl Daemon {
    /// Spawn the binary with `args` and env overrides. Ambient
    /// `NEXUS_API_KEY_SECRET` / `NEXUS_INSECURE_NO_AUTH` are cleared so a stale
    /// value can't silently change the posture under test; callers add them
    /// back explicitly via `env`.
    ///
    /// `NEXUS_E2E_INHERIT_LOGS=1` streams the daemon's stdout/stderr to the
    /// test's own (for `RUST_LOG=info` debugging); nothing is captured then, so
    /// `drain()` / `wait_for_log()` see nothing.
    pub fn spawn(args: &[&str], env: &[(&str, &str)]) -> Self {
        Self::spawn_binary(bin(), args, env)
    }

    /// Drive the same wire contract against an explicitly selected cohost binary.
    pub fn spawn_binary(binary: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into());
        Self::spawn_with_logging(binary, args, env, Some(&filter))
    }

    /// Exercise the runtime's default filter independently of ambient diagnostics.
    pub fn spawn_default_logging(args: &[&str], env: &[(&str, &str)]) -> Self {
        assert!(env.iter().all(|(key, _)| *key != "RUST_LOG"));
        Self::spawn_with_logging(bin(), args, env, None)
    }

    fn spawn_with_logging(
        binary: &str,
        args: &[&str],
        env: &[(&str, &str)],
        filter: Option<&str>,
    ) -> Self {
        // A daemon with no identity dir falls back to the USER-GLOBAL one
        // (`~/.local/share/nexus/identity.json`). Every test in a binary then
        // shares it, they run concurrently, and the loser of the atomic-rename
        // race dies with `identity persist_peers: ... No such file or
        // directory` — reported as whatever that test was actually asserting.
        // It cost a red CI run diagnosed as a flake before anyone looked at the
        // path in the error. Refusing here makes the whole class impossible
        // rather than remembered, which is the same reason the daemon itself
        // refuses an unauthenticated reachable bind instead of warning about it.
        // The confined profile uses only its own data dir and never writes identity.json.
        let has_identity_dir = args.contains(&"serve-user")
            || args
                .iter()
                .any(|a| *a == "--identity-dir" || a.starts_with("--identity-dir="))
            || env.iter().any(|(k, _)| *k == "NEXUS_IDENTITY_DIR");
        assert!(
            has_identity_dir,
            "test daemons must be given their own identity dir (--identity-dir \
             or NEXUS_IDENTITY_DIR). Without one this daemon writes the \
             user-global identity.json that every concurrent test shares, and \
             the failure surfaces as an unrelated assertion. args: {args:?}"
        );
        let inherit = std::env::var("NEXUS_E2E_INHERIT_LOGS").is_ok();
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .env_remove("NEXUS_API_KEY_SECRET")
            .env_remove("NEXUS_INSECURE_NO_AUTH")
            .env_remove(contracts::env::FORCE_DELETED_ZONE_RECREATE)
            .env_remove("RUST_LOG");
        if let Some(filter) = filter {
            cmd.env("RUST_LOG", filter);
        }
        if inherit {
            cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        } else {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        // A permission exported in the shell must not reach a daemon that a
        // test starts without one.
        cmd.env_remove(STORAGE_UPGRADE);
        if process_upgrades_storage(env) {
            cmd.env(STORAGE_UPGRADE, "true");
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        Self::start(&mut cmd)
    }

    /// Start `command` as a daemon this harness can ask to stop.
    pub fn start(command: &mut Command) -> Self {
        stop_request::own_process_group(command);
        let this_build = command.get_program() == std::ffi::OsStr::new(bin());
        let mut child = command.spawn().expect("spawn nexusd-cluster");
        let log = Arc::new(Mutex::new(String::new()));
        let pumps = [
            pump(child.stdout.take(), Arc::clone(&log)),
            pump(child.stderr.take(), Arc::clone(&log)),
        ]
        .into_iter()
        .flatten()
        .collect();
        Daemon {
            child,
            this_build,
            log,
            pumps,
        }
    }

    /// Poll until the TCP `port` accepts a connection (came up) or the process
    /// exits (refused to boot). This observes the socket, not datastore or
    /// data-plane readiness: the Raft listener binds before boot completes.
    /// Offline storage operations must use [`Self::wait_ready`] instead.
    pub async fn wait_tcp(&mut self, port: u16, budget: Duration) -> Result<(), String> {
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(format!(
                    "exited (status {status}):\n{}",
                    self.drain_settled()
                ));
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Err(format!("timed out without serving:\n{}", self.drain()))
    }

    /// Observe the existing production data-plane-ready event after boot has
    /// wired the kernel and applied topology. Capture INFO with [`LOG_FILTER`]
    /// when spawning. No probe mutates a store that is still opening.
    pub async fn wait_ready(&mut self, budget: Duration) -> Result<(), String> {
        self.wait_for_log("VFS data plane ready", budget).await
    }

    /// Did the process exit within `budget`? Returns its captured logs if so.
    pub async fn wait_exit(&mut self, budget: Duration) -> Option<String> {
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return Some(self.drain_settled());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        None
    }

    /// True if the captured logs so far contain `pat`.
    pub fn log_contains(&self, pat: &str) -> bool {
        self.log.lock().unwrap().contains(pat)
    }

    /// Seconds from the daemon's first line that contains `earlier` to its
    /// first line that contains `later`, by the timestamps it wrote; negative
    /// when it wrote `later` first. `None` until the log holds both.
    pub fn logged_between(&self, earlier: &str, later: &str) -> Option<f64> {
        let log = self.log.lock().unwrap();
        let at = |pat: &str| {
            log.lines()
                .find(|line| line.contains(pat))
                .map(clock_seconds)
        };
        // A day has 86 400 s, and the two lines are less than half of one apart.
        Some((at(later)? - at(earlier)? + 43_200.0).rem_euclid(86_400.0) - 43_200.0)
    }

    /// Poll until the captured logs contain `pat` (a readiness line), or the
    /// process dies / the budget expires. This is the deterministic gate for
    /// federation boot ordering: wait for the founder to log its zone
    /// registration before booting a joiner, so the joiner's DiscoverZones
    /// cannot race (and lose to) that registration and come up rootless.
    pub async fn wait_for_log(&mut self, pat: &str, budget: Duration) -> Result<(), String> {
        let deadline = Instant::now() + budget;
        loop {
            if self.log_contains(pat) {
                return Ok(());
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(format!(
                    "exited (status {status}) before logging {pat:?}:\n{}",
                    self.drain_settled()
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "log never contained {pat:?} within budget:\n{}",
                    self.drain()
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Like [`wait_for_log`], but wait until `pat` has appeared at least `count`
    /// times — the readiness gate for an N-voter group, where a per-node event
    /// (e.g. "learner promoted to voter") must fire once per joiner before the
    /// cluster is quorum-stable. `wait_for_log` re-scans the whole buffer, so it
    /// cannot distinguish the k-th occurrence on its own.
    pub async fn wait_for_log_count(
        &mut self,
        pat: &str,
        count: usize,
        budget: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + budget;
        loop {
            if self.log.lock().unwrap().matches(pat).count() >= count {
                return Ok(());
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                return Err(format!(
                    "exited (status {status}) before logging {pat:?} ×{count}:\n{}",
                    self.drain_settled()
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "log never contained {pat:?} ×{count} within budget:\n{}",
                    self.drain()
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Snapshot of everything the child has written to stdout+stderr so far.
    pub fn drain(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// Everything the child wrote, after its pipes have been fully drained.
    ///
    /// Call this INSTEAD of [`Daemon::drain`] once `try_wait` has reported the
    /// child exited. `try_wait` observes process death, which says nothing
    /// about the reader threads: the pipes still hold whatever the child wrote
    /// on its way out, and `drain` would snapshot a buffer those threads have
    /// not finished filling. The faster the child dies, the emptier the
    /// snapshot — so the tests most likely to lose their output are exactly
    /// the ones asserting on a refusal, which is the earliest exit there is.
    ///
    /// That is not theoretical: `zone_id_refused_at_boot` failed twice on main
    /// this way, reporting `exited (status 1):` with nothing after the colon
    /// and an assertion complaining the id was missing from the logs.
    ///
    /// Only safe once the child is gone. While it lives its pipes never reach
    /// EOF, so the reader threads never return and this would block until the
    /// test's own timeout — which is why the budget-expired paths keep using
    /// plain `drain`.
    pub fn drain_settled(&mut self) -> String {
        for pump in std::mem::take(&mut self.pumps) {
            let _ = pump.join();
        }
        self.drain()
    }

    /// Ask a ready daemon to stop the way its operator does and wait for it
    /// to exit. It has then drained and released its data directory, and its
    /// replicas have applied what they committed: what a test needs before it
    /// reads that directory itself. Returns everything it logged.
    ///
    /// A daemon of this build must end the stop cleanly. A released daemon is
    /// asked the same way on Unix and its exit is its own; on Windows it hears
    /// Ctrl+C alone, which reaches a console and not a process, so there it
    /// is ended as a drop ends it.
    pub async fn stop(mut self) -> String {
        if cfg!(windows) && !self.this_build {
            self.end();
            return self.drain_settled();
        }
        let Some(status) = stop_request::stop(&mut self.child, STOP_BUDGET).await else {
            panic!(
                "daemon {} still runs {STOP_BUDGET:?} after it was asked to stop:\n{}",
                self.pid(),
                self.drain()
            )
        };
        let log = self.drain_settled();
        assert!(
            status.success() || !self.this_build,
            "daemon {} ended its stop with {status}:\n{log}",
            self.pid()
        );
        log
    }

    /// End the process wherever it is and wait until it is gone.
    fn end(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// The daemon's OS process id — for tests that measure the process itself
    /// (e.g. how much CPU it burns while idle) rather than its wire behaviour.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// CPU seconds (user + system) this daemon has consumed since it started.
    ///
    /// Read from `/proc/<pid>/stat` fields 14/15, which are in clock ticks;
    /// `sysconf(_SC_CLK_TCK)` is 100 on every Linux target we build for, and a
    /// wrong constant would only scale the ratio a test compares against its
    /// own budget.  Linux-only: it backs the idle-cost gate, which runs on the
    /// Linux CI (and in the Docker bench) where the daemon actually ships.
    #[cfg(target_os = "linux")]
    pub fn cpu_seconds(&self) -> f64 {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.pid()))
            .expect("read /proc/<pid>/stat");
        // The comm field can contain spaces and parens; everything after the
        // final ')' is fixed-width, so index from there.
        let tail = &stat[stat.rfind(')').expect("stat comm field") + 2..];
        let fields: Vec<&str> = tail.split_whitespace().collect();
        let utime: u64 = fields[11].parse().expect("utime");
        let stime: u64 = fields[12].parse().expect("stime");
        (utime + stime) as f64 / 100.0
    }
}

/// The time of day in the UTC timestamp that begins a daemon's log line, in
/// seconds.
fn clock_seconds(line: &str) -> f64 {
    let (_, time) = line
        .split_once('T')
        .expect("a log line begins with its timestamp");
    let (clock, _) = time.split_once('Z').expect("a log timestamp is in UTC");
    clock
        .split(':')
        .map(|field| field.parse::<f64>().expect("a clock field is a number"))
        .fold(0.0, |seconds, field| seconds * 60.0 + field)
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.end();
        if std::thread::panicking() {
            let logs = self.drain_settled();
            eprintln!("daemon {} logs at test failure:\n{logs}", self.pid());
        }
    }
}

/// Mint an `sk-` token for a `user` or `service` subject (the token plane).
/// Agents are cert-only — use [`mint_agent_cert`] for those. Returns the key.
/// The daemon must NOT be holding the data-dir lock when this runs.
pub fn mint_token_key(
    env: &[(&str, &str)],
    subject_type: &str,
    subject_id: &str,
    zone_rw: &str,
) -> String {
    let mut cmd = Command::new(bin());
    cmd.args([
        "auth",
        "mint",
        "--subject-type",
        subject_type,
        "--subject-id",
        subject_id,
        "--zone",
        zone_rw,
        "--name",
        "e2e",
    ]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run `auth mint`");
    assert!(
        out.status.success(),
        "mint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let key = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(
        key.starts_with("sk-") && key.len() >= 32,
        "malformed minted key: {key:?}"
    );
    key
}

/// Read a minted bundle as the ONE credential it is — the PEMs plus the TLS server
/// name to verify — through the same loader a client outside this repo uses.
///
/// Tests go through this rather than reading `agent.pem` and friends by name, for the
/// reason the credential format exists: a filename or a server name spelled a second
/// time is a copy that can disagree with the mint. Because every mTLS test dials this
/// way, a manifest that stopped matching what the mint writes fails the suite loudly
/// instead of only failing the clients we do not test here.
pub fn agent_credential(bundle_dir: &std::path::Path) -> LoadedCredential {
    AgentCredential::load(bundle_dir)
        .unwrap_or_else(|e| panic!("load the credential at {}: {e}", bundle_dir.display()))
}

/// Mint a cert-agent (`--subject-type agent`) and return its bundle directory — the
/// whole credential (see [`agent_credential`]). An agent's one credential is a
/// CA-signed identity cert; [`Vfs::connect_as_agent`] presents it. Needs the founder
/// CA at `<data-dir>/tls`; the daemon must NOT hold the data-dir lock.
pub fn mint_agent_cert(env: &[(&str, &str)], subject_id: &str) -> std::path::PathBuf {
    mint_agent_cert_args(env, subject_id, &[])
}

/// Re-mint an EXISTING agent name with `--allow-existing` — the rotation path:
/// the old cert stays revoked (its serial is in the CRL) while this fresh cert
/// (a new serial) works. Returns the new bundle dir.
pub fn mint_agent_cert_allow_existing(
    env: &[(&str, &str)],
    subject_id: &str,
) -> std::path::PathBuf {
    mint_agent_cert_args(env, subject_id, &["--allow-existing"])
}

fn mint_agent_cert_args(
    env: &[(&str, &str)],
    subject_id: &str,
    extra: &[&str],
) -> std::path::PathBuf {
    let mut cmd = Command::new(bin());
    cmd.args([
        "auth",
        "mint",
        "--subject-type",
        "agent",
        "--subject-id",
        subject_id,
        "--name",
        "e2e",
    ]);
    cmd.args(extra);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run `auth mint` (agent cert)");
    assert!(
        out.status.success(),
        "agent cert mint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let dir = std::path::PathBuf::from(dir);
    assert!(
        dir.join("agent.pem").exists() && dir.join("agent-key.pem").exists(),
        "mint did not write a cert bundle at {dir:?}"
    );
    dir
}

/// Run any offline subcommand; returns (success, stdout, stderr).
pub fn cli(env: &[(&str, &str)], args: &[&str]) -> (bool, String, String) {
    cli_with_binary(bin(), env, args)
}

pub fn cli_with_binary(
    binary: &str,
    env: &[(&str, &str)],
    args: &[&str],
) -> (bool, String, String) {
    let mut cmd = Command::new(binary);
    cmd.args(args);
    cmd.env_remove(STORAGE_UPGRADE);
    if process_upgrades_storage(env) {
        cmd.env(STORAGE_UPGRADE, "true");
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run cli subcommand");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Write a TLS bundle (a shared CA + a fresh node cert with loopback SANs) plus
/// the persisted `node_id` into `data_dir`, so `bootstrap_tls` finds the bundle
/// present and reuses it (TLS on, no self-generated CA). One shared CA is what
/// lets nodes verify each other's client certs — cluster membership — and is
/// also what an offline `auth mint --subject-type agent` reads to sign the cert.
pub fn write_tls_bundle(
    data_dir: &std::path::Path,
    node_id: u64,
    ca: &[u8],
    ca_key: &[u8],
    token_hash: &str,
) {
    use nexus_raft::transport::generate_node_cert;
    let tls = data_dir.join("tls");
    std::fs::create_dir_all(&tls).expect("mkdir tls");
    let (cert, key) =
        generate_node_cert(node_id, "root", ca, ca_key, &[], Some("localhost")).expect("node cert");
    std::fs::write(tls.join("ca.pem"), ca).unwrap();
    std::fs::write(tls.join("ca-key.pem"), ca_key).unwrap();
    std::fs::write(tls.join("node.pem"), cert).unwrap();
    std::fs::write(tls.join("node-key.pem"), key).unwrap();
    std::fs::write(tls.join("join-token-hash"), token_hash).unwrap();
    // read_or_mint_node_id reads an 8-byte big-endian u64 (matches the cert's
    // node/{id} identity SAN so the running node and its cert agree).
    std::fs::write(data_dir.join(".node_id"), node_id.to_be_bytes()).unwrap();
}

/// Decoded `StreamReadAt` outcome — success bytes plus the raw error surface so
/// a caller can assert on the wire error (e.g. the `OffsetOutOfRange` message
/// for a retention-trimmed offset), not just on `data`.
pub struct StreamReadOutcome {
    pub data: Vec<u8>,
    pub next_offset: u64,
    pub eof: bool,
    pub is_error: bool,
    /// `error_payload` decoded as UTF-8 (the JSON `{"code":…,"message":…}`).
    pub error_payload: String,
}

/// Thin typed wrapper over the VFS gRPC client. Every call carries its bearer
/// token, so a single connection can exercise many identities (the auth test
/// pings with valid / empty / unknown / revoked tokens over one channel).
#[derive(Clone)]
pub struct Vfs {
    c: NexusVfsServiceClient<Channel>,
}

impl Vfs {
    pub fn from_channel(channel: Channel) -> Self {
        Self {
            c: NexusVfsServiceClient::new(channel),
        }
    }

    pub fn rpc(&mut self) -> &mut NexusVfsServiceClient<Channel> {
        &mut self.c
    }

    pub async fn try_lock(
        &mut self,
        path: &str,
        lock_id: &str,
        timeout_ms: u64,
    ) -> Result<Option<String>, String> {
        let response = self
            .c
            .lock(kernel::kernel::vfs_proto::LockRequest {
                path: path.to_string(),
                lock_id: lock_id.to_string(),
                timeout_ms,
                auth_token: String::new(),
            })
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        if response.is_error {
            return Err(String::from_utf8_lossy(&response.error_payload).into_owned());
        }
        Ok(response.acquired.then_some(response.lock_id))
    }

    pub async fn unlock(&mut self, path: &str, lock_id: &str) -> Result<bool, String> {
        let response = self
            .c
            .unlock(kernel::kernel::vfs_proto::UnlockRequest {
                path: path.to_string(),
                lock_id: lock_id.to_string(),
                force: false,
                auth_token: String::new(),
            })
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        if response.is_error {
            return Err(String::from_utf8_lossy(&response.error_payload).into_owned());
        }
        Ok(response.released)
    }

    pub async fn dial(port: u16) -> Option<Self> {
        let ch = Channel::from_shared(format!("http://127.0.0.1:{port}"))
            .expect("valid uri")
            .connect()
            .await
            .ok()?;
        Some(Self::from_channel(ch))
    }

    /// [`dial`], but poll until the gRPC connect succeeds or `budget` expires.
    /// A one-shot [`dial`] right after a raft membership change (e.g. dialing a
    /// freshly-promoted voter mid-formation) can lose the HTTP/2 handshake to
    /// transient CPU contention even though the port already accepts TCP — this
    /// is the connect-side analogue of [`connect_authenticated`]'s poll.
    pub async fn dial_ready(port: u16, budget: Duration) -> Self {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(v) = Self::dial(port).await {
                return v;
            }
            if Instant::now() >= deadline {
                panic!("dial(127.0.0.1:{port}) never connected within budget");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Poll until the port accepts a connection AND `Ping(token)` succeeds
    /// (the auth store binds a beat after the socket opens).
    pub async fn connect_authenticated(port: u16, token: &str, budget: Duration) -> Self {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(mut v) = Self::dial(port).await {
                if v.ping(token).await.is_ok() {
                    return v;
                }
            }
            assert!(
                Instant::now() < deadline,
                "port :{port} never authenticated the token within budget"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    /// Dial as an agent with its credential and NOTHING else — the shape a client
    /// outside this repo has: one directory from `auth mint`, one endpoint.
    ///
    /// Every value comes from the credential, the server name included, so this
    /// proves the manifest is sufficient rather than assuming it. Calls then carry an
    /// EMPTY token, because a verified agent cert is the whole authentication.
    pub async fn connect_as_agent(port: u16, cred: &LoadedCredential, budget: Duration) -> Self {
        Self::connect_mtls_named(
            port,
            &cred.ca_pem,
            &cred.cert_pem,
            &cred.key_pem,
            &cred.server_name,
            budget,
        )
        .await
    }

    /// Dial as an agent without waiting to be admitted, for a server expected
    /// to refuse every request.
    pub async fn dial_as_agent(port: u16, cred: &LoadedCredential) -> Self {
        use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&cred.ca_pem))
            .identity(Identity::from_pem(&cred.cert_pem, &cred.key_pem))
            .domain_name(&cred.server_name);
        let channel = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
            .expect("valid uri")
            .tls_config(tls)
            .expect("tls config")
            .connect()
            .await
            .expect("TLS connection");
        Self::from_channel(channel)
    }

    /// Dial the mTLS plane presenting a client identity cert chaining to `ca_pem`,
    /// verifying the server as the cluster's fixed name. For a NODE cert or raw PEMs;
    /// an agent has a credential, so it uses [`Self::connect_as_agent`].
    pub async fn connect_mtls(
        port: u16,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        budget: Duration,
    ) -> Self {
        Self::connect_mtls_named(
            port,
            ca_pem,
            client_cert_pem,
            client_key_pem,
            lib::transport_primitives::TlsConfig::CLUSTER_SERVER_NAME,
            budget,
        )
        .await
    }

    /// The one dial: polls until the TLS handshake AND a bare `Ping` both succeed —
    /// the cert authenticating IS the readiness gate.
    async fn connect_mtls_named(
        port: u16,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        server_name: &str,
        budget: Duration,
    ) -> Self {
        use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca_pem))
            .identity(Identity::from_pem(client_cert_pem, client_key_pem))
            .domain_name(server_name);
        let deadline = Instant::now() + budget;
        loop {
            let connected = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
                .expect("valid uri")
                .tls_config(tls.clone())
                .expect("tls config")
                .connect()
                .await;
            if let Ok(ch) = connected {
                let mut v = Self::from_channel(ch);
                if v.ping("").await.is_ok() {
                    return v;
                }
            }
            assert!(
                Instant::now() < deadline,
                "port :{port} never authenticated the client cert within budget"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    /// Poll until the gRPC socket accepts a connection — the daemon is
    /// serving, whether it answers a bare Ping as admin (NoAuth) or refuses it
    /// (ApiKey). Used by the auth test, which then drives rejection paths that
    /// `connect_authenticated` (which requires a Ping to succeed) can't wait on.
    pub async fn connect_serving(port: u16, budget: Duration) -> Self {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(mut v) = Self::dial(port).await {
                // A gRPC response OR a gRPC status both prove the server is up;
                // only a transport failure (dial None) means not-yet.
                let _ = v.ping("").await;
                return v;
            }
            assert!(
                Instant::now() < deadline,
                "port :{port} never came up within budget"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    pub async fn ping(&mut self, token: &str) -> Result<(), tonic::Status> {
        self.c
            .ping(PingRequest {
                auth_token: token.to_string(),
            })
            .await
            .map(|_| ())
    }

    /// Generic `Call` returning the RAW response — method + JSON params, the
    /// surface the agent-trust boundary tests drive (`agent_register` payload
    /// forgery, R5). Returns the in-band outcome so callers assert on
    /// `is_error`. (Named `call_raw` to sit beside [`Self::call`], the
    /// string-shaped helper; both drive the same RPC.)
    pub async fn call_raw(
        &mut self,
        method: &str,
        params: &serde_json::Value,
        token: &str,
    ) -> kernel::kernel::vfs_proto::CallResponse {
        self.c
            .call(kernel::kernel::vfs_proto::CallRequest {
                method: method.to_string(),
                payload: serde_json::to_vec(params).expect("params"),
                auth_token: token.to_string(),
            })
            .await
            .expect("call rpc transport")
            .into_inner()
    }

    /// Raw `Setattr` — the DT_MOUNT admin-gate tests drive this entrance
    /// directly so the refusal observed is the entrance's own gate.
    pub async fn setattr_raw(
        &mut self,
        req: SetattrRequest,
    ) -> Result<SetattrResponse, tonic::Status> {
        self.c.setattr(req).await.map(|r| r.into_inner())
    }

    /// The generic service RPC: `Call("<service>.<method>", json)`.
    ///
    /// This is the path a registered Rust service is reached on, and the one
    /// that carries the caller's resolved identity — so it is how a test drives
    /// a service *as somebody*, with the daemon deciding who that is from the
    /// credential this connection presented.
    ///
    /// Returns the response payload as a UTF-8 string, or the error payload as
    /// `Err` — the daemon reports service-level refusals in-band (`is_error`),
    /// not as a gRPC status.
    pub async fn call(&mut self, method: &str, json: &str, token: &str) -> Result<String, String> {
        let r = self
            .c
            .call(CallRequest {
                method: method.to_string(),
                payload: json.as_bytes().to_vec(),
                auth_token: token.to_string(),
            })
            .await
            .map_err(|e| format!("call rpc: {e}"))?
            .into_inner();
        let payload = String::from_utf8_lossy(&r.payload).to_string();
        if r.is_error {
            return Err(payload);
        }
        Ok(payload)
    }

    pub async fn mkdir(&mut self, path: &str, token: &str) -> Result<(), String> {
        let r = self
            .c
            .mkdir(MkdirRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                parents: true,
                exist_ok: true,
            })
            .await
            .map_err(|e| format!("mkdir rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "mkdir")
    }

    /// Readdir returning the entry names (which are FULL paths, not bare
    /// filenames — a known API wart the moss migration must account for).
    pub async fn readdir_names(&mut self, path: &str, token: &str) -> Result<Vec<String>, String> {
        let r = self
            .c
            .readdir(ReaddirRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                ..Default::default()
            })
            .await
            .map_err(|e| format!("readdir rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "readdir")?;
        Ok(r.entries.into_iter().map(|e| e.name).collect())
    }

    pub async fn create_stream(&mut self, path: &str, token: &str) -> Result<(), String> {
        self.create_stream_cap(path, 0, token).await
    }

    /// Create a wal DT_STREAM with a retention budget: `capacity` bytes of cold
    /// storage (`0` = keep-forever, as `create_stream`). Once sealed cold storage
    /// exceeds the budget the oldest segments are trimmed and `earliest` advances
    /// (Kafka retention). Same `wal,memory` io_profile as `create_stream`.
    /// Create a DT_MOUNT with a constructed backend — the production path an
    /// operator takes to mount a connector, `backend_type` + `backend_params`
    /// straight through to the `ObjectStoreProvider` arm.
    pub async fn mount_backend(
        &mut self,
        path: &str,
        backend_type: &str,
        params: &[(&str, &str)],
        token: &str,
    ) -> Result<(), String> {
        const DT_MOUNT: i32 = 2;
        let r = self
            .c
            .setattr(SetattrRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                entry_type: DT_MOUNT,
                backend_type: backend_type.to_string(),
                backend_name: backend_type.to_string(),
                backend_params: params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                ..Default::default()
            })
            .await
            .map_err(|e| format!("setattr rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "mount_backend")
    }

    pub async fn create_stream_cap(
        &mut self,
        path: &str,
        capacity: u64,
        token: &str,
    ) -> Result<(), String> {
        let r = self
            .c
            .setattr(SetattrRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                entry_type: DT_STREAM,
                io_profile: "wal,memory".into(),
                capacity,
                ..Default::default()
            })
            .await
            .map_err(|e| format!("setattr rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "create_stream_cap")
    }

    /// Non-blocking `StreamReadAt`, returning the decoded outcome (data /
    /// next_offset / eof / error) so a caller can assert on the error CODE —
    /// e.g. `OffsetOutOfRange` for an offset trimmed by retention — not just on
    /// success bytes. Transport failures surface as `Err`.
    pub async fn stream_read_at(
        &mut self,
        path: &str,
        offset: u64,
        token: &str,
    ) -> Result<StreamReadOutcome, String> {
        let r = self
            .c
            .stream_read_at(StreamReadAtRequest {
                path: path.to_string(),
                offset,
                blocking: false,
                timeout_ms: 0,
                auth_token: token.to_string(),
            })
            .await
            .map_err(|e| format!("stream_read_at rpc: {e}"))?
            .into_inner();
        Ok(StreamReadOutcome {
            data: r.data,
            next_offset: r.next_offset,
            eof: r.eof,
            is_error: r.is_error,
            error_payload: String::from_utf8_lossy(&r.error_payload).into_owned(),
        })
    }

    pub async fn stream_write(
        &mut self,
        path: &str,
        data: &[u8],
        token: &str,
    ) -> Result<u64, String> {
        let r = self
            .stream_write_raw(path, data, token)
            .await
            .map_err(|e| format!("stream_write rpc: {e}"))?;
        err_if(r.is_error, &r.error_payload, "stream_write")?;
        Ok(r.offset)
    }

    pub async fn stream_write_raw(
        &mut self,
        path: &str,
        data: &[u8],
        token: &str,
    ) -> Result<StreamWriteResponse, tonic::Status> {
        self.c
            .stream_write_nowait(StreamWriteRequest {
                path: path.to_string(),
                data: data.to_vec(),
                auth_token: token.to_string(),
            })
            .await
            .map(|r| r.into_inner())
    }

    pub async fn stream_collect_all(&mut self, path: &str, token: &str) -> Result<Vec<u8>, String> {
        let r = self
            .c
            .stream_collect_all(IpcPathRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
            })
            .await
            .map_err(|e| format!("stream_collect_all rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "stream_collect_all")?;
        Ok(r.data)
    }

    pub async fn write_file(&mut self, path: &str, data: &[u8], token: &str) -> Result<(), String> {
        let r = self
            .c
            .write(WriteRequest {
                path: path.to_string(),
                content: data.to_vec(),
                auth_token: token.to_string(),
            })
            .await
            .map_err(|e| format!("write rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "write")
    }

    pub async fn read_file(&mut self, path: &str, token: &str) -> Result<Vec<u8>, String> {
        let r = self
            .c
            .read(ReadRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                timeout_ms: 5000,
                ..Default::default()
            })
            .await
            .map_err(|e| format!("read rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "read")?;
        Ok(r.content)
    }

    pub async fn stat(&mut self, path: &str, token: &str) -> Result<StatResponse, tonic::Status> {
        self.c
            .stat(StatRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                ..Default::default()
            })
            .await
            .map(tonic::Response::into_inner)
    }

    /// The zone `path` ROUTED to, as the server resolved it — `None` if the
    /// path does not exist.
    ///
    /// `stat_found` answers "is it there", which cannot distinguish a
    /// replicated federation mount from the node-local `root` fallback: both
    /// answer yes. Only the resolved zone separates them, and that difference
    /// is the whole of "does this path replicate cross-machine".
    pub async fn stat_zone(&mut self, path: &str, token: &str) -> Option<String> {
        let r = self.stat(path, token).await.ok()?;
        r.found.then_some(r.zone_id)
    }

    /// Typed `Delete`, returning `(success, entry_type)` — the two fields that separate
    /// the outcomes #320 is about: `(Some(true), 1)` removed a directory,
    /// `(Some(false), 0)` is the miss a client sees as 404, and an `Err` is a refusal
    /// such as "Directory not empty".
    pub async fn delete(
        &mut self,
        path: &str,
        recursive: bool,
        token: &str,
    ) -> Result<(Option<bool>, u32), String> {
        let r = self
            .c
            .delete(DeleteRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                recursive,
            })
            .await
            .map_err(|e| format!("delete rpc: {e}"))?
            .into_inner();
        err_if(r.is_error, &r.error_payload, "delete")?;
        Ok((r.success, r.entry_type))
    }

    pub async fn stat_found(&mut self, path: &str, token: &str) -> bool {
        self.stat(path, token).await.is_ok_and(|r| r.found)
    }

    /// Park a blocking Watch; returns the client so the caller keeps the
    /// channel. `matched` is true if an event arrived before the timeout.
    pub async fn watch(
        &mut self,
        path: &str,
        timeout_ms: u64,
        token: &str,
    ) -> Result<bool, String> {
        let r = self
            .c
            .watch(WatchRequest {
                path: path.to_string(),
                auth_token: token.to_string(),
                timeout_ms,
            })
            .await
            .map_err(|e| format!("watch rpc: {e}"))?
            .into_inner();
        Ok(r.matched)
    }
}

fn err_if(is_error: bool, payload: &[u8], what: &str) -> Result<(), String> {
    if is_error {
        Err(format!("{what}: {}", String::from_utf8_lossy(payload)))
    } else {
        Ok(())
    }
}

/// Poll `stat` on `path` until it exists (metadata replicated in).
pub async fn await_replicated(v: &mut Vfs, path: &str, token: &str, budget: Duration) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if v.stat_found(path, token).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    panic!("{path} never replicated within budget");
}

/// Repeat `request` while its zone answers `Unavailable`, as a zone does
/// until it has opened and elected a leader.
pub async fn after_election<T>(
    budget: Duration,
    mut request: impl AsyncFnMut() -> Result<T, tonic::Status>,
) -> Result<T, tonic::Status> {
    let deadline = Instant::now() + budget;
    loop {
        match request().await {
            Err(error) if error.code() == tonic::Code::Unavailable && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            result => return result,
        }
    }
}

/// Thin typed wrapper over the `ZoneRuntimeService` gRPC client — the
/// typed zone-lifecycle surface (create/join/status/mount/... with
/// receipts + idempotency). Same dial semantics as [`Vfs`]: one channel,
/// every call carries its bearer token.
#[derive(Clone)]
pub struct ZoneRuntime {
    c: ZoneRuntimeServiceClient<Channel>,
}

impl ZoneRuntime {
    pub async fn dial(port: u16) -> Option<Self> {
        let ch = Channel::from_shared(format!("http://127.0.0.1:{port}"))
            .expect("valid uri")
            .connect()
            .await
            .ok()?;
        Some(ZoneRuntime {
            c: ZoneRuntimeServiceClient::new(ch),
        })
    }

    /// [`dial`], but poll until the connect succeeds (the co-hosted VFS
    /// service shares the port, so once it accepts, this does too).
    pub async fn dial_ready(port: u16, budget: Duration) -> Self {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(z) = Self::dial(port).await {
                return z;
            }
            assert!(
                Instant::now() < deadline,
                "ZoneRuntime dial(127.0.0.1:{port}) never connected within budget"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn zone_create(
        &mut self,
        zone_id: &str,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        Ok(self
            .c
            .zone_create(ZoneCreateRequest {
                auth_token: token.to_string(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: operation_id.to_string(),
                    request_hash: 0,
                }),
                zone_id: zone_id.to_string(),
                ..Default::default()
            })
            .await?
            .into_inner())
    }

    pub async fn zone_join(
        &mut self,
        zone_id: &str,
        learner: bool,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        Ok(self
            .c
            .zone_join(ZoneJoinRequest {
                auth_token: token.to_string(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: operation_id.to_string(),
                    request_hash: 0,
                }),
                zone_id: zone_id.to_string(),
                learner,
                ..Default::default()
            })
            .await?
            .into_inner())
    }

    pub async fn zone_status(
        &mut self,
        zone_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneStatusResponse, tonic::Status> {
        Ok(self
            .c
            .zone_status(ZoneStatusRequest {
                auth_token: token.to_string(),
                zone_id: zone_id.to_string(),
            })
            .await?
            .into_inner())
    }

    pub async fn zone_mount(
        &mut self,
        parent_zone_id: &str,
        mount_path: &str,
        target_zone_id: &str,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        self.zone_mount_target(
            parent_zone_id,
            mount_path,
            MountTarget::TargetZoneId(target_zone_id.to_owned()),
            operation_id,
            token,
        )
        .await
    }

    pub async fn zone_mount_target(
        &mut self,
        parent: impl Into<kernel::kernel::vfs_proto::zone_mount_request::Parent>,
        mount_path: &str,
        target: MountTarget,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        Ok(self
            .c
            .zone_mount(ZoneMountRequest {
                auth_token: token.to_string(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: operation_id.to_string(),
                    request_hash: 0,
                }),
                parent: Some(parent.into()),
                mount_path: mount_path.to_string(),
                target: Some(target),
            })
            .await?
            .into_inner())
    }

    pub async fn zone_deprovision(
        &mut self,
        zone_id: &str,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        Ok(self
            .c
            .zone_deprovision(ZoneDeprovisionRequest {
                auth_token: token.to_string(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: operation_id.to_string(),
                    request_hash: 0,
                }),
                zone_id: zone_id.to_string(),
            })
            .await?
            .into_inner())
    }

    pub async fn zone_remove_replica(
        &mut self,
        zone_id: &str,
        force: bool,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        Ok(self
            .c
            .zone_remove_replica(ZoneRemoveReplicaRequest {
                auth_token: token.to_string(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: operation_id.to_string(),
                    request_hash: 0,
                }),
                zone_id: zone_id.to_string(),
                force,
            })
            .await?
            .into_inner())
    }

    pub async fn zone_unmount(
        &mut self,
        parent: impl Into<kernel::kernel::vfs_proto::zone_unmount_request::Parent>,
        mount_path: &str,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneReceipt, tonic::Status> {
        Ok(self
            .c
            .zone_unmount(ZoneUnmountRequest {
                auth_token: token.to_string(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: operation_id.to_string(),
                    request_hash: 0,
                }),
                parent: Some(parent.into()),
                mount_path: mount_path.to_string(),
            })
            .await?
            .into_inner())
    }

    pub async fn get_zone_operation(
        &mut self,
        operation_id: &str,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::ZoneOperationRecord, tonic::Status> {
        Ok(self
            .c
            .get_zone_operation(GetZoneOperationRequest {
                auth_token: token.to_string(),
                operation_id: operation_id.to_string(),
            })
            .await?
            .into_inner())
    }

    pub async fn get_runtime_capabilities(
        &mut self,
        token: &str,
    ) -> Result<kernel::kernel::vfs_proto::GetRuntimeCapabilitiesResponse, tonic::Status> {
        Ok(self
            .c
            .get_runtime_capabilities(GetRuntimeCapabilitiesRequest {
                auth_token: token.to_string(),
            })
            .await?
            .into_inner())
    }

    /// mTLS dial (TLS-on daemons) presenting a node/agent identity cert —
    /// the same shape as [`Vfs::connect_mtls`]: a node cert authenticates
    /// as an admin+system peer context.
    pub async fn dial_tls(
        port: u16,
        ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
        budget: Duration,
    ) -> Self {
        use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca_pem))
            .identity(Identity::from_pem(client_cert_pem, client_key_pem))
            .domain_name(lib::transport_primitives::TlsConfig::CLUSTER_SERVER_NAME);
        let deadline = Instant::now() + budget;
        loop {
            let connected = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
                .expect("valid uri")
                .tls_config(tls.clone())
                .expect("tls config")
                .connect()
                .await;
            if let Ok(ch) = connected {
                // A gRPC response OR a gRPC status both prove the server
                // surface is up (mirrors `connect_serving`).
                let mut z = ZoneRuntime {
                    c: ZoneRuntimeServiceClient::new(ch),
                };
                if z.get_runtime_capabilities("").await.is_ok() {
                    return z;
                }
            }
            assert!(
                Instant::now() < deadline,
                "ZoneRuntime TLS dial(127.0.0.1:{port}) never succeeded within budget"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}
