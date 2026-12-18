//! Black-box E2E: `sk-` API-key authentication actually gates the daemon.
//!
//! Drives the real thing — a real `nexusd-cluster`, real key minting through
//! raft, real gRPC — because the unit tests can all pass while the provider is
//! never wired, the store never bound, or the boot order leaves an empty slot;
//! only running the binary catches that (the first live run died on a rootless
//! boot no unit test could have seen). The journey, each step consuming the last:
//!
//!   1. MINT   a user key (the token plane is user / service; agents are cert-only).
//!   2. LIST   read it back from a SEPARATE process — durable state, not memory.
//!   3. SERVE  boot the daemon against that data dir.
//!   4. AUTH   Ping with the minted key → authenticated.
//!   5. DENY   Ping with an EMPTY token → UNAUTHENTICATED (the security win).
//!   6. DENY   Ping with a well-formed but UNKNOWN key → UNAUTHENTICATED.
//!   7. REVOKE revoke the key, boot again → the same key is now refused.
//!
//! A second journey takes one home through both transports: a key is minted
//! into the store of the transport it is minted under (`root` with `--no-tls`,
//! the control zone with TLS) and authenticates on that transport only.

mod common;

use std::time::Duration;

use common::{cli, free_port, mint_token_key, Daemon, Vfs, LOG_FILTER};
use tonic::Code;

const SECRET: &str = "e2e-api-key-secret";
const USER: &str = "mac-user";
const ZONE: &str = "sharedzone";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sk_api_key_gates_the_daemon() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data");
    let data = data.to_string_lossy();
    let ident = tmp.path().join("identity");
    let ident = ident.to_string_lossy();

    // Auth gating needs no federation — just the token plane on loopback.
    let env = [
        ("NEXUS_DATA_DIR", data.as_ref()),
        ("NEXUS_IDENTITY_DIR", ident.as_ref()),
        ("NEXUS_API_KEY_SECRET", SECRET),
        ("NEXUS_NO_TLS", "true"),
    ];
    let budget = Duration::from_secs(90);

    // ── 1. MINT ───────────────────────────────────────────────────────
    let key = mint_token_key(&env, "user", USER, &format!("{ZONE}:rw"));

    // ── 2. LIST from a separate process — the record is durable state ───
    let (ok, stdout, stderr) = cli(&env, &["auth", "list"]);
    assert!(ok, "auth list failed: {stderr}");
    assert!(
        stdout.contains(&format!("user:{USER}")),
        "minted key not in the store:\n{stdout}"
    );
    assert!(
        !stdout.contains(&key),
        "the clear-text key must never appear in the store"
    );

    // ── 3-4. SERVE + the minted key authenticates ──────────────────────
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let d = Daemon::spawn(&["--bind-addr", &bind, "--no-tls"], &env);
    let mut c = Vfs::connect_serving(port, budget).await;
    c.ping(&key)
        .await
        .expect("the minted key must authenticate");

    // ── 5. An empty token is nobody (a bare cluster answers this as admin) ──
    assert_eq!(
        c.ping("")
            .await
            .expect_err("empty token must be refused")
            .code(),
        Code::Unauthenticated,
        "empty token must be UNAUTHENTICATED, not silently admitted"
    );

    // ── 6. A well-formed but unknown key is nobody (the store is consulted) ──
    let unknown = format!("sk-{}", "0".repeat(40));
    assert_eq!(
        c.ping(&unknown)
            .await
            .expect_err("unknown key must be refused")
            .code(),
        Code::Unauthenticated,
    );

    // ── 7. REVOKE: stop, revoke, boot again → the same key is refused ───
    drop(d); // kill + release the data-dir lock before the offline revoke
    let (ok, out, err) = cli(&env, &["auth", "revoke", "--key", &key]);
    assert!(ok && out.contains("revoked"), "revoke failed:\n{out}{err}");

    let port2 = free_port();
    let bind2 = format!("127.0.0.1:{port2}");
    let _d2 = Daemon::spawn(&["--bind-addr", &bind2, "--no-tls"], &env);
    let mut c2 = Vfs::connect_serving(port2, budget).await;
    assert!(
        c2.ping(&key).await.is_err(),
        "a revoked key must be refused after reboot — revocation did not propagate"
    );
}

/// A key authenticates on the transport that minted it, and on that one only.
///
/// One home serves both transports in turn. Every start and every mint carries
/// the SAME `NEXUS_API_KEY_SECRET`, so the two planes hash a key identically on
/// purpose: what separates the keys below is the store each transport binds —
/// per-node `root` with `--no-tls`, the control zone with TLS — and that a
/// record stays in the store it was minted into.
///
///   1. `--no-tls`: mint offline, serve → the key authenticates.
///   2. TLS, same home: that key is refused; a key minted here authenticates.
///   3. `--no-tls` again: its own key still authenticates; the TLS key is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_authenticates_only_on_the_transport_that_minted_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data = tmp.path().join("data");
    let data_dir = data.to_string_lossy().into_owned();
    let ident_dir = tmp.path().join("identity").to_string_lossy().into_owned();
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    // Sized for the TLS start, which also generates the node's certificates
    // and founds its control zone before it serves.
    let budget = Duration::from_secs(180);
    let zone_rw = format!("{ZONE}:rw");

    // The TLS settings; `--no-tls` adds one variable to them. The advertise
    // address is how `auth mint` finds this home's running daemon under TLS.
    let tls_env = vec![
        ("NEXUS_DATA_DIR", data_dir.as_str()),
        ("NEXUS_IDENTITY_DIR", ident_dir.as_str()),
        ("NEXUS_API_KEY_SECRET", SECRET),
        ("NEXUS_ADVERTISE_ADDR", bind.as_str()),
    ];
    let mut plain_env = tls_env.clone();
    plain_env.push(("NEXUS_NO_TLS", "true"));
    // The TLS daemon is gated on its readiness line, which is logged at INFO.
    let mut tls_daemon_env = tls_env.clone();
    tls_daemon_env.push(("RUST_LOG", LOG_FILTER));

    // ── 1. `--no-tls`: mint into `root`, serve, authenticate ───────────────
    let plain_key = mint_token_key(&plain_env, "user", "plain-user", &zone_rw);
    {
        let _plain = Daemon::spawn(&["--bind-addr", &bind, "--no-tls"], &plain_env);
        Vfs::connect_authenticated(port, &plain_key, budget).await;
    }

    // ── 2. TLS on the same home ────────────────────────────────────────────
    let tls_key = {
        let mut tls = Daemon::spawn(&["--bind-addr", &bind], &tls_daemon_env);
        tls.wait_ready(budget).await.expect("the TLS start serves");
        let pem = |name: &str| {
            std::fs::read(data.join("tls").join(name))
                .unwrap_or_else(|e| panic!("read tls/{name}: {e}"))
        };
        // The node certificate is what admits a caller to the TLS socket; the
        // token it then presents is what is under test.
        let mut caller = Vfs::connect_mtls(
            port,
            &pem("ca.pem"),
            &pem("node.pem"),
            &pem("node-key.pem"),
            budget,
        )
        .await;
        assert_eq!(
            caller
                .ping(&plain_key)
                .await
                .expect_err("a key minted under --no-tls must be refused under TLS")
                .code(),
            Code::Unauthenticated,
            "the --no-tls key has no record in the TLS plane's store"
        );

        // Minted through the running daemon, into the control zone.
        let tls_key = mint_token_key(&tls_env, "user", "tls-user", &zone_rw);
        caller
            .ping(&tls_key)
            .await
            .expect("a key minted under TLS authenticates under TLS");
        tls_key
    };

    // ── 3. `--no-tls` again ────────────────────────────────────────────────
    let _plain = Daemon::spawn(&["--bind-addr", &bind, "--no-tls"], &plain_env);
    let mut caller = Vfs::connect_authenticated(port, &plain_key, budget).await;
    assert_eq!(
        caller
            .ping(&tls_key)
            .await
            .expect_err("a key minted under TLS must be refused under --no-tls")
            .code(),
        Code::Unauthenticated,
        "the TLS key has no record in the --no-tls plane's store"
    );
}
