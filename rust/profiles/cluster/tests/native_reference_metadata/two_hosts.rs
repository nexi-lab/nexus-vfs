//! The coordinator and peer use separate temporary disks and real enrolled daemons.
//! The peer launcher carries the one-use fixture invitation on stdin. File data
//! travels through the normal mTLS service at the independently bound addresses.
//!
//! Run `two_hosts::registered_files_across_hosts` with `--ignored --exact`
//! for the loopback control. For a cross-host run, build this integration test
//! at the same revision on both machines and provide the signed connector fixture
//! supported by `DiskHost` on each. Set `NEXUS_TEST_NATIVE_BIND_IP` independently
//! on each machine. On the coordinator, set `NEXUS_TEST_NATIVE_PEER_ARGV` to a
//! JSON argv array invoking the remote test executable via a stdin/stdout launcher.
//! Its wrapper must set `NEXUS_TEST_NATIVE_WORKER=1` and forward the test arguments.
use super::{
    authorized_reader::{
        assert_name_conflict, assert_read_denied, device_files::assert_device_bytes,
        wait_for_reader_grants,
    },
    common, range_timing, remote_directory, DiskHost, Vfs, BUDGET,
};
use kernel::kernel::vfs_proto::ReadRequest;
use lib::transport_primitives::{
    create_node_channel, local_node_identity, ClientConfig, TlsConfig,
};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Instant;

const ROOT: &str = "/agents/files";
const LEFT: &str = "/agents/files/left-note";
const RIGHT: &str = "/agents/files/right-note";
const RIGHT_BYTES: &[u8] = b"peer disk";
const READY: &str = "NATIVE_PEER_READY ";

#[derive(Serialize, Deserialize)]
struct Invitation {
    founder: SocketAddr,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct Peer {
    address: SocketAddr,
    certificate: String,
    platform: String,
}

fn fixture_host() -> DiskHost {
    let ip = match std::env::var("NEXUS_TEST_NATIVE_BIND_IP") {
        Ok(ip) => ip
            .parse::<IpAddr>()
            .expect("NEXUS_TEST_NATIVE_BIND_IP must be an IP address"),
        Err(std::env::VarError::NotPresent) => Ipv4Addr::LOCALHOST.into(),
        Err(err) => panic!("invalid bind IP: {err}"),
    };
    assert!(!ip.is_unspecified(), "supply a reachable interface address");
    DiskHost::on(ip)
}

fn node_certificate(host: &DiskHost) -> String {
    std::fs::read_to_string(host.root.path().join("data/tls/node.pem")).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "peer process of the two-host fixture"]
async fn peer() {
    if std::env::var("NEXUS_TEST_NATIVE_WORKER").as_deref() != Ok("1") {
        return;
    }
    let mut line = String::new();
    io::stdin().read_line(&mut line).unwrap();
    let join: Invitation = serde_json::from_str(&line).expect("fixture invitation on stdin");
    let host = fixture_host();
    let daemon = host
        .join_founder(&join.founder.to_string(), &join.token, true)
        .await;
    std::fs::write(host.disk.join("right-note"), RIGHT_BYTES).unwrap();
    range_timing::create_files(&host.disk);
    let ready = Peer {
        address: host.address(),
        certificate: node_certificate(&host),
        platform: std::env::consts::OS.into(),
    };
    println!("\n{READY}{}", serde_json::to_string(&ready).unwrap());
    io::stdout().flush().unwrap();

    let (closed, done) = mpsc::channel();
    std::thread::spawn(move || {
        let result = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = closed.send(result);
    });
    done.recv_timeout(4 * BUDGET)
        .expect("coordinator did not close the fixture")
        .unwrap();
    assert!(!host.disk.join("left-note").exists());
    drop(daemon);
}

struct PeerProcess(Child);

impl PeerProcess {
    fn start(mut command: Command, invitation: Invitation) -> (Self, Peer) {
        let mut child = Self(
            command
                .args(["--exact", "two_hosts::peer", "--ignored", "--nocapture"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start native peer fixture"),
        );
        let input = child.0.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *input, &invitation).unwrap();
        input.write_all(b"\n").unwrap();
        input.flush().unwrap();
        let output = child.0.stdout.take().unwrap();
        let (ready, wait) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if let Some(payload) = line.strip_prefix(READY) {
                    let _ = ready.send(serde_json::from_str::<Peer>(payload));
                }
            }
        });
        let peer = wait
            .recv_timeout(3 * BUDGET)
            .expect("peer exited or missed its readiness deadline")
            .expect("invalid peer receipt");
        (child, peer)
    }

    fn finish(&mut self) {
        drop(self.0.stdin.take());
        let deadline = Instant::now() + BUDGET;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "peer fixture exited with {status}");
                return;
            }
            assert!(Instant::now() < deadline, "peer failed to stop");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

impl Drop for PeerProcess {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        // Let the worker release its own daemon and temporary directory even if an assertion failed.
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while matches!(self.0.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

async fn verify_files(left: &mut Vfs, right: &mut Vfs, left_bytes: &[u8]) {
    let files = [(LEFT, left_bytes), (RIGHT, RIGHT_BYTES)];
    remote_directory::read_both_disks(left, right, ROOT, [LEFT, RIGHT], files)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        remote_directory::check_point_observations(left, files),
        remote_directory::check_point_observations(right, files)
    );
    a.unwrap();
    b.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "qualifies two isolated exporters using the configured peer launcher"]
async fn registered_files_across_hosts() {
    let host = fixture_host();
    let http = format!("127.0.0.1:{}", common::free_port());
    let (_founder, token) = host.start_founder(true, &http).await;
    let launcher = std::env::var_os("NEXUS_TEST_NATIVE_PEER_ARGV");
    let remote = launcher.is_some();
    let command = if let Some(launcher) = launcher {
        let argv: Vec<String> = serde_json::from_str(launcher.to_str().unwrap())
            .expect("peer launcher must be a JSON argument array");
        let (program, args) = argv.split_first().expect("empty peer launcher");
        let mut command = Command::new(program);
        command.args(args);
        command
    } else {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.env("NEXUS_TEST_NATIVE_WORKER", "1");
        command
    };
    let (mut worker, peer) = PeerProcess::start(
        command,
        Invitation {
            founder: host.address(),
            token,
        },
    );
    if remote {
        assert!(!host.address().ip().is_loopback() && !peer.address.ip().is_loopback());
        assert_ne!(
            host.address().ip(),
            peer.address.ip(),
            "cross-host mode requires two reachable host addresses"
        );
    }
    let grant = host.reader_credential();
    let identities = [node_certificate(&host), peer.certificate].map(|cert| {
        NonZeroU64::new(
            local_node_identity(cert.as_bytes(), &grant.ca_pem)
                .unwrap()
                .node_id,
        )
        .unwrap()
    });
    assert_ne!(identities[0], identities[1]);
    let config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: grant.ca_pem,
            cert_pem: grant.cert_pem,
            key_pem: grant.key_pem,
        }),
        ..Default::default()
    };
    let connect = |addr, id| {
        let url = format!("https://{addr}");
        let config = &config;
        async move {
            Vfs::from_channel(
                create_node_channel(&url, config, id)
                    .await
                    .expect("dial the enrolled member"),
            )
        }
    };
    let mut left = connect(host.address(), identities[0]).await;
    let mut right = connect(peer.address, identities[1]).await;
    std::fs::write(host.disk.join("left-note"), b"first disk").unwrap();
    for client in [&mut left, &mut right] {
        assert_read_denied(client, LEFT).await;
    }
    let paths = [ROOT, LEFT, RIGHT, range_timing::SMALL, range_timing::LARGE];
    host.grant_reader(&http, &paths).await;
    tokio::join!(
        wait_for_reader_grants(&mut left, &paths),
        wait_for_reader_grants(&mut right, &paths)
    );
    verify_files(&mut left, &mut right, b"first disk").await;
    std::fs::write(host.disk.join("left-note"), b"fresh disk").unwrap();
    verify_files(&mut left, &mut right, b"fresh disk").await;
    assert!(!host.disk.join("right-note").exists());
    let local_namesake = b"local namesake";
    std::fs::write(host.disk.join("right-note"), local_namesake).unwrap();
    for client in [&mut left, &mut right] {
        let ordinary = client
            .rpc()
            .read(ReadRequest {
                path: RIGHT.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(ordinary.is_error && ordinary.content.is_empty());
        assert_name_conflict(&ordinary.error_payload);
        assert_device_bytes(client, identities[0].get(), RIGHT, local_namesake).await;
        assert_device_bytes(client, identities[1].get(), RIGHT, RIGHT_BYTES).await;
    }
    range_timing::measure(&mut left).await;
    worker.finish();
    let offline = left
        .rpc()
        .read(ReadRequest {
            path: RIGHT.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(offline.is_error && offline.content.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&offline.error_payload).unwrap();
    let code = error["code"].as_i64().expect("RPC error code");
    let mount = left.stat(ROOT, "").await.unwrap();
    assert!(mount.found && !mount.is_error, "surviving mount metadata");
    assert_ne!(
        code,
        i64::from(contracts::RpcErrorCode::FileNotFound as i32),
        "lost disk reported absent"
    );
    println!(
        "NATIVE_HOSTS {} {} -> {} {}: both members passed reads, rewrite and source-loss checks",
        std::env::consts::OS,
        host.address(),
        peer.platform,
        peer.address
    );
}
