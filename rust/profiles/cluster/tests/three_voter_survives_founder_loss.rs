//! Exercise ordinary file writes, mailbox appends and receiver leases across founder
//! loss. The two surviving voters reopen their original disks and serve the public VFS.

mod common;
#[path = "three_voter_survives_founder_loss/join_mount.rs"]
mod join_mount;
#[path = "three_voter_survives_founder_loss/regular_files.rs"]
mod regular_files;

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use common::{await_replicated, free_port, Daemon, Vfs, LOG_FILTER};
use nexus_raft::raft::RaftConfig;
use nexus_raft::transport::ClientConfig;
#[path = "common/voting.rs"]
mod voting;
use voting::await_endpoints;

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";
const BUDGET: Duration = Duration::from_secs(90);

async fn await_voting_majority(all: [&str; 3], online: &[&str]) -> BTreeMap<String, u64> {
    let expected: BTreeSet<_> = all.iter().map(|addr| format!("http://{addr}")).collect();
    let endpoints = online.iter().map(|addr| format!("http://{addr}")).collect();
    await_endpoints(ZONE, BUDGET, expected, endpoints, ClientConfig::default())
        .await
        .members
}

/// An election is in the log of each member that went through it: one
/// survivor reports that it leads the zone, the other that it follows it.
async fn await_named_election(survivors: [(&Daemon, &str); 2], membership: &BTreeMap<String, u64>) {
    let line = |role: &str, leader: u64| {
        format!("raft leadership changed zone={ZONE} role={role} leader={leader} ")
    };
    let [first, second] = survivors.map(|(daemon, address)| {
        let id = membership[&format!("http://{address}")];
        (daemon, id)
    });
    let named = |(leader, id): (&Daemon, u64), (follower, _): (&Daemon, u64)| {
        leader.log_contains(&line("Leader", id)) && follower.log_contains(&line("Follower", id))
    };
    let deadline = tokio::time::Instant::now() + BUDGET;
    while !(named(first, second) || named(second, first)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "neither survivor's log names the other's election:\n{}\n{}",
            first.0.drain(),
            second.0.drain()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn await_entry(client: &mut Vfs, mailbox: &str, offset: u64, data: &[u8]) {
    let deadline = tokio::time::Instant::now() + BUDGET;
    loop {
        let read = client
            .stream_read_at(mailbox, offset, "")
            .await
            .expect("stream read RPC");
        assert!(!read.is_error, "{}", read.error_payload);
        if !read.data.is_empty() {
            assert_eq!(read.data, data);
            assert_eq!(read.next_offset, offset + 1);
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "mailbox offset {offset} never became visible"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn founder_env<'a>(
    data: &'a str,
    id: &'a str,
    adv: &'a str,
    mounts: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", id),
        ("NEXUS_ADVERTISE_ADDR", adv),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("NEXUS_CLUSTER_INIT_MOUNTS", mounts),
        ("RUST_LOG", LOG_FILTER),
    ]
}

fn joiner_env<'a>(
    data: &'a str,
    id: &'a str,
    adv: &'a str,
    peers: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("NEXUS_DATA_DIR", data),
        ("NEXUS_IDENTITY_DIR", id),
        ("NEXUS_ADVERTISE_ADDR", adv),
        ("NEXUS_NO_TLS", "true"),
        ("NEXUS_INSECURE_NO_AUTH", "true"),
        ("NEXUS_PEERS", peers),
        ("RUST_LOG", LOG_FILTER),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn three_voter_zone_survives_founder_loss_via_new_leader() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fport = free_port();
    let j1port = free_port();
    let j2port = free_port();

    let mk = |name: &str| {
        let p = tmp.path().join(name);
        p.to_string_lossy().into_owned()
    };
    let (fdata, fid) = (mk("f-data"), mk("f-id"));
    let (j1data, j1id) = (mk("j1-data"), mk("j1-id"));
    let (j2data, j2id) = (mk("j2-data"), mk("j2-id"));

    let fadv = format!("127.0.0.1:{fport}");
    let j1adv = format!("127.0.0.1:{j1port}");
    let j2adv = format!("127.0.0.1:{j2port}");
    let fbind = format!("127.0.0.1:{fport}");
    let j1bind = format!("127.0.0.1:{j1port}");
    let j2bind = format!("127.0.0.1:{j2port}");
    let mounts = format!("{MOUNT}={ZONE}");
    let peers = format!("127.0.0.1:{fport}");
    let zone_registered = format!("Zone '{ZONE}' registered");

    // ── 1. Boot founder, then two DiscoverZones joiners (each a VOTER). ──
    let baseline = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY")
        .unwrap_or_else(|_| common::bin().to_owned());
    let founder_args = ["--bind-addr", fbind.as_str()];
    let founder_settings = founder_env(&fdata, &fid, &fadv, &mounts);
    let mut founder = Daemon::spawn_binary(&baseline, &founder_args, &founder_settings);
    founder
        .wait_tcp(fport, BUDGET)
        .await
        .expect("founder serves");
    founder
        .wait_for_log(&zone_registered, BUDGET)
        .await
        .expect("founder registers sharedzone");
    // Joiners discover `sharedzone` via a one-shot DiscoverZones read of the
    // founder's ROOT DT_MOUNT entries, which commit via `apply_topology` AFTER
    // the "registered" log. Gate on "Static topology applied" so the mount is
    // discoverable before booting the joiners — otherwise a joiner reads 0
    // entries and stays rootless (the same race fixed in `founder_resume`).
    founder
        .wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("founder MUST commit its declared mount into root (zone discoverable)");
    founder
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("founder installs its VFS routes before client writes");

    for identity in [&j1id, &j2id] {
        common::declare_voter(std::path::Path::new(identity), ZONE);
    }
    let mut j1 = Daemon::spawn(
        &["--bind-addr", &j1bind],
        &joiner_env(&j1data, &j1id, &j1adv, &peers),
    );
    j1.wait_tcp(j1port, BUDGET).await.expect("joiner1 serves");
    j1.wait_for_log(&zone_registered, BUDGET)
        .await
        .expect("joiner1 joins sharedzone");
    j1.wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("joiner1 applies discovered mounts and has a leader");

    let mut j2 = Daemon::spawn(
        &["--bind-addr", &j2bind],
        &joiner_env(&j2data, &j2id, &j2adv, &peers),
    );
    j2.wait_tcp(j2port, BUDGET).await.expect("joiner2 serves");
    j2.wait_for_log(&zone_registered, BUDGET)
        .await
        .expect("joiner2 joins sharedzone");
    j2.wait_for_log("VFS data plane ready", BUDGET)
        .await
        .expect("joiner2 applies discovered mounts and has a leader");

    // Observe applied membership on every daemon. A promotion can commit even
    // when its requesting RPC ends before it emits its success log.
    let all = [fadv.as_str(), j1adv.as_str(), j2adv.as_str()];
    let pair = [j1adv.as_str(), j2adv.as_str()];
    let membership = await_voting_majority(all, &all).await;

    // ── 2. Health + plant a mailbox while all three are up (founder leads). ─
    let mut fc = Vfs::dial_ready(fport, BUDGET).await;
    let mut j1c = Vfs::dial_ready(j1port, BUDGET).await;
    let mut j2c = Vfs::dial_ready(j2port, BUDGET).await;

    let health = format!("{MOUNT}/health.txt");
    fc.write_file(&health, b"3voter-health", "")
        .await
        .expect("founder writes health");
    assert_eq!(
        fc.stat_zone(&health, "").await.as_deref(),
        Some(ZONE),
        "the health write must use the shared Raft zone"
    );
    await_replicated(&mut j1c, &health, "", BUDGET).await;
    await_replicated(&mut j2c, &health, "", BUDGET).await;

    let mailbox = format!("{MOUNT}/probe-ai/transcript");
    fc.mkdir(&format!("{MOUNT}/probe-ai"), "")
        .await
        .expect("mkdir agent dir");
    fc.create_stream(&mailbox, "")
        .await
        .expect("founder plants mailbox");
    await_replicated(&mut j1c, &mailbox, "", BUDGET).await;
    await_replicated(&mut j2c, &mailbox, "", BUDGET).await;

    let seat = format!("{MOUNT}/probe-ai/receiver.lock");
    let ttl_ms = 600_000;
    let holder = fc
        .try_lock(&seat, "", ttl_ms)
        .await
        .expect("acquire receiver seat")
        .expect("unoccupied seat");

    // ── 3. KILL the founder (the initial leader). 2 of 3 voters remain. ──
    drop(founder);

    assert_eq!(await_voting_majority(all, &pair).await, membership);
    await_named_election([(&j1, &j1adv), (&j2, &j2adv)], &membership).await;
    let renewal = j1c.try_lock(&seat, &holder, ttl_ms).await.unwrap();
    assert_eq!(
        renewal.as_ref(),
        Some(&holder),
        "survivors renew the original grant"
    );
    let envelope = br#"{"from":"probe-ai","to":"probe-ai","body":"post-founder-loss"}"#;
    j1c.create_stream(&mailbox, "")
        .await
        .expect("reopen mailbox on the surviving writer");
    assert_eq!(j1c.stream_write(&mailbox, envelope, "").await.unwrap(), 0);
    j2c.create_stream(&mailbox, "")
        .await
        .expect("reopen mailbox on the surviving reader");
    await_entry(&mut j2c, &mailbox, 0, envelope).await;

    // Restart the entire surviving majority from its original directories.
    // The founder and its bootstrap address stay offline throughout recovery.
    drop((j1c, j2c, j1, j2));
    let mut j1 = Daemon::spawn(
        &["--bind-addr", &j1bind],
        &joiner_env(&j1data, &j1id, &j1adv, &peers),
    );
    let mut j2 = Daemon::spawn(
        &["--bind-addr", &j2bind],
        &joiner_env(&j2data, &j2id, &j2adv, &peers),
    );
    j1.wait_tcp(j1port, BUDGET)
        .await
        .expect("restarted voter 1 serves");
    j2.wait_tcp(j2port, BUDGET)
        .await
        .expect("restarted voter 2 serves");
    assert_eq!(await_voting_majority(all, &pair).await, membership);
    // The founder stays away, so neither restarted voter hears a leader. Each
    // counts its election timeout in ticks from the start of its loop, where
    // the first tick may fall due, before it campaigns. The zone's leader is
    // one that campaigned.
    let timing = RaftConfig::default();
    let shortest_wait = (timing.shortest_election_timeout() - timing.tick_interval).as_secs_f64();
    let started = format!("Transport loop started (zone={ZONE},");
    let campaigned = format!("raft leadership changed zone={ZONE} role=PreCandidate");
    let deadline = tokio::time::Instant::now() + BUDGET;
    let waits: Vec<f64> = loop {
        let waits: Vec<f64> = [&j1, &j2]
            .into_iter()
            .filter_map(|voter| voter.logged_between(&started, &campaigned))
            .collect();
        if !waits.is_empty() {
            break waits;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the log of neither restarted voter shows its campaign for {ZONE}:\n{}\n{}",
            j1.drain(),
            j2.drain()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        waits.iter().all(|wait| *wait >= shortest_wait),
        "a restarted voter campaigned for {ZONE} sooner than {shortest_wait} s after its loop \
         started; those that campaigned waited {waits:?} s:\n{}\n{}",
        j1.drain(),
        j2.drain()
    );
    let mut j1c = Vfs::dial_ready(j1port, BUDGET).await;
    let mut j2c = Vfs::dial_ready(j2port, BUDGET).await;
    for reader in [&mut j1c, &mut j2c] {
        reader
            .create_stream(&mailbox, "")
            .await
            .expect("reopen original mailbox after cold restart");
        await_entry(reader, &mailbox, 0, envelope).await;
    }
    let next = b"after cold restart";
    assert_eq!(j2c.stream_write(&mailbox, next, "").await.unwrap(), 1);
    await_entry(&mut j1c, &mailbox, 1, next).await;
    let renewal = j2c.try_lock(&seat, &holder, ttl_ms).await.unwrap();
    assert_eq!(
        renewal.as_ref(),
        Some(&holder),
        "cold majority restores the same grant"
    );
    // Both surviving voters stay up while the original founder catches up on
    // each binary. Drive the original grant through the reopened mount.
    let mut confirmed = vec![envelope.as_slice(), next.as_slice()];
    for (binary, message, release_after_renewal) in [
        (common::bin(), b"after founder upgrade".as_slice(), false),
        (
            baseline.as_str(),
            b"after founder rollback".as_slice(),
            true,
        ),
    ] {
        let mut founder = Daemon::spawn_binary(binary, &founder_args, &founder_settings);
        founder
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .expect("reopened founder installs its shared mount");
        assert_eq!(await_voting_majority(all, &all).await, membership);
        let mut client = Vfs::dial_ready(fport, BUDGET).await;
        let renew = client.try_lock(&seat, &holder, ttl_ms).await.unwrap();
        assert_eq!(renew.as_ref(), Some(&holder), "reopened founder renews");
        for (offset, body) in confirmed.iter().enumerate() {
            await_entry(&mut client, &mailbox, offset as u64, body).await;
        }
        let offset = confirmed.len() as u64;
        assert_eq!(
            client.stream_write(&mailbox, message, "").await.unwrap(),
            offset
        );
        for peer in [&mut j1c, &mut j2c] {
            await_entry(peer, &mailbox, offset, message).await;
        }
        confirmed.push(message);
        if release_after_renewal {
            assert!(client.unlock(&seat, &holder).await.unwrap());
        }
    }
    assert_eq!(await_voting_majority(all, &pair).await, membership);
    let replacement = j1c
        .try_lock(&seat, "", ttl_ms)
        .await
        .unwrap()
        .expect("released seat admits a new owner");
    assert_ne!(replacement, holder);
    assert!(j2c.unlock(&seat, &replacement).await.unwrap());
}
