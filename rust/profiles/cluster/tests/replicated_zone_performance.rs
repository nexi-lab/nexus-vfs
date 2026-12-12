//! Compare actual daemon executables on a disposable three-voter, mTLS zone.
//!
//! Run with `cargo test --release --locked -p nexus-cluster --test
//! replicated_zone_performance -- --ignored --test-threads=1 --nocapture`.
//! Set `NEXUS_BENCH_CLUSTER_BINARY` to compare a separately built daemon.

mod common;
#[path = "common/raft_member.rs"]
mod raft_member;

use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{
    generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
    ClientConfig, RaftApiClient,
};
use raft_member::Member;
use std::time::{Duration, Instant};

const VOTERS: [u64; 3] = [41, 42, 43];
const ZONE: &str = "profile";
const HOT: &str = "/changing";
const PROBE: &str = "/unrelated";
const AFTER_LOSS: &str = "/after-leader-loss";
const BUDGET: Duration = Duration::from_secs(45);
const SAMPLES: usize = 200;

async fn put(client: &mut RaftApiClient, path: &str, value: &str) {
    let reply = client
        .put_metadata(FileMetadata {
            path: path.into(),
            zone_id: ZONE.into(),
            content_id: value.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(reply.success, "{reply:?}");
}

async fn value(client: &mut RaftApiClient, path: &str, quorum: bool) -> Option<String> {
    let reply = client.get_metadata(path, ZONE, quorum).await.unwrap();
    assert!(reply.success, "{reply:?}");
    match reply.result.and_then(|response| response.result) {
        Some(raft_query_response::Result::GetMetadataResult(row)) => {
            row.metadata.map(|m| m.content_id)
        }
        other => panic!("unexpected metadata response: {other:?}"),
    }
}

fn report(operation: &str, mut micros: Vec<u128>) {
    assert!(micros.len() >= 20, "too few {operation} samples");
    micros.sort_unstable();
    let quantile = |p: usize| micros[(micros.len() * p).div_ceil(100) - 1];
    println!(
        "RAFT_TIMING {operation} n={} p50_us={} p95_us={}",
        micros.len(),
        quantile(50),
        quantile(95)
    );
}

struct Voters {
    daemons: Vec<common::Daemon>,
    clients: Vec<RaftApiClient>,
    reader: RaftApiClient,
    // Keep replica storage alive until the daemons stop.
    _directory: tempfile::TempDir,
}

impl Voters {
    async fn start() -> Self {
        let binary =
            std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
        let directory = tempfile::tempdir().unwrap();
        let (ca, key) = generate_zone_ca("root").unwrap();
        let members = VOTERS.map(|id| Member::new(directory.path(), id, &ca, &key));
        let leader = &members[0];
        let address = leader.endpoint();
        let config = ClientConfig {
            tls: SharedTlsConfig::new(Some(leader.tls.clone())),
            ..Default::default()
        };
        let mut daemons = vec![leader.start(&binary, ZONE, BUDGET).await];
        let mut clients = Vec::new();
        for member in &members {
            if member.id != leader.id {
                daemons.push(member.start(&binary, "personal", BUDGET).await);
                member.join(&address, ZONE, true, BUDGET).await;
                member.join(&address, ZONE, false, BUDGET).await;
            }
            clients.push(
                RaftApiClient::connect(&member.endpoint(), config.clone())
                    .await
                    .unwrap()
                    .with_zone_id(ZONE.into()),
            );
        }
        let reader = RaftApiClient::connect(&address, config)
            .await
            .unwrap()
            .with_zone_id(ZONE.into());
        Self {
            daemons,
            clients,
            reader,
            _directory: directory,
        }
    }

    async fn wait_for_marker(&mut self, expected: &str) -> u64 {
        tokio::time::timeout(BUDGET, async {
            loop {
                let mut terms = Vec::new();
                for client in &mut self.clients {
                    let info = client.get_cluster_info().await.unwrap();
                    let mut voters: Vec<_> =
                        info.config.unwrap().voters.iter().map(|v| v.id).collect();
                    voters.sort_unstable();
                    if voters == VOTERS
                        && info.leader_id == VOTERS[0]
                        && value(client, HOT, false).await.as_deref() == Some(expected)
                    {
                        terms.push(info.term);
                    }
                }
                if terms.len() == 3 && terms.iter().all(|term| *term == terms[0]) {
                    return terms[0];
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("all three voters agree before sampling")
    }

    async fn verify_leader_loss(&mut self, term: u64, prior: &str) {
        // Time the first confirmed write after losing the actual leader. Only the
        // read-only membership discovery is retried during the election.
        let lost = Instant::now();
        drop(self.daemons.remove(0));
        let survivors = &mut self.clients[1..];
        let elected = tokio::time::timeout(BUDGET, async {
            loop {
                let first = survivors[0].get_cluster_info().await.unwrap();
                let second = survivors[1].get_cluster_info().await.unwrap();
                if first.term == second.term
                    && first.term > term
                    && first.leader_id == second.leader_id
                {
                    if first.is_leader && first.leader_id == first.node_id {
                        return 0;
                    }
                    if second.is_leader && second.leader_id == second.node_id {
                        return 1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the two surviving voters elect a leader");
        let election = lost.elapsed();
        put(&mut survivors[elected], AFTER_LOSS, "new-term").await;
        let confirmed = lost.elapsed();
        for survivor in survivors {
            tokio::time::timeout(BUDGET, async {
                while value(survivor, AFTER_LOSS, false).await.as_deref() != Some("new-term") {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the final acknowledged value reaches both survivors");
            assert_eq!(
                value(survivor, HOT, false).await.as_deref(),
                Some(prior),
                "each survivor retains the last write acknowledged by the former leader"
            );
        }
        println!(
            "RAFT_FAILOVER election_us={} confirmed_us={}",
            election.as_micros(),
            confirmed.as_micros()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "compares release daemon executables on an idle host"]
async fn replicated_metadata_under_write_load() {
    measure_write_load(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "compares forwarded writes on real daemon executables on an idle host"]
async fn replicated_metadata_under_forwarded_write_load() {
    measure_write_load(1).await;
}

async fn measure_write_load(writer_index: usize) {
    let mut voters = Voters::start().await;
    put(&mut voters.clients[0], PROBE, "stable").await;
    for _ in 0..20 {
        put(&mut voters.clients[writer_index], HOT, "warmup").await;
        assert_eq!(
            value(&mut voters.reader, PROBE, true).await.as_deref(),
            Some("stable")
        );
    }
    let before = voters.wait_for_marker("warmup").await;
    let writer = &mut voters.clients[writer_index];
    let mut idle = Vec::new();
    for _ in 0..SAMPLES {
        let start = Instant::now();
        let read = value(&mut voters.reader, PROBE, true).await;
        idle.push(start.elapsed().as_micros());
        assert_eq!(read.as_deref(), Some("stable"));
    }
    report("quorum-read-idle", idle);

    let (done, mut finished) = tokio::sync::oneshot::channel();
    let writes = async {
        let mut samples = Vec::new();
        for sequence in 0..SAMPLES {
            let marker = sequence.to_string();
            let start = Instant::now();
            put(writer, HOT, &marker).await;
            samples.push(start.elapsed().as_micros());
        }
        done.send(()).unwrap();
        samples
    };
    let reads = async {
        let mut samples = Vec::new();
        loop {
            let start = Instant::now();
            tokio::select! {
                biased;
                _ = &mut finished => return samples,
                read = value(&mut voters.reader, PROBE, true) => {
                    samples.push(start.elapsed().as_micros());
                    assert_eq!(read.as_deref(), Some("stable"));
                }
            }
        }
    };
    let (writes, reads) = tokio::join!(writes, reads);
    report("committed-write", writes);
    report("quorum-read-during-writes", reads);
    let final_value = (SAMPLES - 1).to_string();
    let mut terms = Vec::new();
    for client in &mut voters.clients {
        tokio::time::timeout(BUDGET, async {
            while value(client, HOT, false).await.as_deref() != Some(&final_value) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("each disk applies the last timed write");
        let after = client.get_cluster_info().await.unwrap();
        assert_eq!(after.leader_id, VOTERS[0]);
        assert!(after.term >= before);
        terms.push(after.term);
    }
    println!("RAFT_TERMS before={before} after={terms:?}");

    voters.verify_leader_loss(terms[0], &final_value).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures real release-daemon failover on an idle host"]
async fn idle_majority_recovers_after_leader_loss() {
    let mut voters = Voters::start().await;
    put(&mut voters.clients[0], HOT, "before-loss").await;
    let term = voters.wait_for_marker("before-loss").await;
    voters.verify_leader_loss(term, "before-loss").await;
}
