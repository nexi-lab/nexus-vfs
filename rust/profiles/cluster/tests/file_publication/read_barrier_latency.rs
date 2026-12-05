//! Run a single opt-in cohort with `cargo test --locked -p nexus-cluster
//! --test file_publication read_barrier_latency::three_voter_follower --
//! --exact --ignored --nocapture`. All members use independent stores on
//! this host. The split probe alternates with normal mounted Stat and times
//! the fresh ReadIndex request, including local driver queueing and I/O.

use super::overwrite_latency::{timed_overwrites, BYTES, INTERVAL, SMALL, WRITES};
use super::*;
use nexus_raft::raft::{FullStateMachine, ZoneConsensus};
use nexus_raft::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use std::sync::Barrier;

struct Sample {
    start: Instant,
    method: &'static str,
    total: Duration,
    // Quorum confirmation, wait for local application, open view, read and decode row.
    phases: [Duration; 4],
    through: Option<u64>,
    error: Option<String>,
}

struct Reader {
    fs: Arc<Kernel>,
    node: ZoneConsensus<FullStateMachine>,
    runtime: tokio::runtime::Handle,
    content_id: String,
}

impl Reader {
    fn sample(&self, split: bool) -> Sample {
        let start = Instant::now();
        let mut sample = Sample {
            start,
            method: if split { "split" } else { "stat" },
            total: Duration::ZERO,
            phases: [Duration::ZERO; 4],
            through: None,
            error: None,
        };
        let result = if split {
            self.runtime.block_on(self.split_read(&mut sample))
        } else {
            self.fs
                .try_stat("/probe/small", "root")
                .map(|row| {
                    let row = row.expect("the probe file disappeared");
                    assert_eq!(row.size, SMALL.len() as u64);
                    assert_eq!(row.content_id.as_deref(), Some(self.content_id.as_str()));
                })
                .map_err(|error| error.to_string())
        };
        sample.total = start.elapsed();
        sample.error = result.err();
        sample
    }

    // Exercise the same read guarantee with individually observable boundaries.
    // Both clients use a new quorum round and a fresh immutable view for every sample.
    async fn split_read(&self, sample: &mut Sample) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let result = tokio::time::timeout_at(deadline, self.node.leader_commit_index()).await;
        let confirmed = Instant::now();
        sample.phases[0] = confirmed - sample.start;
        let index = result
            .map_err(|_| "quorum deadline".to_owned())?
            .map_err(|e| e.to_string())?;
        sample.through = Some(index);
        let applied = self.node.await_applied(index, deadline).await;
        let visible = Instant::now();
        sample.phases[1] = visible - confirmed;
        applied.map_err(|at| format!("local apply {at} below {index}"))?;
        let view = tokio::time::timeout_at(
            deadline,
            self.node
                .with_state_machine(|state| state.published_file_view()),
        )
        .await;
        let pinned = Instant::now();
        sample.phases[2] = pinned - visible;
        let view = view
            .map_err(|_| "view deadline".to_owned())?
            .unwrap()
            .expect("active file view");
        let bytes = view
            .metadata("/archive/small")
            .unwrap()
            .expect("file in confirmed namespace");
        let row = FileMetadata::decode(bytes.as_slice()).unwrap();
        sample.phases[3] = pinned.elapsed();
        assert_eq!(row.path, "/archive/small");
        assert_eq!(row.size, SMALL.len() as i64);
        assert_eq!(row.content_id, self.content_id);
        Ok(())
    }
}

fn report(label: &str, samples: &[Sample]) {
    for method in ["stat", "split"] {
        let selected: Vec<_> = samples.iter().filter(|s| s.method == method).collect();
        let mut elapsed: Vec<_> = selected
            .iter()
            .filter(|s| s.error.is_none())
            .map(|s| s.total)
            .collect();
        elapsed.sort_unstable();
        if !elapsed.is_empty() {
            let p95 = elapsed[(elapsed.len() * 95).div_ceil(100) - 1].as_micros();
            let refused = selected.len() - elapsed.len();
            println!("READ_SUMMARY phase={label} method={method} successful={} refused={refused} p95_us={p95}", elapsed.len());
        }
        for sample in &selected {
            let [quorum, applied, open, row] = sample.phases.map(|time| time.as_micros());
            println!("READ_SAMPLE phase={label} method={method} total_us={} quorum_us={quorum} apply_us={applied} open_us={open} row_us={row} index={:?} error={:?}", sample.total.as_micros(), sample.through, sample.error);
        }
    }
}

fn measure(voters: usize, follower: bool) {
    let zone = "file-read-latency";
    let disks: Vec<_> = (0..voters).map(|_| tempfile::tempdir().unwrap()).collect();
    let (nodes, addresses, lead) = start_voting_zone(zone, &disks);
    select_empty_zone(&nodes[lead], zone);
    let kernels: Vec<_> = nodes
        .iter()
        .zip(&addresses)
        .map(|(node, addr)| {
            for mount in ["/left", "/probe"] {
                node.mount_subtree("root", mount, zone, "/archive", false)
                    .unwrap();
            }
            mount_kernel(node, addr, None)
        })
        .collect();
    let consensus: Vec<_> = nodes
        .iter()
        .map(|node| node.get_zone(zone).unwrap().consensus_node())
        .collect();
    let roles = |phase| {
        consensus
            .iter()
            .map(|node| {
                let term = node.term();
                let leader = node.leader_id();
                println!(
                    "READ_TERM phase={phase} node={} term={term} leader={leader:?}",
                    node.id()
                );
                (term, leader)
            })
            .collect::<Vec<_>>()
    };
    let at = if follower { (lead + 1) % voters } else { lead };
    let ctx = OperationContext::new("writer", "root", true, None, true);
    let payloads = [vec![0x35; BYTES], vec![0xca; BYTES]];
    roles("before_warmup");
    let probe = kernels[lead].write("/probe/small", &ctx, SMALL, 0).unwrap();
    let first = kernels[lead]
        .write("/left/large", &ctx, &payloads[1], 0)
        .unwrap();
    let reader = Reader {
        fs: kernels[at].clone(),
        node: consensus[at].clone(),
        runtime: nodes[at].runtime_handle(),
        content_id: probe.content_id.unwrap(),
    };
    println!(
        "READ_COHORT voters={voters} leader={} reader={}",
        consensus[lead].id(),
        reader.node.id()
    );
    let idle = |label| {
        let samples: Vec<_> = (0..40)
            .map(|n| {
                let sample = reader.sample(n % 2 == 1);
                std::thread::sleep(INTERVAL);
                sample
            })
            .collect();
        report(label, &samples);
        samples.iter().all(|s| s.error.is_none())
    };
    let idle_before = idle("before");
    let baseline = roles("before_overwrites");
    let barrier = Barrier::new(2);
    let (windows, mut samples) = std::thread::scope(|workers| {
        let writer = workers.spawn(|| {
            barrier.wait();
            timed_overwrites(&kernels[lead], &ctx, &payloads)
        });
        barrier.wait();
        let mut samples = Vec::new();
        while !writer.is_finished() {
            samples.push(reader.sample(samples.len() % 2 == 1));
            std::thread::sleep(INTERVAL);
        }
        (writer.join().unwrap(), samples)
    });
    let after_writes = roles("after_overwrites");
    samples.retain(|s| {
        windows
            .iter()
            .any(|w| w.start <= s.start && s.start < w.end)
    });
    report("overwriting", &samples);
    for window in &windows {
        println!(
            "READ_COHORT_WRITE bytes={BYTES} elapsed_us={}",
            (window.end - window.start).as_micros()
        );
    }
    let idle_after = idle("after");
    let final_id = &windows.last().unwrap().content_id;
    let final_bytes = &payloads[(WRITES - 1) % 2];
    for (kernel, node) in kernels.iter().zip(&consensus) {
        let latest = kernel.read("/left/large", &ctx, 0, 0).unwrap();
        assert_eq!(latest.gen, first.gen + WRITES as u64);
        assert_eq!(latest.content_id.as_ref(), Some(final_id));
        assert_eq!(latest.data.as_deref(), Some(final_bytes.as_slice()));
        println!(
            "READ_RECOVERY node={} gen={} bytes={} content_id={final_id}",
            node.id(),
            latest.gen,
            final_bytes.len()
        );
    }
    let recovered = roles("after_readback");
    for node in nodes {
        node.shutdown();
    }
    for method in ["stat", "split"] {
        assert!(
            samples
                .iter()
                .any(|s| s.method == method && s.error.is_none()),
            "no successful {method} sample during overwrites"
        );
    }
    assert!(idle_before && idle_after, "idle read refused");
    let writer_role = (baseline[lead].0, Some(consensus[lead].id()));
    assert!(
        baseline.iter().all(|role| *role == writer_role),
        "writer lost leadership before measured overwrites"
    );
    assert_eq!(
        baseline, after_writes,
        "election during measured overwrites"
    );
    assert_eq!(after_writes, recovered, "election during recovery");
}

#[test]
#[ignore = "measure same-zone mounted reads and ReadIndex phases"]
fn one_voter() {
    measure(1, false)
}

#[test]
#[ignore = "measure mounted reads and ReadIndex phases at a three-voter leader"]
fn three_voter_leader() {
    measure(3, false)
}

#[test]
#[ignore = "measure mounted reads and ReadIndex phases at a three-voter follower"]
fn three_voter_follower() {
    measure(3, true)
}
