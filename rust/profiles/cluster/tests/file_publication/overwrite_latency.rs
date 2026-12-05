use super::*;
use std::sync::Barrier;

pub(super) const BYTES: usize = 8 * 1024 * 1024;
pub(super) const WRITES: usize = 4;
pub(super) const SMALL: &[u8] = b"unrelated";
pub(super) const INTERVAL: Duration = Duration::from_millis(10);

fn sample_stat(kernel: &Kernel) -> u128 {
    let start = Instant::now();
    let metadata = kernel.try_stat("/probe/small", "root").unwrap().unwrap();
    let elapsed = start.elapsed().as_micros();
    assert_eq!(metadata.size, SMALL.len() as u64);
    elapsed
}

fn report(phase: &str, samples: &mut [u128]) {
    assert!(!samples.is_empty());
    samples.sort_unstable();
    let percentile = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
    println!(
        "UNRELATED_STAT phase={phase} samples={} p50_us={} p95_us={} max_us={}",
        samples.len(),
        percentile(50),
        percentile(95),
        samples.last().unwrap()
    );
}

fn measure_idle(kernel: &Kernel, phase: &str) {
    let mut samples = Vec::new();
    for _ in 0..100 {
        samples.push(sample_stat(kernel));
        std::thread::sleep(INTERVAL);
    }
    report(phase, &mut samples);
}

#[test]
#[ignore = "measure unrelated mounted Stat during sustained large overwrites"]
fn unrelated_stat_during_mounted_overwrites() {
    measure_mounted_overwrites("documents");
}

#[test]
#[ignore = "measure mounted Stat in another Raft group on the same node during large overwrites"]
fn unrelated_stat_in_another_zone_during_mounted_overwrites() {
    measure_mounted_overwrites("index");
}

pub(super) struct WriteWindow {
    pub start: Instant,
    pub end: Instant,
    pub content_id: String,
}

pub(super) fn timed_overwrites(
    caller: &Kernel,
    ctx: &OperationContext,
    payloads: &[Vec<u8>; 2],
) -> Vec<WriteWindow> {
    (0..WRITES)
        .map(|n| {
            let started = Instant::now();
            let result = caller
                .write("/left/large", ctx, &payloads[n % 2], 0)
                .unwrap();
            let end = Instant::now();
            assert!(result.hit);
            assert_eq!(result.size, BYTES as u64);
            WriteWindow {
                start: started,
                end,
                content_id: result.content_id.unwrap(),
            }
        })
        .collect()
}

fn measure_mounted_overwrites(query_zone: &str) {
    let disk = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(83, disk.path(), address, None);
    for zone in ["documents", "index"] {
        assert!(manager.create_zone(zone).unwrap().wait_for_leader(DEADLINE));
        select_empty_zone(&manager, zone);
    }
    for (mount, zone) in [
        ("/left", "documents"),
        ("/right", "documents"),
        ("/probe", query_zone),
    ] {
        manager
            .mount_subtree("root", mount, zone, "/archive", false)
            .unwrap();
    }
    let caller = mount_kernel(&manager, address, None);
    let observer = mount_kernel(&manager, address, None);
    println!("OVERWRITE_WORKLOAD writer_zone=documents stat_zone={query_zone}");
    let ctx = OperationContext::new("writer", "root", true, None, true);
    let payloads = [vec![0x35; BYTES], vec![0xca; BYTES]];
    assert!(caller.write("/probe/small", &ctx, SMALL, 0).unwrap().hit);
    assert!(
        caller
            .write("/left/large", &ctx, &payloads[1], 0)
            .unwrap()
            .hit
    );
    for _ in 0..10 {
        sample_stat(&observer);
    }
    measure_idle(&observer, "idle_before");
    let barrier = Barrier::new(2);
    let (intervals, samples) = std::thread::scope(|workers| {
        let writer = workers.spawn(|| {
            barrier.wait();
            timed_overwrites(&caller, &ctx, &payloads)
        });
        barrier.wait();
        let mut samples = Vec::new();
        while !writer.is_finished() {
            let started = Instant::now();
            samples.push((started, sample_stat(&observer)));
            std::thread::sleep(INTERVAL);
        }
        (writer.join().unwrap(), samples)
    });
    let mut overlapping: Vec<_> = samples
        .into_iter()
        .filter(|(started, _)| {
            intervals
                .iter()
                .any(|w| w.start <= *started && *started < w.end)
        })
        .map(|(_, duration)| duration)
        .collect();
    report("overwriting", &mut overlapping);
    for window in intervals {
        println!(
            "MOUNTED_OVERWRITE bytes={BYTES} elapsed_us={}",
            (window.end - window.start).as_micros()
        );
    }
    measure_idle(&observer, "idle_after");
    assert_eq!(
        observer
            .read("/right/large", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(payloads[(WRITES - 1) % 2].as_slice())
    );

    for zone in ["documents", "index"] {
        let handle = manager.get_zone(zone).unwrap();
        let history = manager
            .runtime_handle()
            .block_on(handle.file_history())
            .unwrap()
            .unwrap();
        let changes = history
            .changes_after(None, std::num::NonZeroU8::MAX)
            .unwrap();
        let count = |path| {
            changes
                .iter()
                .filter(|(_, change)| change.path == path)
                .count()
        };
        assert_eq!(count("/archive/small"), usize::from(zone == query_zone));
        assert_eq!(
            count("/archive/large"),
            if zone == "documents" { WRITES + 1 } else { 0 }
        );
    }
    manager.shutdown();
}
