use super::{workspace::Workspace, *};
use std::sync::Barrier;

const BYTES: usize = 8 * 1024 * 1024;
const WRITES: usize = 4;
const SMALL: &[u8] = b"unrelated";
const INTERVAL: Duration = Duration::from_millis(10);

fn sample_stat(kernel: &Kernel) -> u128 {
    let start = Instant::now();
    let metadata = kernel.try_stat("/right/small", "root").unwrap().unwrap();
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
    let w = Workspace::new();
    let ctx = OperationContext::new("writer", "root", true, None, true);
    let payloads = [vec![0x35; BYTES], vec![0xca; BYTES]];
    assert!(w.caller.write("/left/small", &ctx, SMALL, 0).unwrap().hit);
    assert!(
        w.caller
            .write("/left/large", &ctx, &payloads[1], 0)
            .unwrap()
            .hit
    );
    for _ in 0..10 {
        sample_stat(&w.observer);
    }
    measure_idle(&w.observer, "idle_before");
    let barrier = Barrier::new(2);
    let (intervals, samples) = std::thread::scope(|workers| {
        let writer = workers.spawn(|| {
            let mut intervals = Vec::new();
            barrier.wait();
            for n in 0..WRITES {
                let started = Instant::now();
                let result = w
                    .caller
                    .write("/left/large", &ctx, &payloads[n % 2], 0)
                    .unwrap();
                intervals.push((started, Instant::now()));
                assert!(result.hit);
            }
            intervals
        });
        barrier.wait();
        let mut samples = Vec::new();
        while !writer.is_finished() {
            let started = Instant::now();
            samples.push((started, sample_stat(&w.observer)));
            std::thread::sleep(INTERVAL);
        }
        (writer.join().unwrap(), samples)
    });
    let mut overlapping: Vec<_> = samples
        .into_iter()
        .filter(|(started, _)| {
            intervals
                .iter()
                .any(|(begin, end)| begin <= started && started < end)
        })
        .map(|(_, duration)| duration)
        .collect();
    report("overwriting", &mut overlapping);
    for (start, end) in intervals {
        println!(
            "MOUNTED_OVERWRITE bytes={BYTES} elapsed_us={}",
            (end - start).as_micros()
        );
    }
    measure_idle(&w.observer, "idle_after");
    assert_eq!(
        w.observer
            .read("/right/large", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(payloads[(WRITES - 1) % 2].as_slice())
    );
}
