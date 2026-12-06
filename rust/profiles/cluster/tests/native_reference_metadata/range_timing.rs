//! Interleaved samples through the ordinary client on the member opposite the disk.
use super::{authorized_reader::enroll_reader, NexusVfsServiceClient, StatRequest, Vfs, BUDGET};
use kernel::kernel::vfs_proto::{BatchReadItemRequest, BatchReadRequest};
use std::io::{Seek, SeekFrom, Write};
use std::time::Instant;

const ROOT: &str = "/agents/files";
pub(super) const SMALL: &str = "/agents/files/small";
pub(super) const LARGE: &str = "/agents/files/large";
const SIZES: [u64; 2] = [16, 64 * 1024 * 1024];

async fn mount_stat(client: &mut NexusVfsServiceClient<tonic::transport::Channel>) -> u128 {
    let start = Instant::now();
    let stat = client
        .stat(StatRequest {
            path: ROOT.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let elapsed = start.elapsed().as_micros();
    assert!(stat.found && stat.is_directory && !stat.is_error);
    elapsed
}

async fn one_byte(client: &mut Vfs, path: &str, size: u64) -> u128 {
    let request = BatchReadRequest {
        items: vec![BatchReadItemRequest {
            path: path.into(),
            offset: size - 1,
            length: Some(1),
        }],
        ..Default::default()
    };
    let start = Instant::now();
    let response = client.rpc().batch_read(request).await.unwrap().into_inner();
    let elapsed = start.elapsed().as_micros();
    let [item] = response.results.as_slice() else {
        panic!("expected one read result")
    };
    assert!(!item.is_error && item.content == b"z", "{item:?}");
    elapsed
}

fn report(operation: &str, mut samples: Vec<u128>) {
    samples.sort_unstable();
    let at = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
    println!(
        "NATIVE_RANGE {operation} n={} p50_us={} p95_us={}",
        samples.len(),
        at(50),
        at(95)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures ordinary cross-member reads and concurrent mount Stat"]
async fn measure_remote_ranges_and_concurrent_mount_stat() {
    let [mut receiver, source] = enroll_reader(true, &[ROOT, SMALL, LARGE]).await;
    create_files(&source.host.disk);
    measure(&mut receiver.client).await;
}

pub(super) fn create_files(disk: &std::path::Path) {
    for (path, size) in [SMALL, LARGE].into_iter().zip(SIZES) {
        let name = std::path::Path::new(path).file_name().unwrap();
        let mut file = std::fs::File::create(disk.join(name)).unwrap();
        file.seek(SeekFrom::Start(size - 1)).unwrap();
        file.write_all(b"z").unwrap();
    }
}

pub(super) async fn measure(receiver: &mut Vfs) {
    let until = Instant::now() + BUDGET;
    loop {
        let stat = receiver.stat(LARGE, "").await.unwrap();
        if stat.found && !stat.is_error {
            break;
        }
        assert!(
            Instant::now() < until,
            "original grant did not become visible: {stat:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let mut metadata = receiver.rpc().clone();
    let mut idle = Vec::new();
    let mut reads = [Vec::new(), Vec::new()];
    let mut concurrent = [Vec::new(), Vec::new()];
    for round in 0..25 {
        let elapsed = mount_stat(&mut metadata).await;
        if round > 0 {
            idle.push(elapsed);
        }
        for i in [round % 2, 1 - round % 2] {
            let (read, stat) = tokio::join!(
                one_byte(receiver, [SMALL, LARGE][i], SIZES[i]),
                mount_stat(&mut metadata)
            );
            if round > 0 {
                reads[i].push(read);
                concurrent[i].push(stat);
            }
        }
    }
    let [small_reads, large_reads] = reads;
    let [small_stat, large_stat] = concurrent;
    report("idle_mount_stat", idle);
    report("small_tail", small_reads);
    report("large_tail", large_reads);
    report("mount_stat_alongside_small_tail", small_stat);
    report("mount_stat_alongside_large_tail", large_stat);
}
