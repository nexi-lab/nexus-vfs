//! Warm public reads after reopening the original disks and endpoint.
use super::{common, env, free_port, Daemon, BUDGET};
use std::time::Instant;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "local performance measurement; run with --ignored --nocapture"]
async fn mounted_read_latency_after_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let id = tmp.path().join("identity");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let e = env(data.to_str().unwrap(), id.to_str().unwrap(), &addr);
    let binary = std::env::var("NEXUS_BENCH_CLUSTER_BINARY")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_nexusd-cluster").into());
    let start = || Daemon::spawn_binary(&binary, &["--bind-addr", &addr], &e);
    let bytes = b"one edition, two mount spellings";
    let paths = ["/books/edition", "/catalog/shelf/edition"];
    let expected = {
        let mut daemon = start();
        daemon.wait_ready(BUDGET).await.unwrap();
        let mut runtime = common::ZoneRuntime::dial_ready(port, BUDGET).await;
        for zone in ["books", "catalog"] {
            common::after_election(BUDGET, async || runtime.zone_create(zone, zone, "").await)
                .await
                .unwrap();
        }
        for (parent, path, target) in [
            ("root", "/books", "books"),
            ("root", "/catalog", "catalog"),
            ("catalog", "/shelf", "books"),
        ] {
            let operation = format!("publish-{parent}-{target}");
            common::after_election(BUDGET, async || {
                runtime
                    .zone_mount(parent, path, target, &operation, "")
                    .await
            })
            .await
            .unwrap();
        }
        let mut client = common::Vfs::dial_ready(port, BUDGET).await;
        client.write_file(paths[0], bytes, "").await.unwrap();
        let published = client.stat(paths[0], "").await.unwrap();
        assert!(published.found && !published.is_error && !published.content_id.is_empty());
        published
    };

    let mut daemon = start();
    daemon.wait_ready(BUDGET).await.unwrap();
    let mut client = common::Vfs::dial_ready(port, BUDGET).await;
    let mut samples: [Vec<u128>; 4] = std::array::from_fn(|_| Vec::with_capacity(300));
    for round in 0..320 {
        for offset in 0..4 {
            let case = (round + offset) % 4;
            let path = paths[case / 2];
            let start = Instant::now();
            let elapsed = if case % 2 == 0 {
                let stat = client.stat(path, "").await.unwrap();
                let elapsed = start.elapsed();
                assert!(stat.found && !stat.is_error);
                assert_eq!(stat.zone_id, "books");
                assert_eq!(stat.content_id, expected.content_id);
                assert_eq!(stat.gen, expected.gen);
                elapsed
            } else {
                let body = client.read_file(path, "").await.unwrap();
                let elapsed = start.elapsed();
                assert_eq!(body, bytes);
                elapsed
            };
            if round >= 20 {
                samples[case].push(elapsed.as_micros());
            }
        }
    }
    for (name, mut values) in [
        "stat_one_hop",
        "read_one_hop",
        "stat_two_hops",
        "read_two_hops",
    ]
    .into_iter()
    .zip(samples)
    {
        values.sort_unstable();
        let n = values.len();
        println!(
            "MOUNT_TIMING {name} n={n} p50_us={} p95_us={}",
            values[n.div_ceil(2) - 1],
            values[(n * 95).div_ceil(100) - 1]
        );
    }
}
