use super::*;

#[test]
#[ignore = "measure mounted quorum reads and metadata queries on an idle host"]
fn measure_mounted_imported_and_generated_reads() {
    let data = tempfile::tempdir().unwrap();
    let native = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(41, data.path(), address, None);
    let zone = manager.create_zone("archive").unwrap();
    assert!(zone.wait_for_leader(DEADLINE));
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let bytes = vec![31; 4096];
    let (_, page) = import_origin::write_legacy_file(
        &manager,
        "archive",
        address,
        Arc::new(PathLocalBackend::new(native.path(), false).unwrap()),
        "/imported",
        &bytes,
        &ctx,
    );
    let node = zone.consensus_node();
    let rt = manager.runtime_handle();
    rt.block_on(node.enable_file_format()).unwrap();
    let manifest = import_origin::import_manifest(std::slice::from_ref(&page));
    for op in [
        Operation::ImportPage(page),
        Operation::activate_publication(manifest),
    ] {
        assert!(matches!(
            rt.block_on(node.propose(Command::FileVersion(op))).unwrap(),
            CommandResult::Success
        ));
    }
    manager
        .mount_subtree("root", "/shared", "archive", "/", false)
        .unwrap();
    let kernel = mount_kernel(&manager, address, None);
    assert!(
        kernel
            .write("/shared/generated", &ctx, &bytes, 0)
            .unwrap()
            .hit
    );
    let paths = ["/shared/imported", "/shared/generated"];
    let mut reads = [Vec::new(), Vec::new()];
    let mut stats = [Vec::new(), Vec::new()];
    for round in 0..220 {
        for i in [round % 2, 1 - round % 2] {
            let start = Instant::now();
            let read = kernel.read(paths[i], &ctx, 0, 0).unwrap();
            let elapsed = start.elapsed();
            assert_eq!(read.data.as_deref(), Some(bytes.as_slice()));
            let start = Instant::now();
            let stat = kernel.try_stat(paths[i], "root").unwrap().unwrap();
            let stat_elapsed = start.elapsed();
            assert_eq!(stat.size, bytes.len() as u64);
            if round >= 20 {
                reads[i].push(elapsed.as_micros());
                stats[i].push(stat_elapsed.as_micros());
            }
        }
    }
    for (op, samples) in [("read", reads), ("stat", stats)] {
        for (path, mut series) in paths.into_iter().zip(samples) {
            series.sort_unstable();
            eprintln!(
                "{op} {path} bytes={} n={} p50_us={} p95_us={}",
                bytes.len(),
                series.len(),
                series[99],
                series[189]
            );
        }
    }
    manager.shutdown();
}
