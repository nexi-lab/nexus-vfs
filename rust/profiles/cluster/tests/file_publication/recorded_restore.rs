use super::{workspace::Workspace, *};
use nexus_raft::raft::file_publication_trials::journal::VersionSide;
use nexus_raft::transport::proto::nexus::core::FileMetadata;
use prost::Message;

#[test]
fn restore_selects_retained_pages_and_rejects_a_changed_mount_target() {
    let w = Workspace::new();
    let context = OperationContext::new("writer", "root", true, None, true);
    let owner = w.new_owner();
    let path = "/left/document";
    let key = "/archive/document";
    let alias = "/right/document";
    let first = vec![0x39; 2 * 1024 * 1024 + 7];
    let first_write = w.caller.write(path, &context, &first, 0).unwrap();
    let replacement = w.track(owner, path, b"second");
    let cold = w.cold_image();
    let initial = cold.published_file_view().unwrap().unwrap();
    let [(position, _)] = initial.journal_records(&owner).unwrap().try_into().unwrap();
    let counts = initial.objects_and_stages().unwrap();
    assert!(matches!(
        w.apply(Command::FileVersion(Operation::CommitParticipant(owner))),
        CommandResult::Success
    ));

    let stale = initial
        .prepare_body_restore(key, owner, position.clone(), VersionSide::Before, 1_000)
        .unwrap()
        .unwrap();
    let command_bytes = bincode::serialized_size(&Command::FileVersion(stale.clone())).unwrap();
    assert!(
        command_bytes < 4096,
        "restore command size: {command_bytes}"
    );
    assert!(super::workspace::set_mime(
        &w.observer,
        &context,
        alias,
        "text/updated"
    ));
    assert!(
        matches!(w.apply(Command::FileVersion(stale)), CommandResult::Error(reason) if reason == "restore target changed")
    );
    assert_eq!(
        w.observer
            .read(alias, &context, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"second".as_slice())
    );
    assert!(w
        .files
        .restore_recorded_body(path, [0; 16], position.clone(), VersionSide::Before)
        .is_err());

    let restored = w
        .files
        .restore_recorded_body(path, owner, position.clone(), VersionSide::Before)
        .unwrap();
    let prev = restored.previous.unwrap();
    assert_eq!(prev.content_id.as_ref(), Some(&replacement));
    assert_eq!(restored.selected.content_id, first_write.content_id);
    assert_eq!(restored.selected.gen, prev.gen + 1);
    assert_eq!(restored.selected.version, prev.version + 1);
    assert_eq!(
        w.observer
            .read(alias, &context, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(first.as_slice())
    );
    let after = w.cold_image();
    let view = after.published_file_view().unwrap().unwrap();
    assert_eq!(view.objects_and_stages().unwrap(), counts);
    let row = FileMetadata::decode(view.metadata(key).unwrap().unwrap().as_slice()).unwrap();
    assert_eq!(
        view.head_body(key, &row.content_id, contracts::FileRange::WHOLE)
            .unwrap(),
        first
    );
    let back = w
        .files
        .restore_recorded_body(path, owner, position, VersionSide::After)
        .unwrap();
    assert_eq!(back.selected.content_id.as_ref(), Some(&replacement));
    assert_eq!(
        w.observer
            .read(alias, &context, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"second".as_slice())
    );
    println!(
        "RESTORE body_bytes={} command_bytes={command_bytes} before_after_counts={counts:?}",
        first.len()
    );
}

#[test]
#[ignore = "measure ordinary mounted rewrites and journal restores in a single voting zone"]
fn measure_restore_and_rewrite() {
    let w = Workspace::new();
    let ctx = OperationContext::new("writer", "root", true, None, true);
    for size in [4096usize, 2 * 1024 * 1024] {
        let path = format!("/left/bench-{size}");
        let alias = format!("/right/bench-{size}");
        let before: Vec<_> = (0..size).map(|i| (i % 239) as u8).collect();
        let after: Vec<_> = before.iter().map(|v| v ^ 0xff).collect();
        assert!(w.caller.write(&path, &ctx, &before, 0).unwrap().hit);
        let owner = w.new_owner();
        w.track(owner, &path, &after);
        let initial = w.cold_image();
        let [(position, _)] = initial
            .published_file_view()
            .unwrap()
            .unwrap()
            .journal_records(&owner)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(matches!(
            w.apply(Command::FileVersion(Operation::CommitParticipant(owner))),
            CommandResult::Success
        ));
        let mut timings = [Vec::new(), Vec::new()];
        for round in 0..22 {
            for (side, bytes, method) in [
                (VersionSide::Before, &before, round % 2),
                (VersionSide::After, &after, 1 - round % 2),
            ] {
                let start = Instant::now();
                if method == 0 {
                    w.files
                        .restore_recorded_body(&path, owner, position.clone(), side)
                        .unwrap();
                } else {
                    assert!(w.caller.write(&path, &ctx, bytes, 0).unwrap().hit);
                }
                let elapsed = start.elapsed().as_micros();
                assert_eq!(
                    w.observer.read(&alias, &ctx, 0, 0).unwrap().data.as_deref(),
                    Some(bytes.as_slice())
                );
                if round >= 2 {
                    timings[method].push(elapsed);
                }
            }
        }
        for (label, mut samples) in ["restore", "rewrite"].into_iter().zip(timings) {
            samples.sort_unstable();
            println!(
                "RESTORE_TIMING method={label} bytes={size} n={} p50_us={} p95_us={}",
                samples.len(),
                samples[9],
                samples[18]
            );
        }
    }
}
