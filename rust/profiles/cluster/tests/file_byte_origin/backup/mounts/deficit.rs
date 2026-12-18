use super::*;
use crate::backup::{open_node_in_released_format, open_node_with_topology};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn backup_verification_detects_an_unaccounted_original_mount() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let data = root.join("data");
    let port = common::free_port_pair();
    let original_receipt = {
        let (_daemon, mut operator, _) = open_node(&prior, root, port).await;
        assert_eq!(
            operator
                .zone_create("library", "create-library", "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
        let receipt = operator
            .zone_mount("root", "/runtime", "library", "mount-runtime", "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "MOUNTED");
        receipt
    };
    {
        let (daemon, _, mut files) = open_node_with_topology(
            &prior,
            root,
            port,
            &[
                "--cluster-init",
                "base,library",
                "--cluster-init-mount",
                "/declared=library",
            ],
        )
        .await;
        files.create_stream("/runtime/events", "").await.unwrap();
        files
            .stream_write("/runtime/events", b"same target", "")
            .await
            .unwrap();
        let read = files
            .stream_read_at("/declared/events", 0, "")
            .await
            .unwrap();
        assert!(!read.is_error && read.data == b"same target");
        drop(files);
        daemon.stop().await;
    }
    let parent = image(&data, "root");
    let target = image(&data, "library");
    let path = root.join("mounts.json");
    let verify = |routes: &[&str]| {
        fs::write(
            &path,
            serde_json::to_vec(&json!({"parent": parent, "target": target, "paths": routes}))
                .unwrap(),
        )
        .unwrap();
        inspect(
            &data,
            "root",
            &["--verify-mount-backup", path.to_str().unwrap()],
        )
    };
    let pair = verify(&["/runtime", "/declared"]);
    let error = String::from_utf8_lossy(&pair.stderr);
    assert!(
        !pair.status.success()
            && pair.stdout.is_empty()
            && error.contains("2 original routes")
            && error.contains("target records 1 mount reference"),
        "exit {}: {}; {}",
        pair.status,
        error,
        String::from_utf8_lossy(&pair.stdout)
    );
    let single = json_output(verify(&["/runtime"]));
    assert_eq!(single["observed"]["target"]["reference_count"], 1);
    assert_eq!(parent, image(&data, "root"));
    assert_eq!(target, image(&data, "library"));

    let restored = tempfile::tempdir().unwrap();
    let restored_root = restored.path().join("node");
    common::copy_stopped_data(root, &restored_root);
    let working = restored_root.join("data");
    let manifest = restored.path().join("mounts.json");
    let recover = |work: &Path, target: &Value, paths: &[&str], target_id: uuid::Uuid| {
        fs::write(
            &manifest,
            serde_json::to_vec(&json!({
                "parent": parent, "target": target, "paths": paths
            }))
            .unwrap(),
        )
        .unwrap();
        let address = format!("127.0.0.1:{port}");
        common::nexusd()
            .arg("--data-dir")
            .arg(work)
            .arg("--identity-dir")
            .arg(restored_root.join("identity"))
            .args([
                "--bind-addr",
                &address,
                "--advertise-addr",
                &address,
                "recover-mounts",
            ])
            .arg(&manifest)
            .arg("--backup-dir")
            .arg(&data)
            .arg("--target-id")
            .arg(target_id.to_string())
            .output()
            .unwrap()
    };
    let id = uuid::Uuid::now_v7();
    let immutable = recover(&data, &target, &["/runtime"], id);
    assert!(
        !immutable.status.success()
            && String::from_utf8_lossy(&immutable.stderr).contains("separate directories")
    );
    let state = working.join("root/sm");
    let saved = restored.path().join("saved-state");
    fs::rename(&state, &saved).unwrap();
    fs::hard_link(data.join("root/sm"), &state).unwrap();
    let linked = recover(&working, &target, &["/runtime"], id);
    assert!(
        !linked.status.success()
            && String::from_utf8_lossy(&linked.stderr).contains("aliases the immutable backup")
    );
    fs::remove_file(&state).unwrap();
    fs::rename(saved, &state).unwrap();
    let bad = recover(&working, &target, &["/missing", "/runtime"], id);
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert_eq!(image(&working, "root"), parent);
    assert_eq!(image(&working, "library"), target);
    let base = image(&data, "base");
    let base_paths = released_base_paths(&data);
    let paths: Vec<_> = base_paths.iter().map(String::as_str).collect();
    let base_manifest = restored.path().join("base.json");
    fs::write(
        &base_manifest,
        serde_json::to_vec(&json!({"parent":parent,"target":base,"paths":paths})).unwrap(),
    )
    .unwrap();
    fs::write(
        &manifest,
        serde_json::to_vec(
            &json!({"parent":parent,"target":target,"paths":["/runtime","/declared"]}),
        )
        .unwrap(),
    )
    .unwrap();
    let prepared = restored.path().join("prepared");
    let stage = || {
        common::nexusd()
            .arg("stage-mount-backup")
            .args([&manifest, &base_manifest])
            .arg("--backup-dir")
            .arg(&data)
            .arg("--output")
            .arg(&prepared)
            .output()
            .unwrap()
    };
    let staged = json_output(stage());
    assert_eq!(staged["zones"], json!(["base", "library", "root"]));
    let exists = stage();
    assert!(!exists.status.success() && exists.stdout.is_empty());
    // Two custodians have the same route manifest and keep only their own original zone.
    for (zone, expected) in [("library", &target), ("root", &parent)] {
        let custody = restored.path().join(format!("{zone}-custody"));
        fs::create_dir(&custody).unwrap();
        common::copy_stopped_data(&data.join(zone), &custody.join(zone));
        let destination = restored.path().join(format!("{zone}-staged"));
        let stage_here = |zones: &[&str]| {
            let mut command = common::nexusd();
            command
                .arg("stage-mount-backup")
                .arg(&manifest)
                .arg("--backup-dir")
                .arg(&custody)
                .arg("--output")
                .arg(&destination);
            for selected in zones {
                command.arg("--zone").arg(selected);
            }
            command.output().unwrap()
        };
        for selection in [&[][..], &["absent"][..], &[zone, "absent"][..]] {
            let invalid = stage_here(selection);
            assert!(
                !invalid.status.success() && invalid.stdout.is_empty() && !destination.exists()
            );
        }
        assert_eq!(json_output(stage_here(&[zone]))["zones"], json!([zone]));
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 1);
        assert_eq!(image(&custody, zone), *expected);
        // Exercise these independent outputs through the remainder of the original-voter recovery.
        fs::rename(
            prepared.join(zone),
            restored.path().join(format!("{zone}-from-pair")),
        )
        .unwrap();
        fs::rename(destination.join(zone), prepared.join(zone)).unwrap();
    }
    // Install the prepared zones with the rest of the same working node backup.
    for zone in ["root", "library", "base"] {
        fs::rename(
            working.join(zone),
            restored.path().join(format!("unstaged-{zone}")),
        )
        .unwrap();
        fs::rename(prepared.join(zone), working.join(zone)).unwrap();
    }
    check_deletion_authority(&working, || recover(&working, &target, &["/runtime"], id));
    let interrupted = restored.path().join("interrupted");
    common::copy_stopped_data(&restored_root, &interrupted);
    let interrupted_data = interrupted.join("data");
    interrupt_original_voter(&interrupted_data, &data, &parent, &target, id);
    // An unstaged database from the very same zone still lacks the role-specific
    // provenance for these advanced stores. A mixed pair must not start either group.
    let mixed = restored.path().join("mixed");
    common::copy_stopped_data(&interrupted, &mixed);
    let mixed_data = mixed.join("data");
    fs::copy(data.join("library/sm"), mixed_data.join("library/sm")).unwrap();
    let before = image(&mixed_data, "root");
    let mixed_target = image(&mixed_data, "library");
    let invalid = recover(&mixed_data, &target, &["/runtime"], id);
    assert!(
        !invalid.status.success()
            && invalid.stdout.is_empty()
            && String::from_utf8_lossy(&invalid.stderr).contains("staged state origin"),
        "{}",
        String::from_utf8_lossy(&invalid.stderr)
    );
    assert_eq!(before, image(&mixed_data, "root"));
    assert_eq!(mixed_target, image(&mixed_data, "library"));
    // The working state from before the election is a durable applied prefix of
    // this same voter's log. Model a crash after log commit and before apply.
    let lagged = restored.path().join("before-apply");
    common::copy_stopped_data(&interrupted, &lagged);
    let lagged_data = lagged.join("data");
    for zone in ["library", "root"] {
        fs::copy(
            working.join(zone).join("sm"),
            lagged_data.join(zone).join("sm"),
        )
        .unwrap();
    }
    let lagged_result = recover(&lagged_data, &target, &["/runtime"], id);
    assert!(
        lagged_result.status.success(),
        "retry with a committed unapplied suffix: {}",
        String::from_utf8_lossy(&lagged_result.stderr)
    );
    let interrupted_result = recover(&interrupted.join("data"), &target, &["/runtime"], id);
    assert!(
        interrupted_result.status.success(),
        "retry after the first election: {}",
        String::from_utf8_lossy(&interrupted_result.stderr)
    );
    let first = json_output(recover(&working, &target, &["/runtime"], id));
    let generation = first["grants"]["/runtime"].as_u64().unwrap();
    assert_reference_count(&working, 1);
    let both = json_output(recover(&working, &target, &["/declared", "/runtime"], id));
    assert_eq!(both["grants"]["/runtime"], generation);
    assert_ne!(both["grants"]["/declared"].as_u64().unwrap(), generation);
    assert_eq!(both["target_id"], id.to_string());
    let replayed = json_output(recover(&working, &target, &["/declared", "/runtime"], id));
    assert_eq!(both, replayed);
    assert_reference_count(&working, 2);
    let wrong = recover(&working, &target, &["/declared"], uuid::Uuid::now_v7());
    assert!(!wrong.status.success() && wrong.stdout.is_empty());
    json_output(recover(&working, &base, &paths, uuid::Uuid::now_v7()));

    let (_daemon, mut operator, mut files) = open_node(common::bin(), &restored_root, port).await;
    for path in ["/declared/events", "/runtime/events"] {
        let read = files.stream_read_at(path, 0, "").await.unwrap();
        assert!(
            !read.is_error && read.data == b"same target",
            "{path}, error={}, bytes={:?}",
            read.is_error,
            read.data
        );
    }
    let mut replay = operator
        .zone_mount("root", "/runtime", "library", "mount-runtime", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, original_receipt);
    assert_eq!(parent, image(&data, "root"));
    assert_eq!(target, image(&data, "library"));
    drop((_daemon, files, operator));
    let (_old, _, mut original_files) = open_node(&prior, root, port).await;
    let original = original_files
        .stream_read_at("/declared/events", 0, "")
        .await
        .unwrap();
    assert!(!original.is_error && original.data == b"same target");
}

fn check_deletion_authority(working: &Path, recover: impl Fn() -> std::process::Output) {
    let epoch = contracts::CONTROL_ZONE_ID;
    let control = working.join(epoch);
    let archive = tempfile::tempdir().unwrap();
    let original = archive.path().join("original");
    fs::rename(&control, &original).unwrap();
    let voters = || [image(working, "root"), image(working, "library")];
    let before = voters();
    let refused = |expected: &str| {
        let output = recover();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && output.stdout.is_empty() && error.contains(expected),
            "expected {expected:?}; exit {}, stdout {}, stderr {error}",
            output.status,
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(before, voters());
    };
    refused(epoch);

    // Each control image is a disposable copy. Parent and target stay at the same cut.
    for (zone, bytes, expected) in [
        (
            "library",
            b"{".as_slice(),
            "deletion record decode for 'library'",
        ),
        (
            "root",
            br#"{"deletion_epoch":18446744073709551615,"deleted_at_ms":1,"initiated_by_node":1}"#
                .as_slice(),
            "zone 'root' has a published deletion",
        ),
    ] {
        common::copy_stopped_data(&original, &control);
        tokio::task::block_in_place(|| {
            let manager = recovery_manager(working, &[epoch]);
            let group = manager.get_zone(epoch).unwrap();
            assert!(group.wait_for_leader(crate::backup::BUDGET));
            let records = nexus_raft::control_state_store::ControlStateStore::new(
                group.consensus_node(),
                manager.runtime_handle(),
                contracts::CONTROL_NS_ZONE_REGISTRY,
            );
            records.put(&format!("deleted/{zone}"), bytes).unwrap();
            manager.shutdown();
        });
        refused(expected);
        fs::rename(&control, archive.path().join(zone)).unwrap();
    }
    fs::rename(original, control).unwrap();
}

fn assert_reference_count(working: &Path, expected: i64) {
    tokio::task::block_in_place(|| {
        let manager = recovery_manager(working, &["library"]);
        let library = manager.get_zone("library").unwrap();
        assert!(library.wait_for_leader(crate::backup::BUDGET));
        assert_eq!(
            manager.get_links_count_linearizable("library").unwrap(),
            Some(expected)
        );
        manager.shutdown();
    });
}

fn interrupt_original_voter(
    data: &Path,
    source: &Path,
    parent: &Value,
    image: &Value,
    target_id: uuid::Uuid,
) {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "backup::mounts::deficit::stop_before_enrollment",
            "--nocapture",
        ])
        .env("NEXUS_TEST_ORIGINAL_VOTER", data)
        .env("NEXUS_TEST_ARCHIVE", source)
        .env(
            "NEXUS_TEST_PARENT_IMAGE",
            serde_json::to_string(parent).unwrap(),
        )
        .env(
            "NEXUS_TEST_ORIGINAL_IMAGE",
            serde_json::to_string(image).unwrap(),
        )
        .env("NEXUS_TEST_ORIGINAL_ID", target_id.to_string())
        .env("RUST_LOG", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        while std::io::BufRead::read_line(&mut reader, &mut line).unwrap() > 0 {
            if line.contains("original voter elected before enrollment") {
                let _ = tx.send(());
                break;
            }
            line.clear();
        }
        let _ = reader.read_to_end(&mut Vec::new());
    });
    let ready = rx.recv_timeout(crate::backup::BUDGET);
    let _ = child.kill();
    let _ = child.wait();
    reader.join().unwrap();
    ready.expect("voter elected before enrollment");
}

#[test]
fn stop_before_enrollment() {
    use std::io::{Read, Write};
    let Some(data) = std::env::var_os("NEXUS_TEST_ORIGINAL_VOTER") else {
        return;
    };
    let image = serde_json::from_str(&std::env::var("NEXUS_TEST_ORIGINAL_IMAGE").unwrap()).unwrap();
    let id = uuid::Uuid::parse_str(&std::env::var("NEXUS_TEST_ORIGINAL_ID").unwrap()).unwrap();
    let manager = recovery_manager(Path::new(&data), &[]);
    let rt = manager.runtime_handle();
    let cut = backup(&image);
    let working = ZonePersistence::open(Path::new(&data), "library").unwrap();
    let staged = nexus_raft::raft::mount_backup::PreparedMountReplica::read(&working, cut).unwrap();
    let _target = staged.open_target(&manager.registry(), &rt).unwrap();
    let source = std::env::var_os("NEXUS_TEST_ARCHIVE").unwrap();
    let parent =
        backup(&serde_json::from_str(&std::env::var("NEXUS_TEST_PARENT_IMAGE").unwrap()).unwrap());
    let original_parent = VerifiedMountReplica::read(
        &ZonePersistence::open(Path::new(&source), "root").unwrap(),
        parent.raft_sha256,
        parent.state_sha256,
    )
    .unwrap();
    let staged_parent = nexus_raft::raft::mount_backup::PreparedMountReplica::read(
        &ZonePersistence::open(Path::new(&data), "root").unwrap(),
        parent,
    )
    .unwrap();
    let _parent = staged_parent
        .open_parent(&manager.registry(), original_parent, &rt)
        .unwrap();
    let root = manager.get_zone("root").unwrap();
    assert!(root.wait_for_leader(crate::backup::BUDGET));
    rt.block_on(root.consensus_node().read_linearizable(|_| ()))
        .unwrap();
    let group = manager.get_zone("library").unwrap();
    assert!(group.wait_for_leader(crate::backup::BUDGET));
    assert!(rt
        .block_on(
            group
                .consensus_node()
                .read_mount_reference_receipt(Operation::EnrollOriginal {
                    target: *id.as_bytes(),
                    backup: cut.commitment("library")
                })
        )
        .unwrap()
        .is_none());
    println!("original voter elected before enrollment");
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_exact(&mut [0]).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn a_new_grant_cannot_certify_a_missing_historical_reference() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let data = root.join("data");
    let port = common::free_port_pair();
    {
        // The released daemon opens this home next, so this founder keeps it
        // in the released format. The zones get their volume IDs either way.
        let (_node, mut api, _) = open_node_in_released_format(root, port).await;
        for zone in ["library", "catalog"] {
            api.zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap();
        }
    }
    {
        let (_node, mut api, _) = open_node(&prior, root, port).await;
        api.zone_mount("root", "/runtime", "library", "old-runtime", "")
            .await
            .unwrap();
    }
    {
        let (_node, _, _) = open_node_with_topology(
            &prior,
            root,
            port,
            &[
                "--cluster-init",
                "base,library",
                "--cluster-init-mount",
                "/declared=library",
            ],
        )
        .await;
    }
    {
        let (node, mut api, _) = open_node(common::bin(), root, port).await;
        let receipt = api
            .zone_mount("catalog", "/books", "library", "grant-books", "")
            .await
            .unwrap();
        assert_eq!(receipt.mount.unwrap().i_links_count, 2);
        drop(api);
        node.stop().await;
    }
    let parent = image(&data, "root");
    let target = image(&data, "library");
    let manifest = root.join("mounts.json");
    let verify = |paths: &[&str]| {
        fs::write(
            &manifest,
            json!({"parent": parent, "target": target, "paths": paths}).to_string(),
        )
        .unwrap();
        inspect(
            &data,
            "root",
            &["--verify-mount-backup", manifest.to_str().unwrap()],
        )
    };
    let single = json_output(verify(&["/runtime"]));
    assert_eq!(single["observed"]["target"]["reference_count"], 2);
    let both = verify(&["/runtime", "/declared"]);
    let reason = String::from_utf8_lossy(&both.stderr);
    assert!(
        !both.status.success()
            && both.stdout.is_empty()
            && reason.contains("2 original routes")
            && reason.contains("target records 1 mount reference"),
        "{reason}"
    );
}
