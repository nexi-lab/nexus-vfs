use super::{common, inspect, json_output, open_node, sha256};
use serde_json::{json, Value};
use std::{fs, path::Path};

fn image(data: &Path, zone: &str) -> Value {
    let dir = data.join(zone);
    json!({
        "zone": zone,
        "raft_sha256": sha256(&fs::read(dir.join("raft/raft.redb")).unwrap()),
        "state_sha256": sha256(&fs::read(dir.join("sm")).unwrap())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn backup_verification_detects_an_unaccounted_original_mount() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let data = root.join("data");
    let port = common::free_port_pair();
    {
        let (_daemon, mut operator, _) = open_node(&prior, root, port).await;
        assert_eq!(
            operator
                .zone_create("library", "create-library", "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
        assert_eq!(
            operator
                .zone_mount("root", "/runtime", "library", "mount-runtime", "")
                .await
                .unwrap()
                .outcome,
            "MOUNTED"
        );
    }
    {
        let (_daemon, _, mut files) = super::open_node_with_topology(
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
            && error.contains("1 unattributed reference"),
        "exit {}: {}; {}",
        pair.status,
        error,
        String::from_utf8_lossy(&pair.stdout)
    );
    let single = json_output(verify(&["/runtime"]));
    assert_eq!(single["observed"]["target"]["unattributed_references"], 1);
    assert_eq!(parent, image(&data, "root"));
    assert_eq!(target, image(&data, "library"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn original_mount_backup_rejects_an_independent_namesake_with_the_same_routes() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let seed = temp.path().join("seed");
    fs::create_dir(&seed).unwrap();
    let port = common::free_port_pair();
    drop(open_node(&prior, &seed, port).await);
    let original = temp.path().join("first");
    let other = temp.path().join("second");
    let mut original_receipts = Vec::new();
    for (root, frame) in [
        (&original, b"first".as_slice()),
        (&other, b"second".as_slice()),
    ] {
        common::copy_stopped_data(&seed, root);
        {
            let (_daemon, mut operator, _) = open_node(&prior, root, port).await;
            assert_eq!(
                operator
                    .zone_create("library", "create-library", "")
                    .await
                    .unwrap()
                    .outcome,
                "CREATED"
            );
            for (path, op) in [("/east", "mount-east"), ("/west", "mount-west")] {
                let receipt = operator
                    .zone_mount("root", path, "library", op, "")
                    .await
                    .unwrap();
                assert_eq!(receipt.outcome, "MOUNTED");
                if root == &original {
                    original_receipts.push((path, op, receipt));
                }
            }
            let nested = operator
                .zone_mount("library", "/archive", "base", "mount-archive", "")
                .await
                .unwrap();
            assert_eq!(nested.outcome, "MOUNTED");
        }
        {
            let (_daemon, _, mut files) = open_node(&prior, root, port).await;
            files.create_stream("/east/events", "").await.unwrap();
            assert_eq!(
                files.stream_write("/east/events", frame, "").await.unwrap(),
                0
            );
            let record = files.stream_read_at("/west/events", 0, "").await.unwrap();
            assert!(!record.is_error && record.data == frame);
            files
                .create_stream("/east/archive/nested-events", "")
                .await
                .unwrap();
            files
                .stream_write("/east/archive/nested-events", frame, "")
                .await
                .unwrap();
            let nested = files
                .stream_read_at("/west/archive/nested-events", 0, "")
                .await
                .unwrap();
            assert!(!nested.is_error && nested.data == frame);
        }
    }
    let data = original.join("data");
    let inputs = json!({"parent": image(&data, "root"), "target": image(&data, "library")});
    let mut evidence = inputs.clone();
    evidence["paths"] = json!(["/west", "/east"]);
    let manifest = temp.path().join("original.json");
    let verify = |data: &Path, claims: &Value| {
        fs::write(&manifest, serde_json::to_vec(claims).unwrap()).unwrap();
        inspect(
            data,
            "root",
            &["--verify-mount-backup", manifest.to_str().unwrap()],
        )
    };
    let reject = |data: &Path, claims: &Value, reason: &str| {
        let result = verify(data, claims);
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && result.stdout.is_empty() && error.contains(reason),
            "{error}"
        );
    };
    let verified = json_output(verify(&data, &evidence));
    assert_eq!(verified["images"], inputs);
    let parent = &verified["observed"]["parent"];
    let rows = &parent["published_mounts"];
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(rows[0]["path"], "/east");
    assert_eq!(rows[1]["path"], "/west");
    for row in rows.as_array().unwrap() {
        assert_eq!(row["target_zone"], "library");
        assert!(row["grant"].is_null());
    }
    let target = &verified["observed"]["target"];
    for position in [parent, target] {
        assert!(position["local_commit_index"].as_u64().unwrap() > 0);
        assert_eq!(
            position["local_applied_index"],
            position["local_commit_index"]
        );
    }
    assert!(target["physical_target"].is_null());
    for side in ["parent", "target"] {
        for hash in ["raft_sha256", "state_sha256"] {
            let mut bad = evidence.clone();
            bad[side][hash] = "00".repeat(32).into();
            reject(&data, &bad, "differs from its backup SHA-256");
        }
    }
    for (paths, reason) in [
        (json!(["/east", "/missing"]), "missing"),
        (json!(["/east", "/east"]), "duplicate"),
    ] {
        let mut bad = evidence.clone();
        bad["paths"] = paths;
        reject(&data, &bad, reason);
    }
    let mut wrong_target = evidence.clone();
    wrong_target["target"] = inputs["parent"].clone();
    reject(&data, &wrong_target, "not an unenrolled route");
    wrong_target["target"]["raft_sha256"] = "ff".repeat(32).into();
    reject(
        &data,
        &wrong_target,
        "same-zone route must use one backup image",
    );

    let owner = fs::File::open(data.join("library/sm")).unwrap();
    owner.try_lock().unwrap();
    reject(&data, &evidence, "lock stopped database");
    drop(owner);

    let fork = temp.path().join("substituted");
    common::copy_stopped_data(&original, &fork);
    let mixed = fork.join("data");
    fs::rename(mixed.join("library"), temp.path().join("original-target")).unwrap();
    common::copy_stopped_data(&other.join("data/library"), &mixed.join("library"));
    let inventory = json_output(inspect(&mixed, "root", &["--mounts"]));
    for row in rows.as_array().unwrap() {
        assert!(inventory["published_mounts"]
            .as_array()
            .unwrap()
            .contains(row));
    }
    reject(&mixed, &evidence, "differs from its backup SHA-256");
    assert_eq!(verified, json_output(verify(&data, &evidence)));
    assert_eq!(inputs["parent"], image(&data, "root"));
    assert_eq!(inputs["target"], image(&data, "library"));
    for (volume, expected) in [
        (&fork, b"second".as_slice()),
        (&original, b"first".as_slice()),
    ] {
        let (_daemon, mut operator, mut files) = open_node(&prior, volume, port).await;
        let mut target = super::elected_zone(&volume.join("data"), port, "library").await;
        let barrier = target
            .get_metadata("/events", "library", true)
            .await
            .unwrap();
        assert!(barrier.success, "{barrier:?}");
        for (path, op, original) in &original_receipts {
            let mut receipt = operator
                .zone_mount("root", path, "library", op, "")
                .await
                .unwrap();
            assert!(receipt.replayed);
            receipt.replayed = false;
            assert_eq!(&receipt, original);
        }
        files.create_stream("/east/events", "").await.unwrap();
        let record = files.stream_read_at("/west/events", 0, "").await.unwrap();
        assert!(!record.is_error && record.data == expected);
    }
    reject(&data, &evidence, "differs from its backup SHA-256");
    let mut current = evidence.clone();
    current["parent"] = image(&data, "root");
    current["target"] = image(&data, "library");
    let restarted = json_output(verify(&data, &current));
    assert_eq!(&restarted["observed"]["parent"]["published_mounts"], rows);
    assert!(
        restarted["observed"]["target"]["local_commit_index"]
            .as_u64()
            .unwrap()
            > target["local_commit_index"].as_u64().unwrap()
    );
    let retained = temp.path().join("enrollment");
    common::copy_stopped_data(&original, &retained);
    let retained_data = retained.join("data");
    let mixed_data = mixed.clone();
    let mut claims = current.clone();
    claims["base"] = image(&data, "base");
    let inventory = json_output(inspect(&data, "root", &["--mounts"]));
    let base_paths: Vec<String> = inventory["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|route| route["target_zone"] == "base")
        .map(|route| route["path"].as_str().unwrap().to_owned())
        .collect();
    assert!(!base_paths.is_empty());
    tokio::task::spawn_blocking(move || {
        enroll_released_mounts(&retained_data, &mixed_data, &claims, &base_paths)
    })
    .await
    .unwrap();
    let (_daemon, mut operator, mut files) = open_node(common::bin(), &retained, port).await;
    for (path, op, original_receipt) in &original_receipts {
        let mut receipt = operator
            .zone_mount("root", path, "library", op, "")
            .await
            .unwrap();
        assert!(receipt.replayed);
        receipt.replayed = false;
        assert_eq!(&receipt, original_receipt);
        let record = files
            .stream_read_at(&format!("{path}/events"), 0, "")
            .await
            .unwrap();
        assert!(!record.is_error && record.data == b"first");
    }
    let nested = files
        .stream_read_at("/west/archive/nested-events", 0, "")
        .await
        .unwrap();
    assert!(!nested.is_error && nested.data == b"first");
    let archived = operator
        .zone_mount("library", "/archive", "base", "mount-archive", "")
        .await
        .unwrap();
    assert!(archived.replayed && archived.outcome == "MOUNTED");
    let fresh = operator
        .zone_mount("root", "/east", "library", "confirm-recovered-east", "")
        .await
        .unwrap();
    assert_eq!(fresh.outcome, "MOUNTED");
    let mut again = operator
        .zone_mount("root", "/east", "library", "confirm-recovered-east", "")
        .await
        .unwrap();
    assert!(again.replayed);
    again.replayed = false;
    assert_eq!(fresh, again);

    let closed = nexus_raft::raft::ZonePersistence::open(&mixed, "library").unwrap();
    closed.write_tombstone().unwrap();
    let mut marked = evidence.clone();
    marked["parent"] = image(&mixed, "root");
    marked["target"] = image(&mixed, "library");
    reject(&mixed, &marked, "marked for removal");
}

fn enroll_released_mounts(data: &Path, namesake: &Path, manifest: &Value, base_paths: &[String]) {
    use nexus_raft::raft::{
        mount_backup::{MountBackup, MountEnrollment, VerifiedMountParent},
        mount_parent::{Status, VerifiedMountReplica},
        mount_references::{Decision, Operation},
        ZoneLoadPolicy, ZonePersistence, ZoneRaftRegistry,
    };
    let backup = |input: &Value| {
        let digest = |key: &str| {
            hex::decode(input[key].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        MountBackup {
            raft_sha256: digest("raft_sha256"),
            state_sha256: digest("state_sha256"),
        }
    };
    let original = backup(&manifest["target"]);
    let parent_backup = backup(&manifest["parent"]);
    let source = || {
        VerifiedMountReplica::read(
            &ZonePersistence::open(data, "root").unwrap(),
            parent_backup.raft_sha256,
            parent_backup.state_sha256,
        )
        .unwrap()
    };
    // Keep a separately verified cut across the simulated loss of the controller.
    let read_library = || {
        VerifiedMountReplica::read(
            &ZonePersistence::open(data, "library").unwrap(),
            original.raft_sha256,
            original.state_sha256,
        )
        .unwrap()
    };
    let library_source = read_library();
    let before_adoption = read_library();
    let after_adoption = read_library();
    let namesake_cut = backup(&image(namesake, "library"));
    let namesake_source = VerifiedMountReplica::read(
        &ZonePersistence::open(namesake, "library").unwrap(),
        namesake_cut.raft_sha256,
        namesake_cut.state_sha256,
    )
    .unwrap();
    let checkpoint = source();
    let restart_checkpoint = source();
    let id = nexus_raft::distributed_coordinator::read_node_id(data)
        .unwrap()
        .unwrap();
    let tls = data.join("tls");
    let manager = nexus_raft::ZoneManager::with_node_id_opts(
        "recovery",
        id,
        data.to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        Some(nexus_raft::TlsFiles {
            cert_path: tls.join("node.pem"),
            key_path: tls.join("node-key.pem"),
            ca_path: tls.join("ca.pem"),
            ca_key_path: None,
            join_token_hash: None,
        }),
        None,
        None,
        ZoneLoadPolicy::Only(vec![]),
    )
    .unwrap();
    let rt = manager.runtime_handle();
    let registry = manager.registry();
    let wrong = ZoneRaftRegistry::new(namesake.into(), id);
    let rejected = wrong.open_verified_mount_target("library", original, &rt);
    assert!(rejected
        .err()
        .unwrap()
        .to_string()
        .contains("differs from its backup SHA-256"));
    rt.block_on(wrong.shutdown().released());
    let voter = registry
        .open_verified_mount_target("library", original, &rt)
        .unwrap();
    let group = manager.get_zone("library").unwrap();
    assert!(group.wait_for_leader(super::BUDGET));
    let base_cut = backup(&manifest["base"]);
    let base_voter = registry
        .open_verified_mount_target("base", base_cut, &rt)
        .unwrap();
    let base = manager.get_zone("base").unwrap();
    assert!(base.wait_for_leader(super::BUDGET));
    let parent = registry
        .open_verified_mount_parent(checkpoint, &rt)
        .unwrap();
    let root = manager.get_zone("root").unwrap();
    assert!(root.wait_for_leader(super::BUDGET));
    let images = ["/east", "/west"].map(|path| root.get_metadata(path).unwrap().unwrap());
    rt.block_on(async {
        let target_id = uuid::Uuid::now_v7();
        let receipt = voter.enroll(target_id).await.unwrap();
        assert_eq!(receipt.decision, Decision::Accepted);
        assert_eq!(
            receipt.operation,
            Operation::EnrollOriginal {
                target: *target_id.as_bytes(),
                backup: original.commitment("library")
            }
        );
        let bogus = MountBackup {
            raft_sha256: [0; 32],
            ..original
        };
        assert!(parent
            .adopt("/east", &group, target_id, bogus)
            .await
            .is_err());
        let other_id = uuid::Uuid::now_v7();
        assert!(parent
            .adopt("/east", &group, other_id, original)
            .await
            .is_err());
        let mounted = parent
            .adopt("/east", &group, target_id, original)
            .await
            .unwrap();
        assert_eq!(mounted.status, Status::Mounted);
        drop(parent);
        let resumed =
            VerifiedMountParent::resume(restart_checkpoint, root.clone(), MountEnrollment::Parent)
                .await
                .unwrap();
        let repeat = resumed
            .adopt("/east", &group, target_id, original)
            .await
            .unwrap();
        assert_eq!(repeat.generation, mounted.generation);
        assert_eq!(repeat.status, Status::Mounted);
        let west = resumed
            .adopt("/west", &group, target_id, original)
            .await
            .unwrap();
        assert_ne!(west.generation, mounted.generation);
        assert_eq!(west.status, Status::Mounted);
        // The released founder also restates its own boot declarations before opening the VFS.
        let base_id = uuid::Uuid::now_v7();
        assert_eq!(
            base_voter.enroll(base_id).await.unwrap().decision,
            Decision::Accepted
        );
        for path in base_paths {
            let result = resumed.adopt(path, &base, base_id, base_cut).await.unwrap();
            assert_eq!(result.status, Status::Mounted, "{path}");
        }
        assert!(VerifiedMountParent::resume(
            namesake_source,
            group.clone(),
            MountEnrollment::Target(target_id)
        )
        .await
        .is_err());
        assert!(VerifiedMountParent::resume(
            before_adoption,
            group.clone(),
            MountEnrollment::Target(other_id)
        )
        .await
        .is_err());
        let intermediate = VerifiedMountParent::resume(
            library_source,
            group.clone(),
            MountEnrollment::Target(target_id),
        )
        .await
        .unwrap();
        let nested = intermediate
            .adopt("/archive", &base, base_id, base_cut)
            .await
            .unwrap();
        assert_eq!(nested.status, Status::Mounted);
        // Even an existing outgoing enrollment cannot stand in for the expected target.
        assert!(VerifiedMountParent::resume(
            after_adoption,
            group.clone(),
            MountEnrollment::Target(other_id)
        )
        .await
        .is_err());
        let retired = group
            .consensus_node()
            .commit_mount_reference(Operation::Retire {
                target: *target_id.as_bytes(),
                operation: [17; 16],
            })
            .await
            .unwrap();
        assert_eq!(retired.decision, Decision::OriginalReferencesUnresolved);
    });
    assert_eq!(
        manager.get_links_count_linearizable("library").unwrap(),
        Some(2)
    );
    assert_eq!(
        images,
        ["/east", "/west"].map(|path| root.get_metadata(path).unwrap().unwrap())
    );
    manager.shutdown();
}
