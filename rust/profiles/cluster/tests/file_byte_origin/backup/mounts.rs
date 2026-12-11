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
    enroll_released_target(&retained.join("data"), &mixed, &current["target"]).await;

    let closed = nexus_raft::raft::ZonePersistence::open(&mixed, "library").unwrap();
    closed.write_tombstone().unwrap();
    let mut marked = evidence.clone();
    marked["parent"] = image(&mixed, "root");
    marked["target"] = image(&mixed, "library");
    reject(&mixed, &marked, "marked for removal");
}

async fn enroll_released_target(data: &Path, namesake: &Path, manifest: &Value) {
    use nexus_raft::raft::{
        mount_references::{Decision, Operation, OriginalTargetBackup},
        ZoneRaftRegistry,
    };
    let digest = |name: &str| {
        hex::decode(manifest[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let backup = OriginalTargetBackup {
        raft_sha256: digest("raft_sha256"),
        state_sha256: digest("state_sha256"),
    };
    let id = nexus_raft::distributed_coordinator::read_node_id(data)
        .unwrap()
        .unwrap();
    let rt = tokio::runtime::Handle::current();
    let wrong = ZoneRaftRegistry::new(namesake.into(), id);
    let rejected = wrong.open_verified_mount_target("library", backup, &rt);
    assert!(rejected
        .err()
        .unwrap()
        .to_string()
        .contains("differs from its backup SHA-256"));
    wrong.shutdown().released().await;
    let registry = ZoneRaftRegistry::new(data.into(), id);
    let verified = registry
        .open_verified_mount_target("library", backup, &rt)
        .unwrap();
    let node = registry.get_node("library").unwrap();
    let electing = node.clone();
    assert!(tokio::task::spawn_blocking(
        move || electing.wait_for_leader(std::time::Duration::from_secs(15))
    )
    .await
    .unwrap());
    let target = uuid::Uuid::now_v7();
    let enrolled = verified.enroll(target).await.unwrap();
    assert_eq!(enrolled.decision, Decision::Accepted);
    assert_eq!(
        enrolled.operation,
        Operation::EnrollOriginal {
            target: *target.as_bytes(),
            backup: backup.commitment("library")
        }
    );
    assert_eq!(
        node.read_mount_reference_receipt(enrolled.operation)
            .await
            .unwrap(),
        Some(enrolled)
    );
    assert!(node
        .read_linearizable(|sm| sm.get_metadata("/events"))
        .await
        .unwrap()
        .unwrap()
        .is_some());
    let retired = node
        .commit_mount_reference(Operation::Retire {
            target: *target.as_bytes(),
            operation: [17; 16],
        })
        .await
        .unwrap();
    assert_eq!(retired.decision, Decision::OriginalReferencesUnresolved);
    drop(verified);
    drop(node);
    registry.shutdown().released().await;
}
