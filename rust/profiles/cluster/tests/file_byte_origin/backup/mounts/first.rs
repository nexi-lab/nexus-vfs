use super::{
    common, image, json, json_output,
    separate::{run, stage},
};
use crate::{
    backup::{elected_zone, inspect, BUDGET},
    raft_member::Member,
};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
};
use std::fs;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn enroll_an_unmounted_release_volume_before_its_first_public_mount() {
    exercise_original_enrollment(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn enroll_the_founding_identity_after_a_released_rollback() {
    exercise_original_enrollment(true).await;
}

async fn exercise_original_enrollment(identified: bool) {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let mut founder = Member::new(home.path(), 41, &ca, &key);
    let peer = Member::new(home.path(), 42, &ca, &key);

    let first = if identified {
        // The released daemon opens this home after each of these starts. A
        // founder that may upgrade owns its startup mounts, which takes `root`
        // out of the released format. The zones get their volume IDs either way.
        founder.env.push((common::STORAGE_UPGRADE, "false".into()));
        common::bin()
    } else {
        prior.as_str()
    };
    let daemon = founder.start(first, "discovery", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    let catalog = operator
        .zone_create("catalog", "create-catalog", "")
        .await
        .unwrap();
    assert_eq!(catalog.outcome, "CREATED");
    drop((operator, daemon));

    // The released writer exposes the catalog as an incoming legacy mount.
    let daemon = founder.start(&prior, "discovery", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    assert_eq!(
        operator
            .zone_mount("root", "/catalog", "catalog", "expose-catalog", "")
            .await
            .unwrap()
            .outcome,
        "MOUNTED"
    );
    drop((operator, daemon));

    let mut previous = None;
    let mut founding = None;
    for (binary, stage) in [
        (first, "original"),
        (common::bin(), "upgrade"),
        (prior.as_str(), "rollback"),
    ] {
        let daemon = founder.start(binary, "discovery", BUDGET).await;
        let mut operator = founder.operator(BUDGET).await;
        let receipt = operator
            .zone_create("library", "create-library", "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "CREATED");
        assert_eq!(receipt.replayed, previous.is_some());
        let mut library = elected_zone(&founder.data, founder.port(), "library").await;
        if let Some(expected) = previous {
            let response = library
                .get_metadata("/marker", "library", true)
                .await
                .unwrap();
            assert!(response.success, "{response:?}");
            let Some(raft_query_response::Result::GetMetadataResult(row)) =
                response.result.unwrap().result
            else {
                panic!("missing marker result")
            };
            assert_eq!(row.metadata.unwrap().content_id, expected);
        }
        let result = library
            .put_metadata(FileMetadata {
                path: "/marker".into(),
                zone_id: "library".into(),
                content_id: stage.into(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(result.success, "{result:?}");
        previous = Some(stage);
        drop((library, operator));
        daemon.stop().await;
        if identified && stage == "upgrade" {
            let working = image(&founder.data, "library");
            let doc = home.path().join("before-rollback.json");
            fs::write(
                &doc,
                serde_json::to_vec(&json!({"target":working})).unwrap(),
            )
            .unwrap();
            let archive = home.path().join("before-rollback");
            fs::create_dir(&archive).unwrap();
            common::copy_stopped_data(&founder.data.join("library"), &archive.join("library"));
            let inspected = json_output(inspect(
                &archive,
                "library",
                &["--verify-mount-backup", doc.to_str().unwrap()],
            ));
            founding = Some(
                Uuid::parse_str(
                    inspected["observed"]["target"]["physical_target"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
            );
            let refused = run(
                &founder,
                "enroll-mount-target",
                &doc,
                &archive,
                Uuid::now_v7(),
            );
            assert!(!refused.status.success() && refused.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&refused.stderr)
                    .contains("original target backup identifies"),
                "{refused:?}"
            );
            assert_eq!(image(&founder.data, "library"), working);
            assert_eq!(image(&archive, "library"), working);
        }
    }
    if identified {
        // The released daemon does not open this home again, and the grants
        // below are owned mounts.
        founder.env.pop();
    }

    let daemon = founder.start(common::bin(), "discovery", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    let other = Uuid::now_v7();
    let error = operator
        .zone_mount_target(
            "catalog",
            "/archive",
            crate::first_mount::volume(&other.to_string()),
            "first-mount",
            "",
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
    assert_eq!(
        error.metadata().get("nexus-zone-precondition").unwrap(),
        if identified {
            "refused"
        } else {
            "recovery-required"
        }
    );
    if !identified {
        let refused = operator
            .zone_mount("catalog", "/archive", "library", "first-mount", "")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            refused.metadata().get("nexus-zone-precondition").unwrap(),
            "recovery-required"
        );
        assert!(refused.message().contains("library"), "{refused}");
    }
    assert_eq!(
        operator
            .get_zone_operation("first-mount", "")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );
    let earlier = if let Some(id) = founding {
        let receipt = operator
            .zone_mount_target(
                "catalog",
                "/earlier",
                crate::first_mount::volume(&id.to_string()),
                "earlier-grant",
                "",
            )
            .await
            .unwrap();
        assert_eq!(receipt.mount.as_ref().unwrap().i_links_count, 1);
        founder
            .files(BUDGET)
            .await
            .write_file("/catalog/earlier/proof", b"before original enrollment", "")
            .await
            .unwrap();
        Some(receipt)
    } else {
        None
    };
    drop(operator);
    daemon.stop().await;

    let target = image(&founder.data, "library");
    let evidence = home.path().join("target.json");
    fs::write(
        &evidence,
        serde_json::to_vec(&json!({"target":target})).unwrap(),
    )
    .unwrap();
    let custody = stage(&founder, "library", &evidence, home.path());
    let observed = json_output(inspect(
        &custody,
        "library",
        &["--verify-mount-backup", evidence.to_str().unwrap()],
    ));
    let physical = observed["observed"]["target"]["physical_target"]
        .as_str()
        .map(|s| Uuid::parse_str(s).unwrap());
    assert_eq!(physical, founding);
    let target_id = physical.unwrap_or_else(Uuid::now_v7);
    let invalid = home.path().join("invalid.json");
    let mut wrong_cut = target.clone();
    wrong_cut["state_sha256"] = "00".repeat(32).into();
    for (document, reason) in [
        (
            json!({"target":wrong_cut}),
            "differs from its backup SHA-256",
        ),
        (
            json!({"target":target,"paths":["/archive"]}),
            "require an original parent",
        ),
        (
            json!({"target":target,"parent":target}),
            "specify the original mount paths",
        ),
    ] {
        fs::write(&invalid, serde_json::to_vec(&document).unwrap()).unwrap();
        let result = run(
            &founder,
            "enroll-mount-target",
            &invalid,
            &custody,
            target_id,
        );
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(reason),
            "{result:?}"
        );
    }
    let no_route = run(&founder, "recover-mounts", &evidence, &custody, target_id);
    assert!(!no_route.status.success() && no_route.stdout.is_empty());
    assert!(String::from_utf8_lossy(&no_route.stderr).contains("original parent and paths"));
    let enroll = |id| run(&founder, "enroll-mount-target", &evidence, &custody, id);
    if !identified {
        let working = image(&founder.data, "library");
        let missing = enroll(None);
        assert!(!missing.status.success() && missing.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&missing.stderr).contains("supply --target-id"),
            "{missing:?}"
        );
        assert_eq!(image(&founder.data, "library"), working);
    }
    let first_id = if identified { None } else { Some(target_id) };
    let enrollment = json_output(enroll(first_id));
    assert_eq!(enrollment["target_id"], target_id.to_string());
    assert_eq!(json_output(enroll(None)), enrollment);
    assert_eq!(json_output(enroll(Some(target_id))), enrollment);
    assert_eq!(image(&custody, "library"), target);

    let daemon = founder.start(common::bin(), "discovery", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    let selection = if identified {
        crate::first_mount::volume(&target_id.to_string())
    } else {
        kernel::kernel::vfs_proto::zone_mount_request::Target::TargetZoneId("library".into())
    };
    let parent = if identified {
        use kernel::kernel::vfs_proto::{zone_mount_request::Parent, PhysicalMountParent};
        let mut group = elected_zone(&founder.data, founder.port(), "catalog").await;
        let id = group
            .get_mount_parent()
            .await
            .unwrap()
            .expect("founding parent ID");
        assert!(catalog.evidence.contains(&format!("physical volume {id}")));
        assert_eq!(group.get_mount_target().await.unwrap(), None);
        Parent::ParentNamespace(PhysicalMountParent {
            zone_id: "catalog".into(),
            parent_id: id.to_string(),
        })
    } else {
        "catalog".into()
    };
    let mount = operator
        .zone_mount_target(
            parent.clone(),
            "/archive",
            selection.clone(),
            "first-mount",
            "",
        )
        .await
        .unwrap();
    assert_eq!(mount.outcome, "MOUNTED");
    let mut replay = operator
        .zone_mount_target(parent, "/archive", selection, "first-mount", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, mount);

    let mut files = founder.files(BUDGET).await;
    if let Some(earlier) = earlier {
        assert_eq!(
            operator
                .get_zone_operation("earlier-grant", "")
                .await
                .unwrap()
                .receipt,
            Some(earlier)
        );
        assert_eq!(
            files.read_file("/catalog/earlier/proof", "").await.unwrap(),
            b"before original enrollment"
        );
        assert_eq!(mount.mount.as_ref().unwrap().i_links_count, 2);
    }
    let path = "/catalog/archive/ledger";
    let body = b"first public mount after an ordinary zone rollback";
    files.write_file(path, body, "").await.unwrap();
    assert_eq!(files.read_file(path, "").await.unwrap(), body);
    let mut library = elected_zone(&founder.data, founder.port(), "library").await;
    let marker = library
        .get_metadata("/marker", "library", true)
        .await
        .unwrap();
    let Some(raft_query_response::Result::GetMetadataResult(row)) = marker.result.unwrap().result
    else {
        panic!("missing rollback marker")
    };
    assert_eq!(row.metadata.unwrap().content_id, "rollback");

    fs::remove_file(peer.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&peer.identity, "catalog");
    let _peer = peer.discover(common::bin(), &founder, BUDGET).await;
    let mut peer_operator = peer.operator(BUDGET).await;
    let recorded = peer_operator
        .get_zone_operation("first-mount", "")
        .await
        .unwrap();
    assert_eq!(recorded.receipt.unwrap(), mount);
    assert_eq!(
        peer_operator
            .zone_join("library", true, "join-library", "")
            .await
            .unwrap()
            .outcome,
        "JOINED"
    );
    let mut remote = peer.files(BUDGET).await;
    assert_eq!(remote.read_file(path, "").await.unwrap(), body);
    drop(daemon);
    if identified {
        let _reopened = founder.start(common::bin(), "discovery", BUDGET).await;
        let mut local = founder.files(BUDGET).await;
        assert_eq!(local.read_file(path, "").await.unwrap(), body);
        // Either catalog voter can lead after the original daemon reopens.
        let query =
            json_output(founder.inspect_zone(common::bin(), "mount-parent", "catalog", None));
        let id = query["parent_id"].as_str().unwrap();
        assert!(catalog.evidence.contains(&format!("physical volume {id}")));
    }
}
