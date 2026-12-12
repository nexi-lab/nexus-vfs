use super::{
    common, image, json, json_output,
    separate::{run, stage},
};
use crate::{
    backup::{elected_zone, BUDGET},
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
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(home.path(), 41, &ca, &key);
    let peer = Member::new(home.path(), 42, &ca, &key);

    let daemon = founder.start(&prior, "discovery", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    assert_eq!(
        operator
            .zone_create("catalog", "create-catalog", "")
            .await
            .unwrap()
            .outcome,
        "CREATED"
    );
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
    for (binary, stage) in [
        (prior.as_str(), "original"),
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
        drop((library, operator, daemon));
    }

    let target = image(&founder.data, "library");
    let evidence = home.path().join("target.json");
    fs::write(
        &evidence,
        serde_json::to_vec(&json!({"target":target})).unwrap(),
    )
    .unwrap();
    let custody = stage(&founder, "library", &evidence, home.path());
    let target_id = Uuid::now_v7();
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
    let enroll = || {
        json_output(run(
            &founder,
            "enroll-mount-target",
            &evidence,
            &custody,
            target_id,
        ))
    };
    let enrollment = enroll();
    assert_eq!(enrollment["target_id"], target_id.to_string());
    assert_eq!(enroll(), enrollment);
    assert_eq!(image(&custody, "library"), target);

    let daemon = founder.start(common::bin(), "discovery", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    let mount = operator
        .zone_mount("catalog", "/archive", "library", "first-mount", "")
        .await
        .unwrap();
    assert_eq!(mount.outcome, "MOUNTED");
    let mut replay = operator
        .zone_mount("catalog", "/archive", "library", "first-mount", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, mount);

    let mut files = founder.files(BUDGET).await;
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

    common::declare_voter(&peer.identity, "catalog");
    let _peer = peer.discover(common::bin(), &founder, BUDGET).await;
    assert_eq!(
        peer.operator(BUDGET)
            .await
            .zone_join("library", true, "join-library", "")
            .await
            .unwrap()
            .outcome,
        "JOINED"
    );
    let mut remote = peer.files(BUDGET).await;
    assert_eq!(remote.read_file(path, "").await.unwrap(), body);
    drop(daemon);
}
