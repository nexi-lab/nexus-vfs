use super::{
    common, image, json, json_output,
    separate::{file_version, run, stage},
};
use crate::{
    backup::{inspect, publication_digest, sha256, submit_import, BUDGET},
    raft_member::Member,
    voting::{await_endpoints, Election},
};
use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{generate_zone_ca, ClientConfig};
use std::{collections::BTreeMap, fs};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn surviving_voters_serve_the_recovered_nested_file_without_its_original_writer() {
    let released = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [41, 42, 43].map(|id| Member::new(home.path(), id, &ca, &key));
    let public = "/catalog/archive/ledger";
    let original: Vec<_> = (0..72_037).map(|i| (i % 251) as u8).collect();
    let daemon = a.start(&released, "discovery", BUDGET).await;
    let mut operator = a.operator(BUDGET).await;
    for zone in ["catalog", "library"] {
        assert_eq!(
            operator
                .zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
    }
    for (parent, path, target, operation) in [
        ("catalog", "/archive", "library", "mount-archive"),
        ("root", "/catalog", "catalog", "expose-catalog"),
    ] {
        assert_eq!(
            operator
                .zone_mount(parent, path, target, operation, "")
                .await
                .unwrap()
                .outcome,
            "MOUNTED"
        );
    }
    drop((operator, daemon));
    let daemon = a.start(&released, "discovery", BUDGET).await;
    let mut files = a.files(BUDGET).await;
    files.write_file(public, &original, "").await.unwrap();
    let version = file_version(&mut files, public).await;
    assert!(files.read_file(public, "").await.unwrap() == original);
    drop((files, daemon));

    let parent = image(&a.data, "catalog");
    let target = image(&a.data, "library");
    let manifest = home.path().join("mount.json");
    fs::write(
        &manifest,
        serde_json::to_vec(&json!({"parent":parent,"target":target,"paths":["/archive"]})).unwrap(),
    )
    .unwrap();
    let parent_custody = stage(&a, "catalog", &manifest, home.path());
    let target_custody = stage(&a, "library", &manifest, home.path());
    let id = Uuid::now_v7();
    assert_eq!(
        json_output(run(
            &a,
            "enroll-mount-target",
            &manifest,
            &target_custody,
            id
        ))["target_id"],
        id.to_string()
    );
    assert!(
        json_output(run(&a, "recover-mounts", &manifest, &parent_custody, id))["grants"]
            ["/archive"]
            .as_u64()
            .unwrap()
            > 0
    );

    let inventory = json_output(inspect(&a.data, "library", &["--file-records"]));
    let rows = inventory["files"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["path"], "/ledger");
    fs::write(home.path().join("saved-body"), &original).unwrap();
    let bodies = home.path().join("files.json");
    let backup = json!({
        "zone": "library",
        "physical_target": id,
        "files": [{
            "path": "/ledger", "file": "saved-body",
            "metadata_blake3": rows[0]["metadata_blake3"], "body_sha256": sha256(&original)
        }]
    });
    fs::write(&bodies, serde_json::to_vec(&backup).unwrap()).unwrap();
    let proof = json_output(inspect(
        &a.data,
        "library",
        &["--verify-file-backup", bodies.to_str().unwrap()],
    ));
    let digest = publication_digest(&proof);
    tokio::task::block_in_place(|| {
        submit_import(&a.data, "library", &[("/ledger", &original, digest, true)])
    });
    let serving = a.start(common::bin(), "discovery", BUDGET).await;
    let mut files = a.files(BUDGET).await;
    assert_eq!(file_version(&mut files, public).await, version);
    assert!(files.read_file(public, "").await.unwrap() == original);
    for member in [&b, &c] {
        common::declare_voter(&member.identity, "catalog");
    }
    let mut peers = Vec::new();
    for member in [&b, &c] {
        let peer = member.discover(common::bin(), &a, BUDGET).await;
        let joined = member
            .operator(BUDGET)
            .await
            .zone_join("library", true, &format!("join-library-{}", member.id), "")
            .await
            .unwrap();
        assert_eq!(joined.outcome, "JOINED");
        member.join(&a.endpoint(), "library", false, BUDGET).await;
        peers.push(peer);
    }
    let members = [&a, &b, &c];
    let initial = elections(members, &members).await;
    drop((files, serving));
    fs::rename(
        a.data.join("rootfs"),
        home.path().join("offline-writer-backend"),
    )
    .unwrap();
    fs::rename(
        home.path().join("saved-body"),
        home.path().join("offline-archive"),
    )
    .unwrap();
    let warm = elections(members, &[&b, &c]).await;
    for (before, after) in initial.iter().zip(warm.iter()) {
        assert!(after.term >= before.term);
        if before.leader == a.id {
            assert!(after.term > before.term);
        }
    }
    for member in [&b, &c] {
        let mut files = member.files(BUDGET).await;
        assert_eq!(file_version(&mut files, public).await, version);
        assert!(files.read_file(public, "").await.unwrap() == original);
    }
    let next = b"acknowledged by the surviving voters";
    let mut writer = b.files(BUDGET).await;
    writer.write_file(public, next, "").await.unwrap();
    let updated = file_version(&mut writer, public).await;
    assert_ne!(version, updated);
    let mut reader = c.files(BUDGET).await;
    assert_eq!(file_version(&mut reader, public).await, updated);
    assert_eq!(reader.read_file(public, "").await.unwrap(), next);
    drop((writer, reader, peers));
    let (_b, _c) = tokio::join!(
        b.discover(common::bin(), &a, BUDGET),
        c.discover(common::bin(), &a, BUDGET)
    );
    let cold = elections(members, &[&b, &c]).await;
    for (before, after) in warm.iter().zip(cold.iter()) {
        assert!(after.term > before.term);
    }
    for member in [&b, &c] {
        let mut files = member.files(BUDGET).await;
        assert_eq!(file_version(&mut files, public).await, updated);
        assert_eq!(files.read_file(public, "").await.unwrap(), next);
    }
}

async fn elections(members: [&Member; 3], online: &[&Member]) -> Vec<Election> {
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(online[0].tls.clone())),
        ..Default::default()
    };
    let expected: BTreeMap<_, _> = members.map(|member| (member.endpoint(), member.id)).into();
    let mut elections = Vec::new();
    for zone in ["catalog", "library"] {
        let election = await_endpoints(
            zone,
            BUDGET,
            expected.keys().cloned().collect(),
            online.iter().map(|member| member.endpoint()).collect(),
            config.clone(),
        )
        .await;
        assert_eq!(election.members, expected);
        assert!(online.iter().any(|member| member.id == election.leader));
        elections.push(election);
    }
    elections
}
