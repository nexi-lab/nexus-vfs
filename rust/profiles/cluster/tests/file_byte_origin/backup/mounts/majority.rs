use super::{
    common, image, json, json_output,
    separate::{file_version, run, stage},
};
use crate::{
    backup::{elected_zone, inspect, sha256, BUDGET},
    raft_member::Member,
    voting::{await_endpoints, Election},
};
use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{generate_zone_ca, ClientConfig, RaftApiClient, RaftClient};
use protobuf::Message as _;
use raft_proto::eraftpb::{Message, MessageType};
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
    let original: Vec<_> = (0..530_037).map(|i| (i % 251) as u8).collect();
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

    // Two valid cuts with identical file heads but different Raft histories.
    let older = home.path().join("older");
    fs::create_dir(&older).unwrap();
    common::copy_stopped_data(&a.data.join("library"), &older.join("library"));
    let daemon = a.start(&released, "discovery", BUDGET).await;
    // Both on-demand groups must elect in the new term before taking the second cut.
    for zone in ["catalog", "library"] {
        elected_zone(&a.data, a.port(), zone).await;
    }
    let mut files = a.files(BUDGET).await;
    assert_eq!(file_version(&mut files, public).await, version);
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

    let inventory = json_output(inspect(&target_custody, "library", &["--file-records"]));
    let rows = inventory["files"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["path"], "/ledger");
    fs::write(home.path().join("saved-body"), &original).unwrap();
    let bodies = home.path().join("files.json");
    let backup = json!({
        "zone": "library",
        "physical_target": null,
        "files": [{
            "path": "/ledger", "file": "saved-body",
            "metadata_blake3": rows[0]["metadata_blake3"], "body_sha256": sha256(&original)
        }]
    });
    fs::write(&bodies, serde_json::to_vec(&backup).unwrap()).unwrap();
    let proof = json_output(inspect(
        &target_custody,
        "library",
        &["--verify-file-backup", bodies.to_str().unwrap()],
    ));
    let publish = |uuid| run(&a, "publish-file-backup", &bodies, &target_custody, uuid);
    assert_ne!(image(&older, "library"), target);
    let unrelated = run(&a, "publish-file-backup", &bodies, &older, id);
    assert!(!unrelated.status.success() && unrelated.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unrelated.stderr).contains("no committed target enrollment"));
    let wrong = publish(Uuid::now_v7());
    assert!(!wrong.status.success() && wrong.stdout.is_empty());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("different or retired physical target"));
    fs::write(home.path().join("saved-body"), b"wrong body").unwrap();
    let corrupt = publish(id);
    assert!(!corrupt.status.success() && corrupt.stdout.is_empty());
    assert!(String::from_utf8_lossy(&corrupt.stderr).contains("SHA-256"));
    fs::write(home.path().join("saved-body"), &original).unwrap();
    let identified = home.path().join("identified");
    fs::create_dir(&identified).unwrap();
    common::copy_stopped_data(&a.data.join("library"), &identified.join("library"));
    let receipt = json_output(publish(id));
    assert_eq!(receipt["manifest_sha256"], proof["manifest_sha256"]);
    assert_eq!(receipt["target_id"], id.to_string());
    assert!(!Uuid::parse_str(receipt["publication"].as_str().unwrap())
        .unwrap()
        .is_nil());
    assert_eq!(json_output(publish(id)), receipt);
    assert_eq!(image(&target_custody, "library"), target);
    let mut evidence_with_id = backup;
    evidence_with_id["physical_target"] = id.to_string().into();
    let named = home.path().join("identified.json");
    fs::write(&named, serde_json::to_vec(&evidence_with_id).unwrap()).unwrap();
    assert_eq!(
        json_output(run(&a, "publish-file-backup", &named, &identified, id)),
        receipt
    );
    let serving = a.start(common::bin(), "discovery", BUDGET).await;
    let mut files = a.files(BUDGET).await;
    assert_eq!(file_version(&mut files, public).await, version);
    assert!(files.read_file(public, "").await.unwrap() == original);
    for member in [&b, &c] {
        common::declare_voter(&member.identity, "catalog");
    }
    let mut peers = Vec::new();
    for (member, leader) in [(&b, &a), (&c, &b)] {
        let peer = member.discover(common::bin(), &a, BUDGET).await;
        let joined = member
            .operator(BUDGET)
            .await
            .zone_join("library", true, &format!("join-library-{}", member.id), "")
            .await
            .unwrap();
        assert_eq!(joined.outcome, "JOINED");
        member
            .join(&leader.endpoint(), "library", false, BUDGET)
            .await;
        if member.id == b.id {
            transfer_library_before_join(&a, &b).await;
        }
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

async fn transfer_library_before_join(founder: &Member, successor: &Member) {
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(successor.tls.clone())),
        ..Default::default()
    };
    let endpoints = vec![founder.endpoint(), successor.endpoint()];
    let before = await_endpoints(
        "library",
        BUDGET,
        endpoints.iter().cloned().collect(),
        endpoints,
        config.clone(),
    )
    .await;
    if before.leader == successor.id {
        return;
    }
    assert_eq!(before.leader, founder.id);
    let mut transfer = Message::default();
    transfer.set_msg_type(MessageType::MsgTransferLeader);
    transfer.from = successor.id;
    transfer.to = founder.id;
    let mut leader = RaftClient::connect(&founder.endpoint(), config.clone())
        .await
        .unwrap();
    leader
        .step_storage_v1(
            transfer.write_to_bytes().unwrap(),
            "library".into(),
            successor.endpoint(),
        )
        .await
        .unwrap();
    let mut elected = RaftApiClient::connect(&successor.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id("library".into());
    tokio::time::timeout(BUDGET, async {
        loop {
            let info = elected.get_cluster_info().await.unwrap();
            if info.is_leader && info.leader_id == successor.id {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the second voter leads before the third member joins");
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
