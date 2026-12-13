//! A parent can select a member with the file metadata while another member has the bytes.
use super::separate::run;
use crate::backup::{inspect, json_output, sha256};
use crate::{
    common,
    raft_member::{provision_agent_auth, Member},
    BUDGET,
};
use nexus_raft::transport::{generate_zone_ca, MountAuthority};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn published_read_recovers_the_original_bytes_from_a_verified_backup() {
    exercise_terminal_volume(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn published_read_survives_the_writer_of_a_replicated_terminal_volume() {
    exercise_terminal_volume(true).await;
}

async fn exercise_terminal_volume(replicated: bool) {
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [parent, writer] = [71, 73].map(|id| Member::new(root.path(), id, &ca, &key));
    let shelf = if replicated {
        let home = root.path().join("shelf");
        let output = std::process::Command::new(common::bin())
            .arg("--node-home")
            .arg(&home)
            .arg("--identity-dir")
            .arg(root.path().join("shelf-init"))
            .args(["init-file-zone", "editions"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let id = nexus_raft::node_storage::read_node_id(&home)
            .unwrap()
            .unwrap();
        Member::with_data(root.path(), home, id, &ca, &key)
    } else {
        Member::new(root.path(), 72, &ca, &key)
    };
    provision_agent_auth([&parent, &shelf, &writer]);
    let bin = common::bin();
    drop(parent.start(bin, "sharedzone", BUDGET).await);
    let agent = parent.mint_agent("reader");
    let _parent = parent.start(bin, "sharedzone", BUDGET).await;
    for peer in [&shelf, &writer] {
        std::fs::remove_file(
            nexus_raft::node_storage::host_directory(&peer.data)
                .unwrap()
                .join("tls/ca-key.pem"),
        )
        .unwrap();
        common::declare_voter(&peer.identity, "sharedzone");
    }
    let mut shelf_daemon = shelf.discover(bin, &parent, BUDGET).await;
    let writer_daemon = writer.discover(bin, &shelf, BUDGET).await;
    let endpoints = [parent.endpoint(), shelf.endpoint(), writer.endpoint()];
    crate::voting::await_endpoints(
        "sharedzone",
        BUDGET,
        endpoints.iter().cloned().collect(),
        endpoints.to_vec(),
        nexus_raft::transport::ClientConfig {
            tls: lib::transport_primitives::SharedTlsConfig::new(Some(parent.tls.clone())),
            ..Default::default()
        },
    )
    .await;
    let mut shelf_ops = shelf.operator(BUDGET).await;
    for zone in ["library", "editions"] {
        shelf_ops
            .zone_create(zone, &format!("create-{zone}"), "")
            .await
            .unwrap();
        let mut group = crate::elected_zone(
            &nexus_raft::node_storage::host_directory(&shelf.data).unwrap(),
            shelf.port(),
            zone,
        )
        .await;
        if zone == "editions" {
            assert_eq!(
                group.get_file_publication().await.unwrap().is_some(),
                replicated
            );
        }
        crate::expose_agent_zone(&mut shelf_ops, zone).await;
    }
    shelf_ops
        .zone_mount("library", "/books", "editions", "shelve-editions", "")
        .await
        .unwrap();
    let joined = writer
        .operator(BUDGET)
        .await
        .zone_join("editions", true, "join-editions", "")
        .await
        .unwrap();
    assert_eq!(joined.outcome, "JOINED");
    let bytes = b"edition written on the third member";
    let path = "/agents/editions/ledger";
    let nested = "/agents/library/books/ledger";
    let mut source = writer.connect_agent(&agent, BUDGET).await;
    source.write_file(path, bytes, "").await.unwrap();
    let head = source.stat(path, "").await.unwrap();
    if !replicated {
        assert_eq!(
            head.last_writer_address,
            writer.endpoint().trim_start_matches("https://")
        );
    }
    assert_eq!(source.read_file(path, "").await.unwrap(), bytes);
    let mut local = shelf.connect_agent(&agent, BUDGET).await;
    assert_eq!(local.read_file(nested, "").await.unwrap(), bytes);
    let mut ingress = parent.connect_agent(&agent, BUDGET).await;
    let stat = ingress.stat(nested, "").await.unwrap();
    assert!(stat.found && !stat.is_error, "{stat:?}");
    assert_eq!(
        (
            stat.zone_id.as_str(),
            stat.gen,
            stat.version,
            &stat.last_writer_address
        ),
        (
            "editions",
            head.gen,
            head.version,
            &head.last_writer_address
        )
    );
    if !replicated {
        // A local namesake on the parent has the same canonical filename and size.
        let mut ops = parent.operator(BUDGET).await;
        ops.zone_create("editions", "create-namesake", "")
            .await
            .unwrap();
        let mut other = crate::elected_zone(&parent.data, parent.port(), "editions").await;
        let other_id = other
            .mount_identity(MountAuthority::Target, None)
            .await
            .unwrap()
            .unwrap();
        ops.zone_mount(
            "sharedzone",
            "/agents/other",
            "editions",
            "mount-namesake",
            "",
        )
        .await
        .unwrap();
        let namesake = vec![b'z'; bytes.len()];
        ingress
            .write_file("/agents/other/ledger", &namesake, "")
            .await
            .unwrap();
        assert_eq!(
            ingress.read_file("/agents/other/ledger", "").await.unwrap(),
            namesake
        );
        // Before recovery a read may only return the original bytes or refuse.
        if let Ok(observed) = ingress.read_file(nested, "").await {
            assert_eq!(observed, bytes);
        }
        let mut group = crate::elected_zone(&shelf.data, shelf.port(), "editions").await;
        let original = group.get_mount_target().await.unwrap().unwrap();
        assert_ne!(original, other_id);
        drop((shelf_ops, local, shelf_daemon));
        publish_archive(&shelf, original, other_id, root.path(), bytes, &head);
        shelf_daemon = shelf.discover(bin, &parent, BUDGET).await;
        assert_eq!(
            ingress.read_file("/agents/other/ledger", "").await.unwrap(),
            namesake
        );
    }
    drop((source, writer_daemon));
    assert_eq!(ingress.read_file(nested, "").await.unwrap(), bytes);
    let reply = ingress
        .rpc()
        .batch_read(kernel::kernel::vfs_proto::BatchReadRequest {
            items: vec![kernel::kernel::vfs_proto::BatchReadItemRequest {
                path: nested.into(),
                offset: 8,
                length: Some(7),
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.results.len(), 1);
    assert!(!reply.results[0].is_error);
    assert_eq!(reply.results[0].content, bytes[8..15]);
    let after = ingress.stat(nested, "").await.unwrap();
    assert_eq!(
        (after.gen, after.version, after.size),
        (head.gen, head.version, head.size)
    );
    drop(shelf_daemon);
}

fn publish_archive(
    member: &Member,
    target: uuid::Uuid,
    namesake: uuid::Uuid,
    root: &std::path::Path,
    body: &[u8],
    head: &kernel::kernel::vfs_proto::StatResponse,
) {
    let archive = root.join("archived-editions");
    std::fs::create_dir(&archive).unwrap();
    common::copy_stopped_data(&member.data.join("editions"), &archive.join("editions"));
    let report = json_output(inspect(&archive, "editions", &["--file-records"]));
    assert_eq!(report["source"]["physical_target"], target.to_string());
    let records = report["files"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    let row = &records[0];
    assert_eq!(row["path"], "/ledger");
    assert_eq!(row["gen"], head.gen);
    assert_eq!(row["version"], head.version);
    let manifest = root.join("original.json");
    std::fs::write(root.join("saved-ledger"), body).unwrap();
    let mut evidence = serde_json::json!({
        "zone": "editions", "physical_target": target,
        "files": [{"path": "/ledger", "file": "saved-ledger",
        "metadata_blake3": row["metadata_blake3"], "body_sha256": sha256(body)}]
    });
    std::fs::write(&manifest, serde_json::to_vec(&evidence).unwrap()).unwrap();
    let wrong = root.join("wrong-volume.json");
    for id in [serde_json::Value::Null, serde_json::json!(namesake)] {
        evidence["physical_target"] = id;
        std::fs::write(&wrong, serde_json::to_vec(&evidence).unwrap()).unwrap();
        let rejected = inspect(
            &archive,
            "editions",
            &["--verify-file-backup", wrong.to_str().unwrap()],
        );
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("original external file volume"));
    }
    let receipt = json_output(run(
        member,
        "publish-file-backup",
        &manifest,
        &archive,
        target,
    ));
    assert_eq!(receipt["target_id"], target.to_string());
}
