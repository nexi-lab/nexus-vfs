use super::{common, inspect, json_output, publication_digest, sha256, submit_import, BUDGET};
use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{
    proto::nexus::raft::raft_query_response, ClientConfig, RaftApiClient, TlsConfig,
};
use serde_json::json;
use std::{fs, path::Path};

fn node_tls(data: &Path) -> TlsConfig {
    let tls = data.join("tls");
    TlsConfig {
        ca_pem: fs::read(tls.join("ca.pem")).unwrap(),
        cert_pem: fs::read(tls.join("node.pem")).unwrap(),
        key_pem: fs::read(tls.join("node-key.pem")).unwrap(),
    }
}

async fn open_node(
    binary: &str,
    root: &Path,
    port: u16,
) -> (common::Daemon, common::ZoneRuntime, common::Vfs) {
    let address = format!("127.0.0.1:{port}");
    let data = root.join("data");
    let identity = root.join("identity");
    let disk = root.join("disk");
    let mut daemon = common::Daemon::spawn_binary(
        binary,
        &[
            "--bind-addr",
            &address,
            "--advertise-addr",
            &address,
            "--data-dir",
            data.to_str().unwrap(),
            "--identity-dir",
            identity.to_str().unwrap(),
            "--root-path",
            disk.to_str().unwrap(),
            "--cluster-init",
            "base",
        ],
        &[("RUST_LOG", common::LOG_FILTER)],
    );
    daemon.wait_ready(BUDGET).await.unwrap();
    let tls = node_tls(&data);
    let operator =
        common::ZoneRuntime::dial_tls(port, &tls.ca_pem, &tls.cert_pem, &tls.key_pem, BUDGET).await;
    let files =
        common::Vfs::connect_mtls(port, &tls.ca_pem, &tls.cert_pem, &tls.key_pem, BUDGET).await;
    (daemon, operator, files)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn both_zone_backups_preserve_their_version_of_one_nested_filename() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("original");
    fs::create_dir(&original).unwrap();
    let port = common::free_port_pair();
    let first_path = "/catalog/east/ledger";
    let second_path = "/catalog/west/ledger";
    let parent_body = vec![0x37; 72_037];
    let mut target_body = parent_body.clone();
    target_body[65_536] ^= 1;
    let mut original_mounts = Vec::new();
    {
        let (_daemon, mut operator, mut files) = open_node(&prior, &original, port).await;
        for zone in ["catalog", "library"] {
            let receipt = operator
                .zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap();
            assert_eq!(receipt.outcome, "CREATED");
        }
        for (parent, path, target, operation) in [
            ("catalog", "/east", "library", "mount-east"),
            ("catalog", "/west", "library", "mount-west"),
            ("root", "/catalog", "catalog", "mount-catalog"),
        ] {
            let receipt = operator
                .zone_mount(parent, path, target, operation, "")
                .await
                .unwrap();
            assert_eq!(receipt.outcome, "MOUNTED");
            original_mounts.push((parent, path, target, operation, receipt));
        }
        files
            .write_file(first_path, &parent_body, "")
            .await
            .unwrap();
        assert!(files.read_file(first_path, "").await.unwrap() == parent_body);
    }
    {
        let (_daemon, _operator, mut files) = open_node(&prior, &original, port).await;
        files
            .write_file(second_path, &target_body, "")
            .await
            .unwrap();
        assert!(files.read_file(first_path, "").await.unwrap() == target_body);

        let config = ClientConfig {
            tls: SharedTlsConfig::new(Some(node_tls(&original.join("data")))),
            ..Default::default()
        };
        let mut catalog = RaftApiClient::connect(&format!("https://127.0.0.1:{port}"), config)
            .await
            .unwrap()
            .with_zone_id("catalog".into());
        tokio::time::timeout(BUDGET, async {
            while !catalog.get_cluster_info().await.unwrap().is_leader {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the original catalog elects its voter before the attributed write");
        let reply = catalog
            .get_metadata("/east", "catalog", true)
            .await
            .unwrap();
        assert!(reply.success, "{reply:?}");
        let Some(raft_query_response::Result::GetMetadataResult(row)) =
            reply.result.unwrap().result
        else {
            panic!("missing original mount");
        };
        let mut row = row.metadata.unwrap();
        row.created_at = "2020-04-11T01:02:03Z".into();
        let updated = catalog.put_metadata(row).await.unwrap();
        assert!(updated.success, "{updated:?}");
    }

    let copy = temp.path().join("copy");
    common::copy_stopped_data(&original, &copy);
    {
        let (_daemon, mut operator, mut files) = open_node(&prior, &copy, port).await;
        let receipt = operator
            .zone_unmount("catalog", "/east", "recover-parent", "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "UNMOUNTED");
        for (path, name) in [(first_path, "old-body"), (second_path, "new-body")] {
            let bytes = files.read_file(path, "").await.unwrap();
            fs::write(temp.path().join(name), bytes).unwrap();
        }
    }
    let data = original.join("data");
    let original_rows =
        json_output(inspect(&data, "catalog", &["--mounts"]))["published_mounts"].clone();
    assert_eq!(original_rows.as_array().unwrap().len(), 2);
    let restored = temp.path().join("restored");
    common::copy_stopped_data(&original, &restored);
    let manifest = temp.path().join("manifest.json");
    for (zone, key, name, other, expected) in [
        (
            "catalog",
            "/east/ledger",
            "old-body",
            "new-body",
            &parent_body,
        ),
        ("library", "/ledger", "new-body", "old-body", &target_body),
    ] {
        let inventory = json_output(inspect(&data, zone, &["--file-records"]));
        let records = inventory["files"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        let row = &records[0];
        assert_eq!(row["path"], key);
        let verify = |file: &str| {
            let evidence = json!({
                "zone": zone,
                "physical_target": null,
                "files": [{
                    "path": key,
                    "file": file,
                    "metadata_blake3": row["metadata_blake3"],
                    "body_sha256": sha256(expected),
                }]
            });
            fs::write(&manifest, serde_json::to_vec(&evidence).unwrap()).unwrap();
            inspect(
                &data,
                zone,
                &["--verify-file-backup", manifest.to_str().unwrap()],
            )
        };
        let receipt = json_output(verify(name));
        assert_eq!(receipt["source"]["zone"], zone);
        assert_eq!(receipt["verified_regular_files"], 1);
        let refusal = verify(other);
        assert!(!refusal.status.success() && refusal.stdout.is_empty());
        assert!(String::from_utf8_lossy(&refusal.stderr).contains("SHA-256"));

        let destinations = [restored.join("data"), copy.join("data")];
        let recovered = fs::read(temp.path().join(name)).unwrap();
        let digest = publication_digest(&receipt);
        tokio::task::spawn_blocking(move || {
            for destination in destinations {
                submit_import(&destination, zone, &[(key, &recovered, digest, true)]);
            }
        })
        .await
        .unwrap();
    }
    fs::rename(restored.join("disk"), restored.join("external-backup")).unwrap();
    {
        let (_daemon, mut operator, mut files) = open_node(common::bin(), &restored, port).await;
        for path in [first_path, second_path] {
            assert!(files.read_file(path, "").await.unwrap() == target_body);
        }
        for (parent, path, target, operation, original) in original_mounts {
            let mut replay = operator
                .zone_mount(parent, path, target, operation, "")
                .await
                .unwrap();
            assert!(replay.replayed);
            replay.replayed = false;
            assert_eq!(replay, original);
        }
        let refused = operator
            .zone_unmount("catalog", "/east", "expose-hidden-parent", "")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            refused.metadata().get("nexus-zone-precondition").unwrap(),
            "recovery-required"
        );
        assert!(files.read_file(first_path, "").await.unwrap() == target_body);
    }
    let restored_rows = json_output(inspect(&restored.join("data"), "catalog", &["--mounts"]));
    assert_eq!(restored_rows["published_mounts"], original_rows);
    fs::rename(copy.join("disk"), copy.join("external-backup")).unwrap();
    let updated_parent = b"new edition in the recovered parent";
    for first in [true, false] {
        let (_daemon, _operator, mut files) = open_node(common::bin(), &copy, port).await;
        let expected_parent = if first {
            parent_body.as_slice()
        } else {
            updated_parent
        };
        assert!(files.read_file(first_path, "").await.unwrap() == expected_parent);
        if first {
            files
                .write_file(first_path, updated_parent, "")
                .await
                .unwrap();
        }
        assert!(files.read_file(second_path, "").await.unwrap() == target_body);
    }
}
