use super::{common, inspect, json_output, publication_digest, sha256, submit_import, BUDGET};
use serde_json::json;
use std::{fs, path::Path};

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
    let tls = data.join("tls");
    let ca = fs::read(tls.join("ca.pem")).unwrap();
    let cert = fs::read(tls.join("node.pem")).unwrap();
    let key = fs::read(tls.join("node-key.pem")).unwrap();
    let operator = common::ZoneRuntime::dial_tls(port, &ca, &cert, &key, BUDGET).await;
    let files = common::Vfs::connect_mtls(port, &ca, &cert, &key, BUDGET).await;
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

        let destination = copy.join("data");
        let recovered = fs::read(temp.path().join(name)).unwrap();
        let digest = publication_digest(&receipt);
        tokio::task::spawn_blocking(move || {
            submit_import(&destination, zone, &[(key, &recovered, digest, true)]);
        })
        .await
        .unwrap();
    }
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
