use super::common;
use nexus_raft::raft::{
    file_publication_trials::{ImportPage, Operation, PAGE},
    Command, CommandResult,
};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command as Cli, time::Duration};

const BUDGET: Duration = Duration::from_secs(60);

fn inspect(data: &Path, zone: &str, mode: &[&str]) -> std::process::Output {
    Cli::new(common::bin())
        .arg("--data-dir")
        .arg(data)
        .args(["doctor", "--zone", zone])
        .args(mode)
        .output()
        .unwrap()
}

fn json_output(response: std::process::Output) -> Value {
    assert!(
        response.status.success(),
        "{}",
        String::from_utf8_lossy(&response.stderr)
    );
    serde_json::from_slice(&response.stdout).unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

fn submit_original(data: &Path, digest: [u8; 32], stale: &[u8], confirmed: &[u8]) {
    let node_id = nexus_raft::distributed_coordinator::read_node_id(data)
        .unwrap()
        .unwrap();
    let certs = data.join("tls");
    let tls = nexus_raft::TlsFiles {
        cert_path: certs.join("node.pem"),
        key_path: certs.join("node-key.pem"),
        ca_path: certs.join("ca.pem"),
        ca_key_path: None,
        join_token_hash: None,
    };
    let manager = nexus_raft::ZoneManager::with_node_id(
        "recovery",
        node_id,
        data.to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        Some(tls),
        None,
        None,
    )
    .unwrap();
    let zone = manager.get_zone("library").unwrap();
    assert!(zone.wait_for_leader(BUDGET));
    let group = zone.consensus_node();
    manager.runtime_handle().block_on(async {
        assert!(matches!(
            group.enable_file_format().await.unwrap(),
            CommandResult::Success
        ));
        for (key, body, expect_ready) in [
            ("/empty", &[][..], false),
            ("/ledger", stale, false),
            ("/ledger", confirmed, true),
        ] {
            let attributes = group
                .read_linearizable(|sm| sm.get_metadata(key))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let mut root = [0; 32];
            let mut pages = Vec::new();
            for i in (0..body.len().div_ceil(PAGE).max(1)).rev() {
                let offset = i * PAGE;
                let bytes = &body[offset..body.len().min(offset + PAGE)];
                let next = root;
                root = ImportPage::commitment(offset as u64, &next, bytes);
                pages.push((offset, bytes, next));
            }
            for (offset, bytes, next_page_hash) in pages.into_iter().rev() {
                let page = ImportPage {
                    key: key.into(),
                    attributes: attributes.clone(),
                    source_root: root,
                    offset: offset as u64,
                    next_page_hash,
                    bytes: bytes.to_vec(),
                    created_at_ms: None,
                    modified_at_ms: None,
                };
                let result = group
                    .propose(Command::FileVersion(Operation::ImportPage(page)))
                    .await
                    .unwrap();
                assert!(matches!(result, CommandResult::Success), "{result:?}");
            }
            let selected = group
                .propose(Command::FileVersion(Operation::activate_publication(
                    digest,
                )))
                .await
                .unwrap();
            if expect_ready {
                assert!(matches!(selected, CommandResult::Success), "{selected:?}");
            } else {
                assert!(matches!(selected, CommandResult::Error(_)), "{selected:?}");
                assert!(group
                    .read_linearizable(|sm| sm.published_file_view())
                    .await
                    .unwrap()
                    .unwrap()
                    .is_none());
            }
        }
    });
    manager.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn trusted_backup_selects_only_the_original_file_versions() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let data = root.join("data");
    let identity = root.join("identity");
    let disk = root.join("disk");
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let start = |binary: &str| {
        common::Daemon::spawn_binary(
            binary,
            &[
                "--data-dir",
                data.to_str().unwrap(),
                "--identity-dir",
                identity.to_str().unwrap(),
                "--root-path",
                disk.to_str().unwrap(),
                "--bind-addr",
                &address,
                "--advertise-addr",
                &address,
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/shared=library",
            ],
            &[("RUST_LOG", common::LOG_FILTER)],
        )
    };
    let mut daemon = start(&prior);
    daemon
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    drop(daemon);
    let minted = Cli::new(&prior)
        .arg("--data-dir")
        .arg(&data)
        .arg("--identity-dir")
        .arg(&identity)
        .args([
            "auth",
            "mint",
            "--subject-type",
            "agent",
            "--subject-id",
            "original-reader",
            "--name",
            "original-reader",
        ])
        .output()
        .unwrap();
    assert!(
        minted.status.success(),
        "{}",
        String::from_utf8_lossy(&minted.stderr)
    );
    let credential = common::agent_credential(Path::new(
        std::str::from_utf8(&minted.stdout).unwrap().trim(),
    ));

    let prior_body = vec![17; PAGE * 2 + 11];
    let mut body = prior_body.clone();
    body[PAGE] = 41;
    let mut daemon = start(&prior);
    daemon
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut agent = common::Vfs::connect_as_agent(port, &credential, BUDGET).await;
    agent
        .write_file("/shared/ledger", &prior_body, "")
        .await
        .unwrap();
    drop((agent, daemon));
    let first = json_output(inspect(&data, "library", &["--file-records"]));
    let mut daemon = start(&prior);
    daemon
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut agent = common::Vfs::connect_as_agent(port, &credential, BUDGET).await;
    agent.write_file("/shared/ledger", &body, "").await.unwrap();
    agent.write_file("/shared/empty", &[], "").await.unwrap();
    let original = agent.stat("/shared/ledger", "").await.unwrap();
    assert_eq!(agent.read_file("/shared/ledger", "").await.unwrap(), body);
    drop((agent, daemon));
    let current = json_output(inspect(&data, "library", &["--file-records"]));
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    fs::write(backup.join("ledger"), &body).unwrap();
    fs::write(backup.join("empty"), []).unwrap();
    fs::create_dir(backup.join("older")).unwrap();
    fs::write(backup.join("older/ledger"), &prior_body).unwrap();
    let files:Vec<_>=current["files"].as_array().unwrap().iter().map(|row| {
        let path=row["path"].as_str().unwrap();
        let bytes=match path {"/ledger"=>body.as_slice(),"/empty"=>&[],other=>panic!("{other}")};
        json!({"path":path,"file":&path[1..],"metadata_blake3":row["metadata_blake3"],"body_sha256":sha256(bytes)})
    }).collect();
    assert_eq!(files.len(), 2);
    let evidence = json!({"zone":"library","physical_target":null,"files":files});
    let path = backup.join("evidence.json");
    let stores = [data.join("library/sm"), data.join("library/raft/raft.redb")];
    let before = stores
        .each_ref()
        .map(|path| sha256(&fs::read(path).unwrap()));
    let verify = |e: &Value| {
        fs::write(&path, serde_json::to_vec(e).unwrap()).unwrap();
        inspect(
            &data,
            "library",
            &["--verify-file-backup", path.to_str().unwrap()],
        )
    };
    let reject = |e: &Value, reason: &str| {
        let result = verify(e);
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && result.stdout.is_empty() && error.contains(reason),
            "{error}"
        );
    };
    let index = files
        .iter()
        .position(|row| row["path"] == "/ledger")
        .unwrap();
    let mut wrong = evidence.clone();
    wrong["files"][index]["file"] = "older/ledger".into();
    reject(&wrong, "SHA-256");
    wrong = evidence.clone();
    wrong["files"][index]["metadata_blake3"] = first["files"][0]["metadata_blake3"].clone();
    reject(&wrong, "recorded version");
    wrong = evidence.clone();
    wrong["files"].as_array_mut().unwrap().remove(index);
    reject(&wrong, "missing backup");
    wrong = evidence.clone();
    wrong["files"]
        .as_array_mut()
        .unwrap()
        .push(files[index].clone());
    reject(&wrong, "duplicate");
    wrong = evidence.clone();
    wrong["physical_target"] = uuid::Uuid::now_v7().to_string().into();
    reject(&wrong, "original external file volume");
    wrong = evidence.clone();
    let mut extra = files[index].clone();
    extra["path"] = "/another".into();
    wrong["files"].as_array_mut().unwrap().push(extra);
    reject(&wrong, "no recorded regular file");
    wrong = evidence.clone();
    wrong["zone"] = "other".into();
    reject(&wrong, "expected 'library'");
    wrong = evidence.clone();
    wrong["files"][index]["file"] = "../disk/ledger".into();
    reject(&wrong, "under the manifest directory");
    let report = json_output(verify(&evidence));
    assert_eq!(
        before,
        stores
            .each_ref()
            .map(|path| sha256(&fs::read(path).unwrap()))
    );

    assert_eq!(report["verified_regular_files"], 2);
    assert_eq!(report["source"], current["source"]);
    let manifest = hex::decode(report["manifest_sha256"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let path = data.clone();
    let stale = prior_body.clone();
    let checked = body.clone();
    tokio::task::spawn_blocking(move || submit_original(&path, manifest, &stale, &checked))
        .await
        .unwrap();
    fs::write(disk.join("ledger"), &prior_body).unwrap();
    for _ in 0..2 {
        let mut daemon = start(common::bin());
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        let mut agent = common::Vfs::connect_as_agent(port, &credential, BUDGET).await;
        assert_eq!(agent.read_file("/shared/ledger", "").await.unwrap(), body);
        assert!(agent
            .read_file("/shared/empty", "")
            .await
            .unwrap()
            .is_empty());
        let restored = agent.stat("/shared/ledger", "").await.unwrap();
        assert_eq!(
            (
                restored.gen,
                restored.version,
                restored.size,
                &restored.content_id
            ),
            (
                original.gen,
                original.version,
                original.size,
                &original.content_id
            )
        );
        assert_eq!(fs::read(disk.join("ledger")).unwrap(), prior_body);
    }
}
