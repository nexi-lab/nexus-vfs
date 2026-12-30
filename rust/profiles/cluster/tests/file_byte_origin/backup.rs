use super::{common, elected_zone, node_tls, BUDGET};
#[path = "backup/disks.rs"]
mod disks;
#[path = "backup/mounts.rs"]
mod mounts;
#[path = "backup/nested.rs"]
mod nested;
use disks::{Disks, Layout};
use nexus_raft::raft::{
    file_publication_trials::{ImportPage, Operation, PAGE},
    Command, CommandResult,
};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command as Cli};

async fn open_node(
    binary: &str,
    root: &Path,
    port: u16,
) -> (common::Daemon, common::ZoneRuntime, common::Vfs) {
    open_node_with_topology(binary, root, port, &["--cluster-init", "base"]).await
}

/// This build without the storage option, for a home the previous release
/// opens next. A founder that may upgrade asks for owned startup mounts, which
/// take `root` out of the released format. Without the option they are flat.
async fn open_node_in_released_format(
    root: &Path,
    port: u16,
) -> (common::Daemon, common::ZoneRuntime, common::Vfs) {
    start_node(
        common::bin(),
        root,
        port,
        &["--cluster-init", "base"],
        &[(common::STORAGE_UPGRADE, "false")],
    )
    .await
}

async fn open_node_with_topology(
    binary: &str,
    root: &Path,
    port: u16,
    topology: &[&str],
) -> (common::Daemon, common::ZoneRuntime, common::Vfs) {
    start_node(binary, root, port, topology, &[]).await
}

async fn start_node(
    binary: &str,
    root: &Path,
    port: u16,
    topology: &[&str],
    options: &[(&str, &str)],
) -> (common::Daemon, common::ZoneRuntime, common::Vfs) {
    let address = format!("127.0.0.1:{port}");
    let data = root.join("data");
    let identity = root.join("identity");
    let disk = root.join("disk");
    let mut args = vec![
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
    ];
    args.extend_from_slice(topology);
    let mut env = vec![("RUST_LOG", common::LOG_FILTER)];
    env.extend_from_slice(options);
    let mut daemon = common::Daemon::spawn_binary(binary, &args, &env);
    daemon.wait_ready(BUDGET).await.unwrap();
    let tls = node_tls(&data);
    let operator =
        common::ZoneRuntime::dial_tls(port, &tls.ca_pem, &tls.cert_pem, &tls.key_pem, BUDGET).await;
    let files =
        common::Vfs::connect_mtls(port, &tls.ca_pem, &tls.cert_pem, &tls.key_pem, BUDGET).await;
    (daemon, operator, files)
}

fn inspect(data: &Path, zone: &str, mode: &[&str]) -> std::process::Output {
    common::nexusd()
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

/// A command that refused for `reason`, and reported nothing as done.
#[track_caller]
fn assert_refused(response: &std::process::Output, reason: &str) {
    let error = String::from_utf8_lossy(&response.stderr);
    assert!(
        !response.status.success() && response.stdout.is_empty() && error.contains(reason),
        "expected a refusal for '{reason}', got {}: {error}",
        response.status
    );
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

fn backup_evidence(inventory: &Value, ledger_file: &str, ledger_body: &[u8]) -> Value {
    let mut files = Vec::new();
    for record in inventory["files"].as_array().unwrap() {
        let path = record["path"].as_str().unwrap();
        let (file, body) = match path {
            "/files/ledger" => (ledger_file, ledger_body),
            "/empty" => ("empty", &[][..]),
            other => panic!("unexpected recorded file {other}"),
        };
        files.push(json!({
            "path": path,
            "file": file,
            "metadata_blake3": record["metadata_blake3"],
            "body_sha256": sha256(body),
        }));
    }
    assert_eq!(files.len(), 2);
    json!({"zone": "library", "physical_target": null, "files": files})
}

fn publication_digest(report: &Value) -> [u8; 32] {
    hex::decode(report["manifest_sha256"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn submit_import(data: &Path, zone_id: &str, attempts: &[(&str, &[u8], [u8; 32], bool)]) {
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
    manager.allow_storage_upgrade();
    let zone = manager.get_zone(zone_id).unwrap();
    assert!(zone.wait_for_leader(BUDGET));
    let group = zone.consensus_node();
    manager.runtime_handle().block_on(async {
        assert!(matches!(
            group.enable_file_format().await.unwrap(),
            CommandResult::Success
        ));
        for &(key, body, receipt, expect_ready) in attempts {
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
                    receipt,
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
#[ignore = "requires the prior release and the signed local connector fixture"]
async fn trusted_backup_selects_only_the_original_file_versions() {
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let data = root.join("data");
    let identity = root.join("identity");
    let disks = Disks::new(root);
    let native_bytes = vec![65; PAGE * 2 + 11];
    fs::write(disks.native.join("ledger"), &native_bytes).unwrap();
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let start = |binary: &str, layout| disks.start(binary, &address, layout);
    let mut daemon = start(&prior, Layout::Original);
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
    let mut daemon = start(&prior, Layout::Original);
    daemon
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut agent = common::Vfs::connect_as_agent(port, &credential, BUDGET).await;
    agent.mkdir("/shared/files", "").await.unwrap();
    agent
        .write_file("/shared/files/ledger", &prior_body, "")
        .await
        .unwrap();
    agent.write_file("/shared/empty", &[], "").await.unwrap();
    drop(agent);
    daemon.stop().await;
    let first = json_output(inspect(&data, "library", &["--file-records"]));
    let backup = root.join("backup");
    fs::create_dir_all(backup.join("older")).unwrap();
    fs::write(backup.join("older/ledger"), &prior_body).unwrap();
    fs::write(backup.join("empty"), []).unwrap();
    let path = backup.join("evidence.json");
    let verify = |e: &Value| {
        fs::write(&path, serde_json::to_vec(e).unwrap()).unwrap();
        inspect(
            &data,
            "library",
            &["--verify-file-backup", path.to_str().unwrap()],
        )
    };
    let old_evidence = backup_evidence(&first, "older/ledger", &prior_body);
    let old_digest = publication_digest(&json_output(verify(&old_evidence)));
    let mut daemon = start(&prior, Layout::Original);
    daemon
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut agent = common::Vfs::connect_as_agent(port, &credential, BUDGET).await;
    agent
        .write_file("/shared/files/ledger", &body, "")
        .await
        .unwrap();
    let original = agent.stat("/shared/files/ledger", "").await.unwrap();
    assert_eq!(
        agent.read_file("/shared/files/ledger", "").await.unwrap(),
        body
    );
    drop(agent);
    daemon.stop().await;
    let current = json_output(inspect(&data, "library", &["--file-records"]));
    fs::write(backup.join("ledger"), &body).unwrap();
    let evidence = backup_evidence(&current, "ledger", &body);
    let files = evidence["files"].as_array().unwrap();
    let stores = [data.join("library/sm"), data.join("library/raft/raft.redb")];
    let before = stores
        .each_ref()
        .map(|path| sha256(&fs::read(path).unwrap()));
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
        .position(|row| row["path"] == "/files/ledger")
        .unwrap();
    let mut wrong = evidence.clone();
    wrong["files"][index]["file"] = "older/ledger".into();
    reject(&wrong, "SHA-256");
    wrong = evidence.clone();
    wrong["files"][index]["metadata_blake3"] =
        old_evidence["files"][index]["metadata_blake3"].clone();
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
    wrong["files"][index]["file"] = "../disk/files/ledger".into();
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
    let manifest = publication_digest(&report);
    assert_ne!(old_digest, manifest);
    // Released nodes persist the overlay in the parent even after the disk is detached.
    let mut overlapping = start(&prior, Layout::Overlapping);
    overlapping
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    overlapping.stop().await;
    let previous_mounts = json_output(inspect(&data, "library", &["--mounts"]));
    let mount = previous_mounts["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == "/files")
        .unwrap();
    assert_eq!(mount["driver_declaration"], true);
    assert!(mount["grant"].is_null());
    assert_eq!(fs::read(disks.legacy.join("files/ledger")).unwrap(), body);
    assert_eq!(fs::read(disks.native.join("ledger")).unwrap(), native_bytes);
    assert_eq!(
        publication_digest(&json_output(verify(&evidence))),
        manifest
    );

    let path = data.clone();
    let stale = prior_body.clone();
    let checked = body.clone();
    tokio::task::spawn_blocking(move || {
        submit_import(
            &path,
            "library",
            &[
                ("/empty", &[], manifest, false),
                ("/files/ledger", &stale, old_digest, false),
                ("/files/ledger", &stale, manifest, false),
                ("/files/ledger", &checked, manifest, true),
            ],
        )
    })
    .await
    .unwrap();
    fs::write(disks.legacy.join("files/ledger"), &prior_body).unwrap();
    let next_file = b"replicated version after cutover";
    let next_disk = b"native version after cutover";
    for first in [true, false] {
        if !first {
            let mut previous = start(&prior, Layout::Original);
            let logs = previous
                .wait_exit(BUDGET)
                .await
                .expect("the released reader must refuse the prepared storage before serving");
            assert!(
                logs.contains("unsupported Raft log-boundary format"),
                "{logs}"
            );
        }
        let mut daemon = start(common::bin(), Layout::Separated);
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        let mut agent = common::Vfs::connect_as_agent(port, &credential, BUDGET).await;
        let file_bytes = if first { body.as_slice() } else { next_file };
        let disk_bytes = if first {
            native_bytes.as_slice()
        } else {
            next_disk
        };
        for (path, expected) in [
            ("/shared/files/ledger", file_bytes),
            ("/ordinary/ledger", file_bytes),
            ("/media/files/ledger", disk_bytes),
            ("/mounted/ledger", disk_bytes),
            ("/shared/empty", &[][..]),
        ] {
            assert_eq!(
                sha256(&agent.read_file(path, "").await.unwrap()),
                sha256(expected),
                "{path}"
            );
        }
        assert_eq!(fs::read(disks.native.join("ledger")).unwrap(), disk_bytes);
        assert_eq!(
            fs::read(disks.legacy.join("files/ledger")).unwrap(),
            prior_body
        );
        if first {
            let restored = agent.stat("/shared/files/ledger", "").await.unwrap();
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
            agent
                .write_file("/ordinary/ledger", next_file, "")
                .await
                .unwrap();
            agent
                .write_file("/mounted/ledger", next_disk, "")
                .await
                .unwrap();
        }
    }
}
