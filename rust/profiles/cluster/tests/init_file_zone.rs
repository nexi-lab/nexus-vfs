//! Operator admission and concurrent installation into an unused data directory.
#[path = "init_file_zone/alias.rs"]
mod alias;
mod common;
#[path = "init_file_zone/inventory.rs"]
mod inventory;
#[path = "init_file_zone/publication.rs"]
mod publication;

use std::{
    path::Path,
    process::{Command, Stdio},
};

fn operator(root: &Path, data: &Path) -> Command {
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    managed_command(Path::new(&binary), root, data)
}

fn managed_command(binary: &Path, root: &Path, data: &Path) -> Command {
    let mut cmd = Command::new(binary);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("NEXUS_") {
            cmd.env_remove(key);
        }
    }
    cmd.current_dir(root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("XDG_DATA_HOME", root.join("xdg"))
        .arg("--node-home")
        .arg(data)
        .arg("--identity-dir")
        .arg(root.join("identity"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn initialize(root: &Path, data: &Path) -> Command {
    let mut cmd = operator(root, data);
    cmd.args(["init-file-zone", "library"]);
    cmd
}

fn mint_reader(root: &Path, data: &Path) -> lib::transport_primitives::LoadedCredential {
    let minted = operator(root, data)
        .args([
            "auth",
            "mint",
            "--subject-type",
            "agent",
            "--subject-id",
            "reader",
            "--name",
            "reader",
        ])
        .output()
        .unwrap();
    assert!(
        minted.status.success(),
        "{}",
        String::from_utf8_lossy(&minted.stderr)
    );
    common::agent_credential(Path::new(
        std::str::from_utf8(&minted.stdout).unwrap().trim(),
    ))
}

fn serve_mount(root: &Path, data: &Path, zone: &str, address: &str) -> common::Daemon {
    let child = operator(root, data)
        .env("RUST_LOG", "info")
        .args([
            "--bind-addr",
            address,
            "--advertise-addr",
            address,
            "--cluster-init",
            zone,
            "--cluster-init-mount",
            &format!("/shared={zone}"),
        ])
        .spawn()
        .unwrap();
    common::Daemon::from_child(child)
}

fn file_records(root: &Path, data: &Path, zone: &str) -> serde_json::Value {
    let sources = operator(root, data)
        .args(["doctor", "--zone", zone, "--file-records"])
        .output()
        .unwrap();
    assert!(
        sources.status.success(),
        "{}",
        String::from_utf8_lossy(&sources.stderr)
    );
    serde_json::from_slice(&sources.stdout).unwrap()
}

async fn serve_fresh_zone(zone: &str) {
    const BUDGET: std::time::Duration = std::time::Duration::from_secs(60);
    const FILE: &str = "/shared/report";
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("node");
    let init = operator(root.path(), &data)
        .args(["init-file-zone", zone])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let serve = || serve_mount(root.path(), &data, zone, &address);
    let mut founder = serve();
    founder.wait_ready(BUDGET).await.unwrap();
    drop(founder);
    let agent = mint_reader(root.path(), &data);

    let mut founder = serve();
    founder.wait_ready(BUDGET).await.unwrap();
    let mut client = common::Vfs::connect_as_agent(port, &agent, BUDGET).await;
    let bytes = b"persisted through the mounted path";
    client.write_file(FILE, bytes, "").await.unwrap();
    let before = client.stat(FILE, "").await.unwrap();
    assert!(before.found && !before.is_error && !before.content_id.is_empty());
    assert_eq!(before.zone_id, zone);
    drop((client, founder));
    let reopened_port = common::free_port_pair();
    let reopened_address = format!("127.0.0.1:{reopened_port}");
    let mut founder = serve_mount(root.path(), &data, zone, &reopened_address);
    founder.wait_ready(BUDGET).await.unwrap();
    let mut client = common::Vfs::connect_as_agent(reopened_port, &agent, BUDGET).await;
    assert_eq!(client.read_file(FILE, "").await.unwrap(), bytes);
    let after = client.stat(FILE, "").await.unwrap();
    assert!(after.found && !after.is_error);
    assert_eq!(after.zone_id, before.zone_id);
    assert_eq!(after.content_id, before.content_id);
    assert_eq!(after.gen, before.gen);
    drop((client, founder));
    let doctor = operator(root.path(), &data).arg("doctor").output().unwrap();
    assert!(
        doctor.status.success(),
        "{} {}",
        String::from_utf8_lossy(&doctor.stdout),
        String::from_utf8_lossy(&doctor.stderr)
    );
    let report = operator(root.path(), &data)
        .args(["doctor", "--mounts"])
        .output()
        .unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let zones: Vec<serde_json::Value> = serde_json::from_slice(&report.stdout).unwrap();
    let target = zones.iter().find(|row| row["zone"] == zone).unwrap();
    let volume = target["volume"]["id"].as_str().unwrap();
    let root_zone = zones.iter().find(|row| row["zone"] == "root").unwrap();
    let route = root_zone["published_mounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == "/shared")
        .unwrap();
    assert_eq!(route["target_zone"], zone);
    assert_eq!(route["grant"]["target_id"], volume);
    let records = file_records(root.path(), &data, zone);
    let receipt: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(records["source"]["publication"], receipt["publication"]);
    let file = &records["files"][0];
    assert_eq!(file["path"], "/report");
    assert_eq!(file["content_id"], before.content_id);
    assert_eq!(file["gen"], before.gen);
    let inventory = std::str::from_utf8(&doctor.stdout).unwrap();
    assert!(
        inventory.contains(&format!("## zone '{zone}'")),
        "{inventory}"
    );
    assert!(inventory.contains("node_id     = "), "{inventory}");
}

#[tokio::test]
async fn a_clean_founder_serves_the_mounted_file_after_restart() {
    serve_fresh_zone("library").await;
}

#[tokio::test]
async fn host_storage_names_remain_usable_as_zone_ids() {
    for zone in ["rootfs", "tls", "agents", "federation-cache"] {
        serve_fresh_zone(zone).await;
    }
}

#[test]
fn concurrent_initializers_install_one_complete_founder() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let first = initialize(root.path(), &data).spawn().unwrap();
    let second = initialize(root.path(), &data).spawn().unwrap();
    let replies = [first, second].map(|p| p.wait_with_output().unwrap());
    let winners: Vec<_> = replies.iter().filter(|r| r.status.success()).collect();
    assert_eq!(winners.len(), 1, "{replies:?}");
    let receipt: serde_json::Value = serde_json::from_slice(&winners[0].stdout).unwrap();
    let winner = nexus_raft::distributed_coordinator::read_node_id(&data)
        .unwrap()
        .unwrap();
    assert_eq!(receipt["node_id"], winner.to_string());
    assert_eq!(receipt["zone"], "library");
    assert!(uuid::Uuid::parse_str(receipt["publication"].as_str().unwrap()).is_ok());
    assert!(nexus_raft::raft::ZonePersistence::looks_like_zone_dir(
        &data.join("library")
    ));
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert_eq!(
        nexus_raft::distributed_coordinator::read_node_id(&data).unwrap(),
        Some(winner)
    );
}

#[tokio::test]
async fn a_lost_install_receipt_can_be_reconciled_on_the_installed_node() {
    use lib::transport_primitives::SharedTlsConfig;
    use nexus_raft::transport::{ClientConfig, RaftApiClient, TlsConfig};

    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("node");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let lost = initialize(root.path(), &data)
        .stdout(writer)
        .output()
        .unwrap();
    let diagnostic = String::from_utf8_lossy(&lost.stderr);
    assert_eq!(lost.status.code(), Some(1), "{diagnostic}");
    assert!(
        diagnostic.contains("could not write its receipt"),
        "{diagnostic}"
    );
    let node_id = nexus_raft::distributed_coordinator::read_node_id(&data)
        .unwrap()
        .unwrap();
    let retry = initialize(root.path(), &data).output().unwrap();
    assert!(!retry.status.success() && retry.stdout.is_empty());
    let address = format!("127.0.0.1:{}", common::free_port_pair());
    for _ in 0..2 {
        let mut daemon = serve_mount(root.path(), &data, "library", &address);
        daemon
            .wait_ready(std::time::Duration::from_secs(60))
            .await
            .unwrap();
        let tls = nexus_raft::node_storage::host_directory(&data)
            .unwrap()
            .join("tls");
        let config = ClientConfig {
            tls: SharedTlsConfig::new(Some(TlsConfig {
                cert_pem: std::fs::read(tls.join("node.pem")).unwrap(),
                key_pem: std::fs::read(tls.join("node-key.pem")).unwrap(),
                ca_pem: std::fs::read(tls.join("ca.pem")).unwrap(),
            })),
            ..Default::default()
        };
        let mut client = RaftApiClient::connect(&format!("https://{address}"), config)
            .await
            .unwrap()
            .with_zone_id("library".into());
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                let status = client.get_cluster_info().await.unwrap();
                assert_eq!(status.node_id, node_id);
                if status.is_leader {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("founder re-elected from its installed state");
        let selected = client
            .get_file_publication()
            .await
            .unwrap()
            .expect("installed selection");
        assert!(
            diagnostic.contains(&format!("node {node_id}, publication {selected}")),
            "{diagnostic}"
        );
    }
}

#[test]
fn existing_directories_and_returning_members_are_preserved() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir(&data).unwrap();
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert_eq!(data.read_dir().unwrap().count(), 0);
    let old = data.join("external");
    std::fs::write(&old, b"previous volume").unwrap();
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert_eq!(std::fs::read(old).unwrap(), b"previous volume");
    let new = root.path().join("new");
    let mut joining = initialize(root.path(), &new);
    joining.env("NEXUS_PEERS", "127.0.0.1:12345");
    assert!(!joining.status().unwrap().success());
    assert!(!new.exists());
    common::declare_voter(&root.path().join("identity"), "library");
    assert!(!initialize(root.path(), &new).status().unwrap().success());
    assert!(!new.exists());
}

#[tokio::test]
async fn retry_reclaims_an_interrupted_founder_before_publishing() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let identity = root.path().join("identity");
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    let mut first = common::Daemon::spawn_binary(
        &binary,
        &[
            "--node-home",
            data.to_str().unwrap(),
            "init-file-zone",
            "library",
        ],
        &[
            ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
            ("NEXUS_PEERS", ""),
            ("RUST_LOG", "info"),
        ],
    );
    first
        .wait_for_log(
            "Zone 'library' registered",
            std::time::Duration::from_secs(30),
        )
        .await
        .unwrap();
    drop(first);
    let slot = root.path().join(".nexus-founder-work/slot");
    assert!(slot.join("data/data/library/raft").is_dir());
    assert!(!data.exists());
    let interrupted_id = nexus_raft::distributed_coordinator::read_node_id(&slot.join("data/data"))
        .unwrap()
        .unwrap();
    let result = initialize(root.path(), &data).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!slot.join("data").exists());
    let installed = nexus_raft::distributed_coordinator::read_node_id(&data)
        .unwrap()
        .unwrap();
    assert_ne!(installed, interrupted_id);
}

#[test]
fn a_foreign_staging_slot_is_preserved() {
    let root = tempfile::tempdir().unwrap();
    let slot = root.path().join(".nexus-founder-work/slot");
    std::fs::create_dir_all(slot.join("data")).unwrap();
    std::fs::write(slot.join("owner"), []).unwrap();
    std::fs::write(slot.join("data/record"), b"existing").unwrap();
    let data = root.path().join("data");
    assert!(!initialize(root.path(), &data).status().unwrap().success());
    assert!(!data.exists());
    assert_eq!(
        std::fs::read(slot.join("data/record")).unwrap(),
        b"existing"
    );
}

#[test]
fn serving_roots_are_checked_before_installation() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("node");
    for bad in [
        data.clone(),
        data.join("library"),
        data.join("library/new"),
        root.path().to_path_buf(),
    ] {
        let result = initialize(root.path(), &data)
            .env("NEXUS_ROOT_FS", &bad)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{bad:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("overlaps node storage"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!data.exists(), "rejected configuration published a node");
    }
    let outside = root.path().join("separate/files");
    let installed = initialize(root.path(), &data)
        .env("NEXUS_ROOT_FS", outside)
        .output()
        .unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let before = nexus_raft::distributed_coordinator::read_node_id(&data).unwrap();
    let wrong = operator(root.path(), &data)
        .env("NEXUS_ROOT_FS", data.join("library"))
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("overlaps node storage"));
    assert_eq!(
        nexus_raft::distributed_coordinator::read_node_id(&data).unwrap(),
        before
    );
}

#[tokio::test]
async fn fresh_members_read_and_update_the_file_after_the_founder_stops() {
    let founder = tempfile::tempdir().unwrap();
    let joiner = tempfile::tempdir().unwrap();
    let f = founder.path().join("node");
    let j = joiner.path().join("node");
    let third = tempfile::tempdir().unwrap();
    let checked = |cmd: &mut Command| {
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    checked(operator(founder.path(), &f).args(["init-file-zone", "rootfs"]));
    let token = checked(operator(founder.path(), &f).arg("enroll-token"));
    let fp = common::free_port_pair();
    let jp = common::free_port_pair();
    let fa = format!("127.0.0.1:{fp}");
    let budget = std::time::Duration::from_secs(75);
    let start = || {
        common::Daemon::from_child(
            operator(founder.path(), &f)
                .env("RUST_LOG", common::LOG_FILTER)
                .args([
                    "--bind-addr",
                    &fa,
                    "--advertise-addr",
                    &fa,
                    "--accept-enrollments",
                    "--cluster-init",
                    "rootfs",
                    "--cluster-init-mount",
                    "/shared=rootfs",
                ])
                .spawn()
                .unwrap(),
        )
    };
    let mut serving = start();
    serving.wait_ready(budget).await.unwrap();
    drop(serving);
    let agent = mint_reader(founder.path(), &f);
    let mut serving = start();
    serving.wait_ready(budget).await.unwrap();
    let mut origin = common::Vfs::connect_as_agent(fp, &agent, budget).await;
    origin
        .write_file("/shared/report", b"replicated from founder", "")
        .await
        .unwrap();
    let start_member = |root: &Path, port| {
        let address = format!("127.0.0.1:{port}");
        common::Daemon::from_child(
            operator(root, &root.join("node"))
                .env("RUST_LOG", common::LOG_FILTER)
                .args([
                    "--bind-addr",
                    &address,
                    "--advertise-addr",
                    &address,
                    "--peers",
                    &fa,
                    "--token",
                    &token,
                ])
                .spawn()
                .unwrap(),
        )
    };
    let mut member = start_member(joiner.path(), jp);
    member.wait_ready(budget).await.unwrap();
    let mut reader = common::Vfs::connect_as_agent(jp, &agent, budget).await;
    let bytes = reader.read_file("/shared/report", "").await.unwrap();
    assert_eq!(bytes, b"replicated from founder");
    assert_eq!(
        reader.stat("/shared/report", "").await.unwrap().zone_id,
        "rootfs"
    );
    assert_ne!(
        nexus_raft::distributed_coordinator::read_node_id(&j).unwrap(),
        nexus_raft::distributed_coordinator::read_node_id(&f).unwrap()
    );

    let tp = common::free_port_pair();
    let mut last = start_member(third.path(), tp);
    last.wait_ready(budget).await.unwrap();
    let admit = async |root: &Path, port: u16, operation: &str| {
        let host = nexus_raft::node_storage::host_directory(&root.join("node")).unwrap();
        let tls = host.join("tls");
        let mut control = common::ZoneRuntime::dial_tls(
            port,
            &std::fs::read(tls.join("ca.pem")).unwrap(),
            &std::fs::read(tls.join("node.pem")).unwrap(),
            &std::fs::read(tls.join("node-key.pem")).unwrap(),
            budget,
        )
        .await;
        let receipt = control
            .zone_join("rootfs", false, operation, "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "JOINED");
        (control, receipt.cluster.unwrap().voter_count)
    };
    let (_, voters) = admit(joiner.path(), jp, "admit-second").await;
    assert_eq!(voters, 2);
    let (mut control, voters) = admit(third.path(), tp, "admit-third").await;
    assert_eq!(voters, 3);
    let founder_id = nexus_raft::distributed_coordinator::read_node_id(&f)
        .unwrap()
        .unwrap();
    let content = b"published to the three voters".repeat(2500);
    origin
        .write_file("/shared/report", &content, "")
        .await
        .unwrap();
    drop(serving);
    drop(origin);

    tokio::time::timeout(budget, async {
        loop {
            if let Ok(status) = control.zone_status("rootfs", "").await {
                if status
                    .cluster
                    .is_some_and(|facts| facts.leader_id != 0 && facts.leader_id != founder_id)
                {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the two remaining voters elect their own leader");

    let mut second_reader = common::Vfs::connect_as_agent(tp, &agent, budget).await;
    for survivor in [&mut reader, &mut second_reader] {
        assert_eq!(
            survivor.read_file("/shared/report", "").await.unwrap(),
            content
        );
    }
    reader
        .write_file("/shared/report", b"surviving majority", "")
        .await
        .unwrap();
    tokio::time::timeout(budget, async {
        loop {
            let bytes = second_reader.read_file("/shared/report", "").await.unwrap();
            if bytes == b"surviving majority" {
                return;
            }
            assert_eq!(
                bytes, content,
                "each read must return a complete published version"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the other survivor reads the new version while the founder is down");
}

#[tokio::test]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn a_released_daemon_refuses_a_managed_launch_before_touching_disk() {
    use std::{collections::BTreeMap, path::PathBuf};
    fn contents(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut files = BTreeMap::new();
        let mut directories = vec![root.to_owned()];
        while let Some(dir) = directories.pop() {
            for entry in dir.read_dir().unwrap() {
                let path = entry.unwrap().path();
                let bytes = if path.is_dir() {
                    directories.push(path.clone());
                    None
                } else {
                    Some(std::fs::read(&path).unwrap())
                };
                files.insert(path, bytes);
            }
        }
        files
    }
    let previous =
        PathBuf::from(std::env::var_os("NEXUS_FILE_PRIOR_BINARY").expect("released binary"));
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("managed");
    let installed = initialize(root.path(), &data).output().unwrap();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let before = contents(root.path());
    let mut old = common::Daemon::from_child(
        managed_command(&previous, root.path(), &data)
            .args(["--bind-addr", "127.0.0.1:0", "--cluster-init", "library"])
            .spawn()
            .unwrap(),
    );
    let logs = old
        .wait_exit(std::time::Duration::from_secs(10))
        .await
        .expect("old daemon must exit at option parsing");
    assert!(
        logs.contains("--node-home") && !logs.contains("VFS data plane ready"),
        "{logs}"
    );
    assert!(
        contents(root.path()) == before,
        "rollback altered a file or directory"
    );
    let old_report = Command::new(previous)
        .current_dir(root.path())
        .args(["doctor", "--data-dir"])
        .arg(&data)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&old_report.stdout).contains("## zone 'library'"));
}
