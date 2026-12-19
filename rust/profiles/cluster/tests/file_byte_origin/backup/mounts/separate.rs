use super::{common, image, json, json_output};
use crate::backup::BUDGET;
use crate::raft_member::Member;
use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{generate_zone_ca, ClientConfig, RaftApiClient};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn recover_original_mount_from_separate_voter_backups() {
    exercise_recovery(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn read_an_ordinary_file_after_recovering_its_nested_mount() {
    exercise_recovery(true).await;
}

async fn exercise_recovery(expose_catalog: bool) {
    let released = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b] = [41, 42].map(|id| Member::new(home.path(), id, &ca, &key));
    let founder = a.start(&released, "discovery", BUDGET).await;
    let mut operator = a.operator(BUDGET).await;
    for zone in ["catalog", "library"] {
        let created = operator
            .zone_create(zone, &format!("create-{zone}"), "")
            .await
            .unwrap();
        assert_eq!(created.outcome, "CREATED");
    }
    let original = operator
        .zone_mount("catalog", "/archive", "library", "mount-archive", "")
        .await
        .unwrap();
    assert_eq!(original.outcome, "MOUNTED");
    let original_body: Vec<_> = (0..72_037).map(|i| (i % 251) as u8).collect();
    let path = "/catalog/archive/ledger";
    let (founder, original_version) = if expose_catalog {
        let root_mount = operator
            .zone_mount("root", "/catalog", "catalog", "expose-catalog", "")
            .await
            .unwrap();
        assert_eq!(root_mount.outcome, "MOUNTED");
        drop(founder);
        let founder = a.start(&released, "discovery", BUDGET).await;
        let mut files = a.files(BUDGET).await;
        files.write_file(path, &original_body, "").await.unwrap();
        let version = file_version(&mut files, path).await;
        assert!(files.read_file(path, "").await.unwrap() == original_body);
        (founder, Some(version))
    } else {
        (founder, None)
    };
    if expose_catalog {
        fs::remove_file(b.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&b.identity, "catalog");
    }
    let peer = b.discover(&released, &a, BUDGET).await;
    let mut peer_operator = b.operator(BUDGET).await;
    if expose_catalog {
        let history = peer_operator
            .get_zone_operation("mount-archive", "")
            .await
            .expect("the joiner must see the released founder's journal before recovery");
        assert_eq!(history.receipt.unwrap(), original);
    }
    let joined = peer_operator
        .zone_join("library", true, "join-library", "")
        .await
        .unwrap();
    assert_eq!(joined.outcome, "JOINED");
    b.join(&a.endpoint(), "library", false, BUDGET).await;
    let mut applied = RaftApiClient::connect(
        &b.endpoint(),
        ClientConfig {
            tls: SharedTlsConfig::new(Some(b.tls.clone())),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .with_zone_id("library".into());
    tokio::time::timeout(BUDGET, async {
        loop {
            let info = applied.get_cluster_info().await.unwrap();
            assert_eq!(info.node_id, b.id);
            if info
                .config
                .unwrap()
                .voters
                .iter()
                .any(|member| member.id == b.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the second member applied its promotion before its backup cut");
    if !expose_catalog {
        assert!(!b.data.join("catalog").exists());
    }
    drop((peer_operator, operator));
    peer.stop().await;
    founder.stop().await;

    let parent = image(&a.data, "catalog");
    let target = image(&b.data, "library");
    let manifest = home.path().join("mount.json");
    fs::write(
        &manifest,
        serde_json::to_vec(&json!({"parent":parent,"target":target,"paths":["/archive"]})).unwrap(),
    )
    .unwrap();
    let parent_custody = stage(&a, "catalog", &manifest, home.path());
    let target_custody = stage(&b, "library", &manifest, home.path());
    let id = Uuid::now_v7();
    let recover = |id| run(&a, "recover-mounts", &manifest, &parent_custody, id);
    let before = recover(id);
    assert!(
        !before.status.success()
            && String::from_utf8_lossy(&before.stderr).contains("matching committed enrollment")
    );
    assert_eq!(image(&parent_custody, "catalog"), parent);

    let mut founder = a.spawn(common::bin(), ("NEXUS_CLUSTER_INIT", "discovery"));
    founder
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    let enroll = |id| run(&b, "enroll-mount-target", &manifest, &target_custody, id);
    let first = json_output(enroll(id));
    assert_eq!(first["zone"], "library");
    assert_eq!(first["target_id"], id.to_string());
    assert_eq!(
        first["backup_commitment"],
        hex::encode(super::backup(&target).commitment("library"))
    );
    assert_eq!(json_output(enroll(id)), first);
    let other = enroll(uuid::Uuid::now_v7());
    assert!(!other.status.success() && other.stdout.is_empty());
    assert_eq!(image(&target_custody, "library"), target);
    if !expose_catalog {
        assert!(!b.data.join("catalog").exists());
    }

    let endpoint = a.endpoint();
    let mut peer = b.spawn(
        common::bin(),
        ("NEXUS_PEERS", endpoint.strip_prefix("https://").unwrap()),
    );
    peer.wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    if expose_catalog {
        let observed =
            json_output(a.inspect_zone(common::bin(), "mount-target", "library", Some(id)));
        assert_eq!(observed["target_id"], id.to_string());
        let mut files = a.files(BUDGET).await;
        // The target enrollment proves this volume. The catalog row still
        // has no grant for it, even on a node serving both original groups.
        let reason = "target 'library' cannot confirm the published mount 'catalog:/archive'";
        let stat = files.stat(path, "").await.unwrap_err();
        assert_eq!(stat.code(), tonic::Code::Unavailable, "{stat}");
        assert!(stat.message().contains(reason), "{stat}");
        let read = files.read_file(path, "").await.unwrap_err();
        assert!(read.contains(reason), "{read}");
    }
    founder.stop().await;
    let wrong = recover(Uuid::now_v7());
    assert!(
        !wrong.status.success()
            && String::from_utf8_lossy(&wrong.stderr).contains("matching committed enrollment")
    );
    let grant = json_output(run(&a, "recover-mounts", &manifest, &parent_custody, None));
    assert!(grant["grants"]["/archive"].as_u64().unwrap() > 0);
    // A known enrollment cannot authorize a mismatched target image supplied on this node.
    let wrong_cut = parent_custody.join("library");
    common::copy_stopped_data(&parent_custody.join("catalog"), &wrong_cut);
    let refused = recover(id);
    assert!(
        !refused.status.success()
            && String::from_utf8_lossy(&refused.stderr).contains("differs from its backup SHA-256")
    );
    fs::rename(wrong_cut, home.path().join("unrelated-cut")).unwrap();
    assert_eq!(json_output(recover(id)), grant);
    assert_eq!(image(&parent_custody, "catalog"), parent);
    assert!(!parent_custody.join("library").exists());
    assert!(!target_custody.join("catalog").exists());

    let Some(original_version) = original_version else {
        return;
    };
    let founder = a.start(common::bin(), "discovery", BUDGET).await;
    let mut files = a.files(BUDGET).await;
    assert_eq!(file_version(&mut files, path).await, original_version);
    assert!(files.read_file(path, "").await.unwrap() == original_body);
    let mut operator = a.operator(BUDGET).await;
    let alias = operator
        .zone_mount("catalog", "/second", "library", "mount-second", "")
        .await
        .unwrap();
    assert_eq!(alias.outcome, "MOUNTED");
    let second = "/catalog/second/ledger";
    assert_eq!(file_version(&mut files, second).await, original_version);
    assert!(files.read_file(second, "").await.unwrap() == original_body);
    let next = b"updated through the new alias";
    files.write_file(second, next, "").await.unwrap();
    assert_eq!(files.read_file(path, "").await.unwrap(), next);
    let updated_version = file_version(&mut files, path).await;
    assert_ne!(updated_version, original_version);
    assert_eq!(file_version(&mut files, second).await, updated_version);
    let removed = operator
        .zone_unmount("catalog", "/second", "unmount-second", "")
        .await
        .unwrap();
    assert_eq!(removed.outcome, "UNMOUNTED");
    drop((operator, files, founder));
    let _founder = a.start(common::bin(), "discovery", BUDGET).await;
    let mut files = a.files(BUDGET).await;
    assert_eq!(files.read_file(path, "").await.unwrap(), next);
    assert_eq!(file_version(&mut files, path).await, updated_version);
    let absent = files.stat(second, "").await.unwrap();
    assert!(!absent.found && !absent.is_error, "{absent:?}");
    let mut replay = a
        .operator(BUDGET)
        .await
        .zone_mount("catalog", "/archive", "library", "mount-archive", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, original);
}

pub(super) async fn file_version(files: &mut common::Vfs, path: &str) -> (String, u64, u32, i64) {
    let stat = files.stat(path, "").await.unwrap();
    assert!(stat.found && !stat.is_error, "stat {path}: {stat:?}");
    assert_eq!(stat.zone_id, "library");
    assert!(!stat.content_id.is_empty());
    (stat.content_id, stat.gen, stat.version, stat.size)
}

pub(super) fn stage(member: &Member, zone: &str, manifest: &Path, root: &Path) -> PathBuf {
    let custody = root.join(format!("custody-{zone}"));
    fs::create_dir(&custody).unwrap();
    let original = member.data.join(zone);
    fs::rename(&original, custody.join(zone)).unwrap();
    let prepared = root.join(format!("prepared-{zone}"));
    let staged = json_output(
        common::nexusd()
            .arg("stage-mount-backup")
            .arg(manifest)
            .arg("--backup-dir")
            .arg(&custody)
            .arg("--zone")
            .arg(zone)
            .arg("--output")
            .arg(&prepared)
            .output()
            .unwrap(),
    );
    assert_eq!(staged["zones"], json!([zone]));
    fs::rename(prepared.join(zone), original).unwrap();
    custody
}

pub(super) fn run(
    member: &Member,
    command: &str,
    manifest: &Path,
    custody: &Path,
    id: impl Into<Option<Uuid>>,
) -> Output {
    recovery_command(member, command, manifest, custody, id)
        .output()
        .unwrap()
}

pub(super) fn recovery_command(
    member: &Member,
    command: &str,
    manifest: &Path,
    custody: &Path,
    id: impl Into<Option<Uuid>>,
) -> Command {
    let endpoint = member.endpoint();
    let address = endpoint.strip_prefix("https://").unwrap();
    let mut cli = common::nexusd();
    cli.arg("--data-dir")
        .arg(&member.data)
        .arg("--identity-dir")
        .arg(&member.identity)
        .args(["--bind-addr", address, "--advertise-addr", address, command])
        .arg(manifest)
        .arg("--backup-dir")
        .arg(custody);
    if let Some(id) = id.into() {
        cli.arg("--target-id").arg(id.to_string());
    }
    cli
}
