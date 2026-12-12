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
    let peer = b.discover(&released, &a, BUDGET).await;
    let mut peer_operator = b.operator(BUDGET).await;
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
    assert!(!b.data.join("catalog").exists());
    drop((peer_operator, operator, peer, founder));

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
    assert!(!b.data.join("catalog").exists());

    let endpoint = a.endpoint();
    let mut peer = b.spawn(
        common::bin(),
        ("NEXUS_PEERS", endpoint.strip_prefix("https://").unwrap()),
    );
    peer.wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    drop(founder);
    let wrong = recover(Uuid::now_v7());
    assert!(
        !wrong.status.success()
            && String::from_utf8_lossy(&wrong.stderr).contains("matching committed enrollment")
    );
    let grant = json_output(recover(id));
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
}

fn stage(member: &Member, zone: &str, manifest: &Path, root: &Path) -> PathBuf {
    let custody = root.join(format!("custody-{zone}"));
    fs::create_dir(&custody).unwrap();
    let original = member.data.join(zone);
    fs::rename(&original, custody.join(zone)).unwrap();
    let prepared = root.join(format!("prepared-{zone}"));
    let staged = json_output(
        Command::new(common::bin())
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

fn run(member: &Member, command: &str, manifest: &Path, custody: &Path, id: Uuid) -> Output {
    let endpoint = member.endpoint();
    let address = endpoint.strip_prefix("https://").unwrap();
    Command::new(common::bin())
        .arg("--data-dir")
        .arg(&member.data)
        .arg("--identity-dir")
        .arg(&member.identity)
        .args(["--bind-addr", address, "--advertise-addr", address, command])
        .arg(manifest)
        .arg("--backup-dir")
        .arg(custody)
        .arg("--target-id")
        .arg(id.to_string())
        .output()
        .unwrap()
}
