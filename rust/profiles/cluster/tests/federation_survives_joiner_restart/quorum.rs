use crate::{common, raft_member::Member, BUDGET};
use nexus_raft::transport::{generate_zone_ca, ClientConfig, RaftApiClient};
use std::time::Duration;

mod cold_voters;

const ZONE: &str = "library";
const ALIAS: &str = "/reports";

fn join(learner: &Member, voter: &Member) -> common::Daemon {
    let address = format!("127.0.0.1:{}", learner.port());
    let leader = format!("127.0.0.1:{}", voter.port());
    common::Daemon::spawn_binary(
        common::bin(),
        &[
            "--data-dir",
            learner.data.to_str().unwrap(),
            "--bind-addr",
            &address,
            "join",
            &leader,
            ZONE,
            ALIAS,
            "--as",
            "learner",
        ],
        &[
            ("NEXUS_ADVERTISE_ADDR", &address),
            ("NEXUS_IDENTITY_DIR", learner.identity.to_str().unwrap()),
            (common::STORAGE_UPGRADE, "true"),
            ("RUST_LOG", common::LOG_FILTER),
        ],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_learner_finishes_its_original_mount_when_the_target_quorum_returns() {
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let bin = common::bin();
    let data = root.path().join("founder");
    let initialized = std::process::Command::new(bin)
        .arg("--node-home")
        .arg(&data)
        .arg("--identity-dir")
        .arg(root.path().join("init-identity"))
        .args(["init-file-zone", "sharedzone"])
        .output()
        .unwrap();
    assert!(initialized.status.success(), "{initialized:?}");
    let id = nexus_raft::node_storage::read_node_id(&data)
        .unwrap()
        .unwrap();
    // A file zone prepares each member's store for its readers, in a format
    // the previous release cannot open.
    let mut voter = Member::with_data(root.path(), data, id, &ca, &key);
    voter.allow_storage_upgrade();
    let mut learner = Member::new(root.path(), 52, &ca, &key);
    learner.allow_storage_upgrade();
    std::fs::remove_file(learner.data.join("tls/ca-key.pem")).unwrap();
    let leader = voter.start(bin, "sharedzone", BUDGET).await;
    let mut api = voter.operator(BUDGET).await;
    api.zone_create("unrelated", "create-unrelated", "")
        .await
        .unwrap();
    api.zone_create(ZONE, "create-library", "").await.unwrap();
    let made = api
        .zone_mount("root", "/catalog", ZONE, "publish-library", "")
        .await
        .unwrap();
    assert_eq!(made.mount.unwrap().i_links_count, 1);
    let services = learner.discover(bin, &voter, BUDGET).await;
    let payload = b"read after original target quorum returns";
    voter
        .files(BUDGET)
        .await
        .write_file("/catalog/ledger", payload, "")
        .await
        .unwrap();
    drop((services, api, leader));

    let mut setup = join(&learner, &voter);
    setup
        .wait_for_log("waiting for quorum to confirm joined mount", BUDGET)
        .await
        .unwrap();
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(learner.tls.clone())),
        ..Default::default()
    };
    let mut parent = RaftApiClient::connect(&learner.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id("root".into());
    let before = parent.get_metadata(ALIAS, "root", true).await.unwrap();
    assert!(before.success, "{before:?}");
    use nexus_raft::transport::proto::nexus::raft::raft_query_response::Result as QueryValue;
    let Some(QueryValue::GetMetadataResult(row)) = before.result.unwrap().result else {
        panic!("missing slot query");
    };
    assert!(
        row.metadata.is_none(),
        "published a mount without its target quorum"
    );
    assert!(setup.wait_exit(Duration::from_millis(150)).await.is_none());

    let _leader = voter.start(bin, "sharedzone", BUDGET).await;
    let output = setup
        .wait_exit(BUDGET)
        .await
        .expect("original join command finishes");
    assert!(
        output.contains("Joined remote zone 'library' as learner"),
        "{output}"
    );
    let mut restored = voter.operator(BUDGET).await;
    use kernel::kernel::vfs_proto::zone_status_response::Presence;
    assert_eq!(
        restored.zone_status(ZONE, "").await.unwrap().presence,
        Presence::Resident as i32
    );
    assert_eq!(
        restored
            .zone_status("unrelated", "")
            .await
            .unwrap()
            .presence,
        Presence::HostedNotResident as i32
    );
    let mut repeat = join(&learner, &voter);
    let output = repeat
        .wait_exit(BUDGET)
        .await
        .expect("repeat join finishes");
    assert!(
        output.contains("Joined remote zone 'library' as learner"),
        "{output}"
    );
    let _services = learner.discover(bin, &voter, BUDGET).await;
    let mut files = learner.files(BUDGET).await;
    assert_eq!(
        files.stat("/reports/ledger", "").await.unwrap().zone_id,
        ZONE
    );
    assert_eq!(
        files.read_file("/reports/ledger", "").await.unwrap(),
        payload
    );
    let unmount = learner
        .operator(BUDGET)
        .await
        .zone_unmount("root", ALIAS, "withdraw-reports", "")
        .await
        .unwrap();
    // The original /catalog on each member retains its own grant.
    assert_eq!(unmount.mount.unwrap().i_links_count, 2);
}
