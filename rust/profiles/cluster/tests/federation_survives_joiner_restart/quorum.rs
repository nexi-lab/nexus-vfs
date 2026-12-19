use crate::{common, raft_member::Member, BUDGET};
use nexus_raft::transport::{generate_zone_ca, RaftApiClient};
use std::time::Duration;

const ZONE: &str = "library";
const ALIAS: &str = "/reports";
/// What a member logs when a joined mount's zones gave it no leader.
const WAITS: &str = "joined mount waits for its zones to answer under a leader";

fn join(learner: &Member, voter: &Member) -> common::Daemon {
    join_with(learner, voter, &[(common::STORAGE_UPGRADE, "true")])
}

fn join_with(learner: &Member, voter: &Member, permission: &[(&str, &str)]) -> common::Daemon {
    join_at(learner, voter, ALIAS, permission)
}

fn join_at(
    learner: &Member,
    voter: &Member,
    alias: &str,
    permission: &[(&str, &str)],
) -> common::Daemon {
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
            alias,
            "--as",
            "learner",
        ],
        &[
            &[
                ("NEXUS_ADVERTISE_ADDR", address.as_str()),
                ("NEXUS_IDENTITY_DIR", learner.identity.to_str().unwrap()),
                ("RUST_LOG", common::LOG_FILTER),
            ][..],
            permission,
        ]
        .concat(),
    )
}

/// The member's own view of a zone it hosts.
async fn view(member: &Member, zone: &str) -> RaftApiClient {
    RaftApiClient::connect(&member.endpoint(), member.client_config())
        .await
        .unwrap()
        .with_zone_id(zone.into())
}

/// Whether the member's own root holds anything at the alias while the
/// command waits.
async fn alias_is_empty(learner: &Member) -> bool {
    use nexus_raft::transport::proto::nexus::raft::raft_query_response::Result as QueryValue;
    let mut parent = view(learner, "root").await;
    let slot = parent.get_metadata(ALIAS, "root", true).await.unwrap();
    assert!(slot.success, "{slot:?}");
    let Some(QueryValue::GetMetadataResult(row)) = slot.result.unwrap().result else {
        panic!("missing slot query");
    };
    row.metadata.is_none()
}

/// In the released format a mount is a row in the parent and a link counted
/// in the target. A join command that meets a target without a leader writes
/// no row, waits for the leader, and counts its link once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_member_counts_its_link_once_when_the_target_leader_returns() {
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let bin = common::bin();
    let voter = Member::new(root.path(), 51, &ca, &key);
    let learner = Member::new(root.path(), 52, &ca, &key);
    std::fs::remove_file(learner.data.join("tls/ca-key.pem")).unwrap();
    let leader = voter.start(bin, "sharedzone", BUDGET).await;
    let mut api = voter.operator(BUDGET).await;
    api.zone_create(ZONE, "create-library", "").await.unwrap();
    let made = api
        .zone_mount("root", "/catalog", ZONE, "publish-library", "")
        .await
        .unwrap();
    assert_eq!(made.mount.unwrap().i_links_count, 1);
    let services = learner.discover(bin, &voter, BUDGET).await;
    let payload = b"read after the target leader returns";
    voter
        .files(BUDGET)
        .await
        .write_file("/catalog/ledger", payload, "")
        .await
        .unwrap();
    drop((services, api, leader));

    let mut setup = join_with(&learner, &voter, &[]);
    setup.wait_for_log(WAITS, BUDGET).await.unwrap();
    assert!(
        alias_is_empty(&learner).await,
        "wrote a mount row while its target had no leader to count the link"
    );
    assert!(setup.wait_exit(Duration::from_millis(150)).await.is_none());

    let _leader = voter.start(bin, "sharedzone", BUDGET).await;
    // The operator-created group opens on demand after the voter restarts.
    assert_eq!(
        voter
            .files(BUDGET)
            .await
            .read_file("/catalog/ledger", "")
            .await
            .unwrap(),
        payload
    );
    let output = setup
        .wait_exit(BUDGET)
        .await
        .expect("the join command finishes");
    assert!(
        output.contains("Joined remote zone 'library' as learner"),
        "{output}"
    );
    let _services = learner.discover(bin, &voter, BUDGET).await;
    let unmount = learner
        .operator(BUDGET)
        .await
        .zone_unmount("root", ALIAS, "withdraw-reports", "")
        .await
        .unwrap();
    // /catalog on each member keeps its link.
    assert_eq!(unmount.mount.unwrap().i_links_count, 2);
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
    setup.wait_for_log(WAITS, BUDGET).await.unwrap();
    assert!(
        alias_is_empty(&learner).await,
        "published a mount without its target quorum"
    );
    assert!(setup.wait_exit(Duration::from_millis(150)).await.is_none());

    let _leader = voter.start(bin, "sharedzone", BUDGET).await;
    // The operator-created group opens on demand after the voter restarts.
    let mut origin = voter.files(BUDGET).await;
    assert_eq!(
        origin.read_file("/catalog/ledger", "").await.unwrap(),
        payload
    );
    let output = setup
        .wait_exit(BUDGET)
        .await
        .expect("original join command finishes");
    assert!(
        output.contains("Joined remote zone 'library' as learner"),
        "{output}"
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

/// Ask the zone's leader to hand its term to its other voter, and wait for
/// that voter to lead. `false` when the lead stayed where it was.
async fn hand_over(zone: &str, voters: [&Member; 2], views: &mut [RaftApiClient; 2]) -> bool {
    let leader = views[0].get_cluster_info().await.unwrap().leader_id;
    let Some(at) = voters.iter().position(|voter| voter.id == leader) else {
        tokio::time::sleep(Duration::from_millis(20)).await;
        return false;
    };
    let successor = 1 - at;
    voters[successor].ask_for_lead(zone, voters[at]).await;
    let elected = &mut views[successor];
    tokio::time::timeout(Duration::from_secs(2), async {
        while !elected.get_cluster_info().await.unwrap().is_leader {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

/// The target's two voters hand the lead back and forth while a join command
/// mounts the zone, so its asks meet a leader change at whatever stage they
/// are in. Each command mounts its alias once the zone settles, and each
/// mount is counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_command_outlasts_leader_changes_in_its_target() {
    /// Three asks at the pace of the longest election wait.
    const HANDOVERS: Duration = Duration::from_secs(6);
    const COMMANDS: usize = 5;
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
    let mut first = Member::with_data(root.path(), data, id, &ca, &key);
    first.allow_storage_upgrade();
    let mut second = Member::new(root.path(), 52, &ca, &key);
    second.allow_storage_upgrade();
    let mut learner = Member::new(root.path(), 53, &ca, &key);
    learner.allow_storage_upgrade();
    for member in [&second, &learner] {
        std::fs::remove_file(member.data.join("tls/ca-key.pem")).unwrap();
    }
    let _first = first.start(bin, "sharedzone", BUDGET).await;
    let mut api = first.operator(BUDGET).await;
    api.zone_create(ZONE, "create-library", "").await.unwrap();
    api.zone_mount("root", "/catalog", ZONE, "publish-library", "")
        .await
        .unwrap();
    let _second = second.discover(bin, &first, BUDGET).await;
    second.join(&first.endpoint(), ZONE, false, BUDGET).await;
    let services = learner.discover(bin, &first, BUDGET).await;
    let payload = b"read after the leader changes";
    first
        .files(BUDGET)
        .await
        .write_file("/catalog/ledger", payload, "")
        .await
        .unwrap();
    drop(services);

    let voters = [&first, &second];
    let mut views = [view(&first, ZONE).await, view(&second, ZONE).await];
    for command in 0..COMMANDS {
        let alias = format!("/reports-{command}");
        let started = std::time::Instant::now();
        let exited = std::cell::Cell::new(false);
        let mut setup = join_at(
            &learner,
            &first,
            &alias,
            &[(common::STORAGE_UPGRADE, "true")],
        );
        let exit = async {
            let output = setup.wait_exit(BUDGET).await;
            exited.set(true);
            output
        };
        let hand_overs = async {
            let mut made = 0;
            while !exited.get() && started.elapsed() < HANDOVERS {
                made += usize::from(hand_over(ZONE, voters, &mut views).await);
            }
            made
        };
        let (output, made) = tokio::join!(exit, hand_overs);
        let output = output.expect("the join command finishes");
        let waits: Vec<_> = output.lines().filter(|line| line.contains(WAITS)).collect();
        eprintln!(
            "command {command}: {made} hand-overs in {:?}\n{}",
            started.elapsed(),
            waits.join("\n")
        );
        assert!(made > 0, "command {command} met no leader change: {output}");
        assert!(
            output.contains("Joined remote zone 'library' as learner"),
            "command {command} after {made} hand-overs: {output}"
        );
    }

    let _services = learner.discover(bin, &first, BUDGET).await;
    let mut files = learner.files(BUDGET).await;
    let mut operator = learner.operator(BUDGET).await;
    let mut links = Vec::new();
    for command in 0..COMMANDS {
        let alias = format!("/reports-{command}");
        assert_eq!(
            files
                .read_file(&format!("{alias}/ledger"), "")
                .await
                .unwrap(),
            payload
        );
        let unmount = operator
            .zone_unmount("root", &alias, &format!("withdraw-{command}"), "")
            .await
            .unwrap();
        links.push(unmount.mount.unwrap().i_links_count);
    }
    // Each alias held one link, and /catalog on each of the three members
    // keeps its own.
    assert_eq!(links, [7, 6, 5, 4, 3]);
}
