use crate::{common, raft_member::Member};
use nexus_raft::transport::generate_zone_ca;
use std::{path::Path, process::Command, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_managed_zone_serves_its_first_public_mount_to_a_joiner() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("founder");
    let init = Command::new(common::bin())
        .arg("--node-home")
        .arg(&home)
        .arg("--identity-dir")
        .arg(temp.path().join("founder-identity"))
        .args(["init-file-zone", "sharedzone"])
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");
    let id = nexus_raft::node_storage::read_node_id(&home)
        .unwrap()
        .unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::with_data(temp.path(), home, id, &ca, &key);
    first_mount(temp.path(), founder, &ca, &key).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_authenticated_flat_zone_serves_its_first_public_mount_to_a_joiner() {
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(temp.path(), 41, &ca, &key);
    first_mount(temp.path(), founder, &ca, &key).await;
}

async fn first_mount(root: &Path, founder: Member, ca: &[u8], key: &[u8]) {
    const BUDGET: Duration = Duration::from_secs(60);
    let bin = common::bin();
    let joiner = Member::new(root, 42, ca, key);
    let _founder = founder.start(bin, "sharedzone", BUDGET).await;
    let mut operator = founder.operator(BUDGET).await;
    let created = operator
        .zone_create("library", "create-library", "")
        .await
        .unwrap();
    assert_eq!(created.outcome, "CREATED");
    let mount = operator
        .zone_mount(
            "sharedzone",
            "/agents/archive",
            "library",
            "mount-library",
            "",
        )
        .await
        .unwrap();
    assert_eq!(mount.outcome, "MOUNTED");
    assert_eq!(mount.mount.unwrap().i_links_count, 1);

    let mut local = founder.files(BUDGET).await;
    let body = b"read through the public mount";
    let path = "/agents/archive/ledger";
    local.write_file(path, body, "").await.unwrap();
    assert_eq!(local.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(local.read_file(path, "").await.unwrap(), body);

    common::declare_voter(&joiner.identity, "sharedzone");
    let _joiner = joiner.discover(bin, &founder, BUDGET).await;
    let joined = joiner
        .operator(BUDGET)
        .await
        .zone_join("library", true, "join-library", "")
        .await
        .unwrap();
    assert_eq!(joined.outcome, "JOINED");
    let mut remote = joiner.files(BUDGET).await;
    assert_eq!(remote.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(remote.read_file(path, "").await.unwrap(), body);
}
