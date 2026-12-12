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

fn volume(id: &str) -> kernel::kernel::vfs_proto::zone_mount_request::Target {
    use kernel::kernel::vfs_proto::{zone_mount_request::Target, PhysicalMountTarget};
    Target::TargetVolume(PhysicalMountTarget {
        zone_id: "library".into(),
        target_id: id.into(),
    })
}

#[path = "disjoint_mount.rs"]
mod disjoint_mount;

#[path = "qualified_parent.rs"]
mod qualified_parent;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_qualified_mount_rejects_an_independent_namesake_and_replays_after_restart() {
    const BUDGET: Duration = Duration::from_secs(60);
    const SLOT: &str = "/agents/archive";
    const OP: &str = "select-library";
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [first, other] = [41, 42].map(|id| Member::new(temp.path(), id, &ca, &key));
    let bin = common::bin();
    let daemon = first.start(bin, "sharedzone", BUDGET).await;
    // An enrolled member holds its own certificate and the public CA.
    std::fs::remove_file(other.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&other.identity, "sharedzone");
    let _other = other.discover(bin, &first, BUDGET).await;
    async fn create_library(member: &Member, bin: &str, operation: &str) -> uuid::Uuid {
        member
            .operator(BUDGET)
            .await
            .zone_create("library", operation, "")
            .await
            .unwrap();
        crate::elected_zone(&member.data, member.port(), "library").await;
        let query = member.inspect_zone(bin, "mount-target", "library", None);
        assert!(
            query.status.success(),
            "{}",
            String::from_utf8_lossy(&query.stderr)
        );
        let reply: serde_json::Value = serde_json::from_slice(&query.stdout).unwrap();
        assert_eq!(reply["zone"], "library");
        uuid::Uuid::parse_str(reply["target_id"].as_str().unwrap()).unwrap()
    }
    let original = create_library(&first, bin, "create-first-library").await;
    let shared_receipt = other
        .operator(BUDGET)
        .await
        .get_zone_operation("create-first-library", "")
        .await
        .unwrap();
    assert_eq!(shared_receipt.operation_id, "create-first-library");
    let namesake = create_library(&other, bin, "create-other-library").await;

    assert_ne!(original, namesake);
    let mismatch = first.inspect_zone(bin, "mount-target", "library", Some(namesake));
    assert!(!mismatch.status.success() && mismatch.stdout.is_empty());
    let mut api = first.operator(BUDGET).await;
    for invalid in ["", "library", &uuid::Uuid::nil().to_string()] {
        let error = api
            .zone_mount_target("sharedzone", SLOT, volume(invalid), OP, "")
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
    }
    let error = api
        .zone_mount_target("sharedzone", SLOT, volume(&namesake.to_string()), OP, "")
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
    assert_eq!(
        api.get_zone_operation(OP, "").await.unwrap_err().code(),
        tonic::Code::NotFound
    );
    let mounted = api
        .zone_mount_target("sharedzone", SLOT, volume(&original.to_string()), OP, "")
        .await
        .unwrap();
    assert_eq!(mounted.outcome, "MOUNTED");
    assert_eq!(mounted.mount.as_ref().unwrap().i_links_count, 1);
    let path = "/agents/archive/ledger";
    let mut files = first.files(BUDGET).await;
    files
        .write_file(path, b"selected library", "")
        .await
        .unwrap();
    drop((files, api, daemon));
    let _restarted = first.start(bin, "sharedzone", BUDGET).await;
    crate::elected_zone(&first.data, first.port(), "library").await;
    let found = first.inspect_zone(bin, "mount-target", "library", Some(original));
    assert!(
        found.status.success(),
        "{}",
        String::from_utf8_lossy(&found.stderr)
    );
    let mut api = first.operator(BUDGET).await;
    let replay = api
        .zone_mount_target("sharedzone", SLOT, volume(&original.to_string()), OP, "")
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount, mounted.mount);
    assert!(api
        .zone_mount_target("sharedzone", SLOT, volume(&namesake.to_string()), OP, "")
        .await
        .is_err());
    assert!(api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .is_err());
    let mut files = first.files(BUDGET).await;
    assert_eq!(files.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(
        files.read_file(path, "").await.unwrap(),
        b"selected library"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parent_learner_can_request_the_first_mount() {
    use nexus_raft::identity::{load, persist_zone_intent, IdentityZoneRole};
    const BUDGET: Duration = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [leader, learner] = [42, 41].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let binary = common::bin();
    let _leader = leader.start(binary, "sharedzone", BUDGET).await;
    std::fs::remove_file(learner.data.join("tls/ca-key.pem")).unwrap();
    let identity = load(&learner.identity).unwrap();
    persist_zone_intent(
        &learner.identity,
        &identity,
        "sharedzone",
        IdentityZoneRole::Learner,
    )
    .unwrap();
    let _learner = learner.discover(binary, &leader, BUDGET).await;

    let mut api = learner.operator(BUDGET).await;
    api.zone_create("library", "create-library", "")
        .await
        .unwrap();
    let mut data = crate::elected_zone(&learner.data, learner.port(), "library").await;
    let target = data.get_mount_target().await.unwrap().unwrap().to_string();
    let mut parent = crate::elected_zone(&leader.data, leader.port(), "sharedzone").await;
    let membership = parent.get_cluster_info().await.unwrap().config.unwrap();
    assert!(membership
        .learners
        .iter()
        .any(|member| member.id == learner.id));
    assert!(parent.get_mount_parent().await.unwrap().is_none());

    let grant = api
        .zone_mount_target(
            "sharedzone",
            "/agents/books",
            volume(&target),
            "first-grant",
            "",
        )
        .await
        .unwrap();
    assert_eq!(grant.outcome, "MOUNTED");
    assert_eq!(grant.mount.as_ref().unwrap().i_links_count, 1);
    assert!(parent.get_mount_parent().await.unwrap().is_some());
    let replay = api
        .zone_mount_target(
            "sharedzone",
            "/agents/books",
            volume(&target),
            "first-grant",
            "",
        )
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount, grant.mount);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn old_daemon_cannot_downgrade_a_qualified_mount_to_a_name() {
    const BUDGET: Duration = Duration::from_secs(60);
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let member = Member::new(temp.path(), 81, &ca, &key);
    let _daemon = member.start(&prior, "discovery", BUDGET).await;
    let mut api = member.operator(BUDGET).await;
    api.zone_create("library", "create-library", "")
        .await
        .unwrap();
    crate::elected_zone(&member.data, member.port(), "library").await;
    let observation = member.inspect_zone(common::bin(), "mount-target", "library", None);
    assert!(!observation.status.success() && observation.stdout.is_empty());
    let error = api
        .zone_mount_target(
            "root",
            "/catalog",
            volume(&uuid::Uuid::new_v4().to_string()),
            "mount-library",
            "",
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
    assert_eq!(
        api.get_zone_operation("mount-library", "")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::NotFound
    );
    use kernel::kernel::vfs_proto::{
        zone_mount_request, zone_unmount_request, PhysicalMountParent,
    };
    let parent = PhysicalMountParent {
        zone_id: "root".into(),
        parent_id: uuid::Uuid::new_v4().to_string(),
    };
    let inspection = member.inspect_zone(common::bin(), "mount-parent", "root", None);
    assert!(!inspection.status.success() && inspection.stdout.is_empty());
    let error = api
        .zone_mount_target(
            zone_mount_request::Parent::ParentNamespace(parent.clone()),
            "/catalog",
            zone_mount_request::Target::TargetZoneId("library".into()),
            "old-parent-mount",
            "",
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
    let named = api
        .zone_mount("root", "/catalog", "library", "mount-library", "")
        .await
        .unwrap();
    assert_eq!(named.outcome, "MOUNTED");
    let error = api
        .zone_unmount(
            zone_unmount_request::Parent::ParentNamespace(parent),
            "/catalog",
            "old-parent-unmount",
            "",
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
    for op in ["old-parent-mount", "old-parent-unmount"] {
        assert_eq!(
            api.get_zone_operation(op, "").await.unwrap_err().code(),
            tonic::Code::NotFound
        );
    }
    let release = api
        .zone_unmount("root", "/catalog", "release-named", "")
        .await
        .unwrap();
    assert_eq!(release.outcome, "UNMOUNTED");
}
