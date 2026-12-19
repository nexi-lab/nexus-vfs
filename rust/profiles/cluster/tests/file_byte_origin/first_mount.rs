use crate::{common, raft_member::Member};
use nexus_raft::transport::generate_zone_ca;
use std::{path::Path, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_managed_zone_serves_its_first_public_mount_to_a_joiner() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("founder");
    let init = common::nexusd()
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
    std::fs::remove_file(joiner.data.join("tls/ca-key.pem")).unwrap();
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
    assert_eq!(mount.mount.as_ref().unwrap().i_links_count, 1);

    let mut local = founder.files(BUDGET).await;
    let body = b"read through the public mount";
    let path = "/agents/archive/ledger";
    local.write_file(path, body, "").await.unwrap();
    assert_eq!(local.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(local.read_file(path, "").await.unwrap(), body);

    common::declare_voter(&joiner.identity, "sharedzone");
    let _joiner = joiner.discover(bin, &founder, BUDGET).await;
    let mut peer = joiner.operator(BUDGET).await;
    let recorded = peer.get_zone_operation("mount-library", "").await.unwrap();
    assert_eq!(recorded.receipt.unwrap(), mount);
    let joined = peer
        .zone_join("library", true, "join-library", "")
        .await
        .unwrap();
    assert_eq!(joined.outcome, "JOINED");
    let mut remote = joiner.files(BUDGET).await;
    assert_eq!(remote.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(remote.read_file(path, "").await.unwrap(), body);
}

pub(crate) fn volume(id: &str) -> kernel::kernel::vfs_proto::zone_mount_request::Target {
    use kernel::kernel::vfs_proto::{zone_mount_request::Target, PhysicalMountTarget};
    Target::TargetVolume(PhysicalMountTarget {
        zone_id: "library".into(),
        target_id: id.into(),
    })
}

#[path = "published_mount.rs"]
mod published_mount;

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
    crate::raft_member::provision_agent_auth([&first, &other]);
    drop(first.start(bin, "sharedzone", BUDGET).await);
    let agent = first.mint_agent("archive-reader");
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
    let mut files = first.connect_agent(&agent, BUDGET).await;
    files
        .write_file(path, b"selected library", "")
        .await
        .unwrap();
    let mut other_files = other.connect_agent(&agent, BUDGET).await;
    assert_eq!(
        other_files.read_file(path, "").await.unwrap(),
        b"selected library"
    );
    let mut node = other.files(BUDGET).await;
    let error = node.read_file(path, "").await.unwrap_err();
    assert!(
        error.contains("original agent identity unavailable"),
        "{error}"
    );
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
    let mut files = first.connect_agent(&agent, BUDGET).await;
    assert_eq!(files.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(
        files.read_file(path, "").await.unwrap(),
        b"selected library"
    );
}

#[path = "first_parent.rs"]
mod first_parent;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn old_daemon_cannot_downgrade_a_qualified_mount_to_a_name() {
    const BUDGET: Duration = Duration::from_secs(60);
    let prior = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let member = Member::new(temp.path(), 81, &ca, &key);
    let _daemon = member.start(&prior, "discovery", BUDGET).await;
    let establish = first_parent::request_parent(&member, &member, "discovery")
        .await
        .unwrap_err();
    assert_eq!(establish.code(), tonic::Code::Unimplemented);
    let mut old_parent = crate::elected_zone(&member.data, member.port(), "discovery").await;
    let error = old_parent
        .published_mount(uuid::Uuid::new_v4(), "/catalog", 1, uuid::Uuid::new_v4())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Unknown query"), "{error}");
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

/// The readers a member records its own store of `library` as prepared for.
/// A learner lays its replica down when the leader first reaches it, which
/// its admission does not wait for; this read does.
async fn prepared_readers(member: &Member, budget: Duration) -> Vec<i32> {
    use nexus_raft::transport::{ClientConfig, RaftApiClient, TransportError};
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(member.tls.clone())),
        ..Default::default()
    };
    let mut replica = RaftApiClient::connect(&member.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id("library".into());
    tokio::time::timeout(budget, async {
        loop {
            match replica.get_cluster_info().await {
                Ok(info) => return info.storage_readers.unwrap().prepared,
                Err(TransportError::Status(absent)) if absent.code() == tonic::Code::NotFound => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .expect("the member holds its replica")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn first_grant_waits_for_the_released_target_learner_before_publication() {
    use nexus_raft::transport::proto::raft_query_response::Result as QueryValue;
    const BUDGET: Duration = Duration::from_secs(60);
    const SLOT: &str = "/agents/qualified-library";
    const OP: &str = "publish-library";
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, rolling] = [41, 42].map(|id| Member::new(temp.path(), id, &ca, &key));
    let bin = common::bin();
    let _server = founder.start(bin, "sharedzone", BUDGET).await;
    let mut api = founder.operator(BUDGET).await;
    api.zone_create("library", "create-library", "")
        .await
        .unwrap();
    let mut target = crate::elected_zone(&founder.data, founder.port(), "library").await;
    let old = rolling.start(&previous, "discovery", BUDGET).await;
    rolling
        .join(&founder.endpoint(), "library", true, BUDGET)
        .await;
    let config = target.get_cluster_info().await.unwrap().config.unwrap();
    assert!(config.learners.iter().any(|member| member.id == rolling.id));
    assert!(api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .is_err());
    assert!(target.get_mount_target().await.unwrap().is_none());
    let mut parent = crate::elected_zone(&founder.data, founder.port(), "sharedzone").await;
    let row = parent.get_metadata(SLOT, "sharedzone", true).await.unwrap();
    assert!(matches!(row.result.and_then(|r| r.result),
        Some(QueryValue::GetMetadataResult(row)) if row.metadata.is_none()));
    let record = api.get_zone_operation(OP, "").await.unwrap();
    assert_eq!(record.status, "PENDING");
    assert!(record.receipt.is_none());

    drop(old);
    let _upgraded = rolling.start(bin, "discovery", BUDGET).await;
    let mounted = api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .unwrap();
    assert_eq!(mounted.outcome, "MOUNTED");
    assert_eq!(mounted.mount.as_ref().unwrap().i_links_count, 1);
    assert!(target.get_mount_target().await.unwrap().is_some());
    let replay = api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount, mounted.mount);
}

/// The same wait for a member of this release whose operator has not allowed
/// the storage upgrade. It is asked before any store of the target changes,
/// so the grant is not published and that member's store stays in the
/// released format. Once it is started with the option, the same request
/// completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_grant_waits_for_a_target_learner_that_may_not_upgrade() {
    use nexus_raft::transport::proto::raft_query_response::Result as QueryValue;
    const BUDGET: Duration = Duration::from_secs(60);
    const SLOT: &str = "/agents/qualified-library";
    const OP: &str = "publish-library";
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, mut keeping] = [41, 42].map(|id| Member::new(temp.path(), id, &ca, &key));
    let bin = common::bin();
    let _server = founder.start(bin, "sharedzone", BUDGET).await;
    let mut api = founder.operator(BUDGET).await;
    api.zone_create("library", "create-library", "")
        .await
        .unwrap();
    let mut target = crate::elected_zone(&founder.data, founder.port(), "library").await;
    keeping.env.push((common::STORAGE_UPGRADE, "false".into()));
    let kept = keeping.start(bin, "discovery", BUDGET).await;
    keeping
        .join(&founder.endpoint(), "library", true, BUDGET)
        .await;
    let refused = api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .unwrap_err();
    assert!(
        refused
            .message()
            .contains(&format!("member {} keeps its store", keeping.id)),
        "{refused}"
    );
    assert!(target.get_mount_target().await.unwrap().is_none());
    let mut parent = crate::elected_zone(&founder.data, founder.port(), "sharedzone").await;
    let row = parent.get_metadata(SLOT, "sharedzone", true).await.unwrap();
    assert!(matches!(row.result.and_then(|r| r.result),
        Some(QueryValue::GetMetadataResult(row)) if row.metadata.is_none()));
    let prepared = prepared_readers(&keeping, BUDGET).await;
    assert!(prepared.is_empty(), "{prepared:?}");

    drop(kept);
    keeping.env.pop();
    let _allowed = keeping.start(bin, "discovery", BUDGET).await;
    let mounted = api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .unwrap();
    assert_eq!(mounted.outcome, "MOUNTED");
    assert_eq!(mounted.mount.as_ref().unwrap().i_links_count, 1);
    assert!(target.get_mount_target().await.unwrap().is_some());
}

/// A first grant asks the target's members in order. A member of this release
/// that may upgrade prepares its store, and a later member on the previous
/// release then refuses the grant. The prepared store stays prepared. The
/// refusing member then runs this release without the option, so its own
/// store is still in the released format, and a deletion through it would use
/// the record of the previous release, which removes no prepared replica. The
/// request is refused before anything is recorded and the zone stays whole.
/// The grant completes once that member may upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn a_member_in_the_released_format_cannot_delete_a_zone_another_member_took_out_of_it() {
    use kernel::kernel::vfs_proto::zone_status_response::Presence;
    use nexus_raft::transport::proto::StorageReader;
    const BUDGET: Duration = Duration::from_secs(60);
    const SLOT: &str = "/agents/qualified-library";
    const OP: &str = "publish-library";
    const DELETE: &str = "delete-library";
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    // Members are asked in the order of their IDs, the leader's own store last.
    let [founder, prepared, mut rolling] =
        [41, 42, 43].map(|id| Member::new(temp.path(), id, &ca, &key));
    let bin = common::bin();
    let _server = founder.start(bin, "sharedzone", BUDGET).await;
    let mut api = founder.operator(BUDGET).await;
    api.zone_create("library", "create-library", "")
        .await
        .unwrap();
    let mut target = crate::elected_zone(&founder.data, founder.port(), "library").await;
    let _prepared = prepared.start(bin, "discovery", BUDGET).await;
    prepared
        .join(&founder.endpoint(), "library", true, BUDGET)
        .await;
    let old = rolling.start(&previous, "discovery", BUDGET).await;
    rolling
        .join(&founder.endpoint(), "library", true, BUDGET)
        .await;
    assert!(api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .is_err());
    assert!(target.get_mount_target().await.unwrap().is_none());
    let mount_reader = StorageReader::ManagedMountTargetV1 as i32;
    assert!(prepared_readers(&prepared, BUDGET)
        .await
        .contains(&mount_reader));

    drop(old);
    rolling.env.push((common::STORAGE_UPGRADE, "false".into()));
    let kept = rolling.start(bin, "discovery", BUDGET).await;
    assert!(prepared_readers(&rolling, BUDGET).await.is_empty());
    let mut member = rolling.operator(BUDGET).await;
    let refused = common::after_election(BUDGET, async || {
        member.zone_deprovision("library", DELETE, "").await
    })
    .await
    .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition, "{refused}");
    assert!(
        refused.message().contains("held by member(s) [")
            && refused.message().contains(&prepared.id.to_string()),
        "{refused}"
    );
    let unrecorded = member.get_zone_operation(DELETE, "").await.unwrap_err();
    assert_eq!(unrecorded.code(), tonic::Code::NotFound, "{unrecorded}");
    for operator in [&mut api, &mut member] {
        let status = operator.zone_status("library", "").await.unwrap();
        assert_eq!(status.presence, i32::from(Presence::Resident));
    }

    drop((member, kept));
    rolling.env.pop();
    let _allowed = rolling.start(bin, "discovery", BUDGET).await;
    let mounted = api
        .zone_mount("sharedzone", SLOT, "library", OP, "")
        .await
        .unwrap();
    assert_eq!(mounted.outcome, "MOUNTED");
    assert!(target.get_mount_target().await.unwrap().is_some());
}

#[path = "offline_mount_parent.rs"]
mod offline_mount_parent;
