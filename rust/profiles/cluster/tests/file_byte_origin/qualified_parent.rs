//! Pin an operator mutation to its original parent across several ingress nodes.
use super::{common, generate_zone_ca, Member};
use kernel::kernel::vfs_proto::{zone_mount_request, zone_unmount_request, PhysicalMountParent};
use std::time::Duration;

const BUDGET: Duration = Duration::from_secs(60);
const ZONE: &str = "catalog";
const SLOT: &str = "/books";

fn namespace(id: &str) -> PhysicalMountParent {
    PhysicalMountParent {
        zone_id: ZONE.into(),
        parent_id: id.into(),
    }
}

fn target() -> zone_mount_request::Target {
    zone_mount_request::Target::TargetZoneId("library".into())
}

async fn prepare(member: &Member, label: &str) -> String {
    let mut api = member.operator(BUDGET).await;
    for zone in [ZONE, "library"] {
        let receipt = api
            .zone_create(zone, &format!("create-{label}-{zone}"), "")
            .await
            .unwrap();
        assert_eq!(receipt.outcome, "CREATED");
        crate::elected_zone(&member.data, member.port(), zone).await;
    }
    let query = member.inspect_zone(common::bin(), "mount-parent", ZONE, None);
    assert!(
        query.status.success(),
        "{}",
        String::from_utf8_lossy(&query.stderr)
    );
    let reply: serde_json::Value = serde_json::from_slice(&query.stdout).unwrap();
    let id = reply["parent_id"].as_str().unwrap();
    assert_ne!(uuid::Uuid::parse_str(id).unwrap(), uuid::Uuid::nil());
    id.to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mount_and_release_bind_the_original_parent_on_three_ingresses() {
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [41, 42, 43].map(|id| Member::new(temp.path(), id, &ca, &key));
    let bin = common::bin();
    let daemon = a.start(bin, "sharedzone", BUDGET).await;
    let original = prepare(&a, "first").await;
    let mut first = a.operator(BUDGET).await;
    first
        .zone_mount(
            "sharedzone",
            "/agents/catalog",
            ZONE,
            "expose-first-catalog",
            "",
        )
        .await
        .unwrap();
    for other in [&b, &c] {
        std::fs::remove_file(other.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&other.identity, "sharedzone");
    }
    let _b = b.discover(bin, &a, BUDGET).await;
    let _c = c.discover(bin, &a, BUDGET).await;
    let namesake = prepare(&b, "second").await;
    assert_ne!(original, namesake);
    let mut second = b.operator(BUDGET).await;
    let mut third = c.operator(BUDGET).await;
    let missed = third.zone_status(ZONE, "").await.unwrap();
    assert_eq!(
        missed.presence,
        kernel::kernel::vfs_proto::zone_status_response::Presence::LocalNotFound as i32
    );
    let mount = |id: &str| zone_mount_request::Parent::ParentNamespace(namespace(id));
    let release = |id: &str| zone_unmount_request::Parent::ParentNamespace(namespace(id));
    // A second physical catalog can own an identically named mount at the same path.
    let second_receipt = second
        .zone_mount(ZONE, SLOT, "library", "other-slot", "")
        .await
        .unwrap();
    assert_eq!(second_receipt.outcome, "MOUNTED");
    for invalid in ["", "invalid", &uuid::Uuid::nil().to_string()] {
        let error = second
            .zone_unmount(release(invalid), SLOT, "release-original", "")
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }
    let err = second
        .zone_unmount(release(&original), SLOT, "release-original", "")
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    let err = second
        .zone_mount_target(mount(&original), SLOT, target(), "mount-original", "")
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    for op in ["release-original", "mount-original"] {
        assert_eq!(
            third.get_zone_operation(op, "").await.unwrap_err().code(),
            tonic::Code::NotFound
        );
    }

    let target_id = crate::elected_zone(&a.data, a.port(), "library")
        .await
        .mount_identity(nexus_raft::transport::MountAuthority::Target, None)
        .await
        .unwrap()
        .unwrap()
        .to_string();
    let checked_target = || super::volume(&target_id);
    let receipt = first
        .zone_mount_target(
            mount(&original),
            SLOT,
            checked_target(),
            "mount-original",
            "",
        )
        .await
        .unwrap();
    assert_eq!(receipt.outcome, "MOUNTED");
    assert_eq!(receipt.mount.as_ref().unwrap().i_links_count, 1);
    let mut fs = a.files(BUDGET).await;
    let file = "/agents/catalog/books/ledger";
    fs.write_file(file, b"original namespace", "")
        .await
        .unwrap();
    assert_eq!(fs.stat(file, "").await.unwrap().zone_id, "library");
    assert_eq!(fs.read_file(file, "").await.unwrap(), b"original namespace");
    for remote in [&mut second, &mut third] {
        let replay = remote
            .zone_mount_target(
                mount(&original),
                SLOT,
                checked_target(),
                "mount-original",
                "",
            )
            .await
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.mount, receipt.mount);
    }
    assert!(third
        .zone_mount_target(
            mount(&namesake),
            SLOT,
            checked_target(),
            "mount-original",
            ""
        )
        .await
        .is_err());
    assert!(third
        .zone_mount_target(mount(&original), SLOT, target(), "mount-original", "")
        .await
        .is_err());
    drop((first, fs, daemon));
    let _a = a.start(bin, "sharedzone", BUDGET).await;
    crate::elected_zone(&a.data, a.port(), ZONE).await;
    let checked = a.inspect_zone(
        bin,
        "mount-parent",
        ZONE,
        Some(uuid::Uuid::parse_str(&original).unwrap()),
    );
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let mut reopened = a.files(BUDGET).await;
    assert_eq!(reopened.stat(file, "").await.unwrap().zone_id, "library");
    assert_eq!(
        reopened.read_file(file, "").await.unwrap(),
        b"original namespace"
    );
    let released = a
        .operator(BUDGET)
        .await
        .zone_unmount(release(&original), SLOT, "release-original", "")
        .await
        .unwrap();
    assert_eq!(released.outcome, "UNMOUNTED");
    assert_eq!(released.mount.as_ref().unwrap().i_links_count, 0);
    let replay = third
        .zone_unmount(release(&original), SLOT, "release-original", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount, released.mount);
    assert!(third
        .zone_unmount(release(&namesake), SLOT, "release-original", "")
        .await
        .is_err());
    let other_release = second
        .zone_unmount(release(&namesake), SLOT, "release-other", "")
        .await
        .unwrap();
    assert_eq!(
        other_release.outcome, "UNMOUNTED",
        "the namesake kept its own mount"
    );
    let after = third.zone_status(ZONE, "").await.unwrap();
    assert_eq!(after.presence, missed.presence);
}
