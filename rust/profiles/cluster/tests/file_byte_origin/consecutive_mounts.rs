//! One ordinary path crossing two separately hosted physical mounts.
use super::{
    common, generate_zone_ca, provision_agent_auth, zone_mount_request, Member,
    PhysicalMountParent, PhysicalMountTarget,
};
use crate::BUDGET;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_follows_two_consecutive_remote_mounts_to_the_original_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [61, 62, 63].map(|id| Member::new(tmp.path(), id, &ca, &key));
    provision_agent_auth([&a, &b, &c]);
    let bin = common::bin();
    drop(a.start(bin, "sharedzone", BUDGET).await);
    let agent = a.mint_agent("reader");
    let _a = a.start(bin, "sharedzone", BUDGET).await;
    for member in [&b, &c] {
        std::fs::remove_file(member.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&member.identity, "sharedzone");
    }
    let _b = b.discover(bin, &a, BUDGET).await;
    let _c = c.discover(bin, &a, BUDGET).await;

    let mut zones = Vec::new();
    for (member, name) in [(&a, "catalog"), (&b, "library"), (&c, "editions")] {
        let mut operator = member.operator(BUDGET).await;
        operator
            .zone_create(name, &format!("create-{name}"), "")
            .await
            .unwrap();
        let mut group = crate::elected_zone(&member.data, member.port(), name).await;
        zones.push((
            group.get_mount_parent().await.unwrap().unwrap(),
            group.get_mount_target().await.unwrap().unwrap(),
        ));
        operator
            .zone_mount(
                "sharedzone",
                &format!("/agents/{name}"),
                name,
                &format!("root-{name}"),
                "",
            )
            .await
            .unwrap();
    }
    for (owner, parent, slot, target, parent_id, target_id) in [
        (&b, "library", "/series", "editions", zones[1].0, zones[2].1),
        (&a, "catalog", "/books", "library", zones[0].0, zones[1].1),
    ] {
        let reply = owner
            .operator(BUDGET)
            .await
            .zone_mount_target(
                zone_mount_request::Parent::ParentNamespace(PhysicalMountParent {
                    zone_id: parent.into(),
                    parent_id: parent_id.to_string(),
                }),
                slot,
                zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
                    zone_id: target.into(),
                    target_id: target_id.to_string(),
                }),
                &format!("{parent}-to-{target}"),
                "",
            )
            .await
            .unwrap();
        assert_eq!(reply.outcome, "MOUNTED");
    }
    let bytes = b"independently hosted third volume";
    let mut writer = c.connect_agent(&agent, BUDGET).await;
    writer
        .write_file("/agents/editions/ledger", bytes, "")
        .await
        .unwrap();
    for (member, path) in [
        (&c, "/agents/editions/ledger"),
        (&b, "/agents/library/series/ledger"),
        (&a, "/agents/catalog/books/series/ledger"),
    ] {
        let mut files = member.connect_agent(&agent, BUDGET).await;
        let stat = files.stat(path, "").await;
        let read = files.read_file(path, "").await;
        assert!(
            matches!(&stat, Ok(row) if row.found && !row.is_error && row.zone_id == "editions" && row.path == path),
            "{path}: {stat:?}; Read: {read:?}"
        );
        assert_eq!(read.unwrap(), bytes);
    }
}
