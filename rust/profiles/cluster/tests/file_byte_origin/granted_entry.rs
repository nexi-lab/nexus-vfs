//! Node-to-node namespace observations through the active physical mount.
use super::{common, Member};
use kernel::kernel::vfs_proto::{zone_mount_request, PhysicalMountParent, PhysicalMountTarget};
use lib::transport_primitives::{create_node_channel, ClientConfig};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::{
        raft_query::Query, raft_query_response::Result as Value,
        zone_api_service_client::ZoneApiServiceClient, InspectMountSlot, PublishedMountSlot,
        QueryRequest, RaftQuery, ReadMountedEntry,
    },
    MountAuthority,
};
use std::{num::NonZeroU64, time::Duration};

async fn observe(
    caller: &Member,
    server: &Member,
    zone: &str,
    query: Query,
) -> Result<Value, tonic::Status> {
    let tls = ClientConfig {
        tls: Some(caller.tls.clone()),
        ..Default::default()
    };
    let channel = create_node_channel(
        &server.endpoint(),
        &tls,
        NonZeroU64::new(server.id).unwrap(),
    )
    .await
    .unwrap();
    let leader = matches!(query, Query::InspectMountSlot(_));
    let reply = ZoneApiServiceClient::new(channel)
        .query(QueryRequest {
            zone_id: zone.into(),
            read_from_leader: leader,
            query: Some(RaftQuery { query: Some(query) }),
        })
        .await?
        .into_inner();
    assert!(reply.success, "{reply:?}");
    Ok(reply.result.unwrap().result.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mounted_entry_requires_the_original_parent_and_live_target_generation() {
    let budget = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [71, 72, 73].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    let _a = a.start(bin, "sharedzone", budget).await;
    for m in [&b, &c] {
        std::fs::remove_file(m.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&m.identity, "sharedzone");
    }
    let _b = b.discover(bin, &a, budget).await;
    let _c = c.discover(bin, &a, budget).await;
    let mut api = a.operator(budget).await;
    api.zone_create("catalog", "create-catalog", "")
        .await
        .unwrap();
    let parent = crate::elected_zone(&a.data, a.port(), "catalog")
        .await
        .get_mount_parent()
        .await
        .unwrap()
        .unwrap();
    let bytes = b"authoritative library bytes";
    let mut targets = Vec::new();
    for (m, label, body) in [
        (&b, "original", bytes.as_slice()),
        (&c, "namesake", b"other".as_slice()),
    ] {
        let mut op = m.operator(budget).await;
        op.zone_create("library", &format!("create-{label}"), "")
            .await
            .unwrap();
        let mut group = crate::elected_zone(&m.data, m.port(), "library").await;
        targets.push(
            group
                .mount_identity(MountAuthority::Target, None)
                .await
                .unwrap()
                .unwrap(),
        );
        let alias = format!("/agents/{label}");
        op.zone_mount(
            "sharedzone",
            &alias,
            "library",
            &format!("expose-{label}"),
            "",
        )
        .await
        .unwrap();
        m.files(budget)
            .await
            .write_file(&format!("{alias}/ledger"), body, "")
            .await
            .unwrap();
    }
    assert_ne!(targets[0], targets[1]);
    let owner = PhysicalMountParent {
        zone_id: "catalog".into(),
        parent_id: parent.to_string(),
    };
    api.zone_mount_target(
        zone_mount_request::Parent::ParentNamespace(owner.clone()),
        "/shelf",
        zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
            zone_id: "library".into(),
            target_id: targets[0].to_string(),
        }),
        "publish-original",
        "",
    )
    .await
    .unwrap();
    let Value::MountSlot(slot) = observe(
        &b,
        &a,
        "catalog",
        Query::InspectMountSlot(InspectMountSlot {
            parent_id: parent.as_bytes().to_vec(),
            release_path: Some("/shelf".into()),
        }),
    )
    .await
    .unwrap() else {
        panic!("expected a published generation")
    };
    let published = PublishedMountSlot {
        parent_id: slot.parent_id,
        path: "/shelf".into(),
        generation: slot.generation.unwrap(),
    };
    let read = |path: &str| {
        Query::ReadMountedEntry(ReadMountedEntry {
            parent_zone: "catalog".into(),
            slot: Some(published.clone()),
            relative_path: path.into(),
        })
    };
    let Value::MountedEntry(entry) = observe(&a, &b, "library", read("/ledger")).await.unwrap()
    else {
        panic!("expected an entry")
    };
    assert_eq!(entry.relative_path, "/ledger");
    let original = entry.metadata.unwrap();
    assert_eq!(original.size, bytes.len() as i64);
    assert!(!original.content_id.is_empty());
    let tls = ClientConfig {
        tls: Some(a.tls.clone()),
        ..Default::default()
    };
    let channel = create_node_channel(&b.endpoint(), &tls, NonZeroU64::new(b.id).unwrap())
        .await
        .unwrap();
    let mut scoped = ZoneApiServiceClient::new(channel);
    let fetch = nexus_raft::transport::proto::ReadZoneBlobRequest {
        zone_id: "library".into(),
        content_id: "/ledger".into(),
    };
    let before = scoped
        .read_zone_blob(fetch.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(before.error.is_empty(), "{before:?}");
    assert_eq!(before.content, bytes);
    let replacement = b"next original edition";
    b.files(budget)
        .await
        .write_file("/agents/original/ledger", replacement, "")
        .await
        .unwrap();
    let after = scoped.read_zone_blob(fetch).await.unwrap().into_inner();
    assert!(after.error.is_empty(), "{after:?}");
    assert_eq!(after.content, replacement);
    let Value::MountedEntry(replaced) = observe(&a, &b, "library", read("/ledger")).await.unwrap()
    else {
        panic!("expected replaced entry")
    };
    let current = replaced.metadata.as_ref().unwrap();
    assert!(current.gen > original.gen, "{original:?} -> {current:?}");
    assert_eq!(current.size, replacement.len() as i64);
    eprintln!("Mounted file advanced from generation {} to {}. The scoped body followed the overwrite. Backend content identifier unchanged: {}.",
        original.gen, current.gen, original.content_id == current.content_id);
    let Value::MountedEntry(boundary) = observe(&a, &b, "library", read("/ledger/hidden"))
        .await
        .unwrap()
    else {
        panic!("expected regular-file boundary")
    };
    assert_eq!(boundary.relative_path, "/ledger");
    assert_eq!(boundary.metadata, replaced.metadata);
    let Value::MountedEntry(root) = observe(&a, &b, "library", read("/")).await.unwrap() else {
        panic!("expected root")
    };
    assert!(
        root.has_children
            || root
                .metadata
                .is_some_and(|row| row.entry_type == i32::from(kernel::meta_store::DT_DIR))
    );
    let Value::MountedEntry(absent) = observe(&a, &b, "library", read("/absent")).await.unwrap()
    else {
        panic!("expected observed absence")
    };
    assert!(absent.metadata.is_none() && !absent.has_children);
    // A valid parent sends exactly the same request to a real second library.
    let wrong = observe(&a, &c, "library", read("/ledger"))
        .await
        .unwrap_err();
    assert_eq!(wrong.code(), tonic::Code::FailedPrecondition, "{wrong}");
    // A control member without the physical parent cannot present its slot.
    assert!(observe(&c, &b, "library", read("/ledger")).await.is_err());
    api.zone_unmount(
        kernel::kernel::vfs_proto::zone_unmount_request::Parent::ParentNamespace(owner.clone()),
        "/shelf",
        "withdraw-original",
        "",
    )
    .await
    .unwrap();
    assert!(observe(&a, &b, "library", read("/ledger")).await.is_err());
    api.zone_mount_target(
        zone_mount_request::Parent::ParentNamespace(owner),
        "/shelf",
        zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
            zone_id: "library".into(),
            target_id: targets[0].to_string(),
        }),
        "republish-original",
        "",
    )
    .await
    .unwrap();
    assert!(
        observe(&a, &b, "library", read("/ledger")).await.is_err(),
        "renewed grant must not revive an earlier generation"
    );
}
