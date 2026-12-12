//! Mount a target in a separately placed parent through an unrelated control member.
use super::{common, Member};
use kernel::kernel::vfs_proto::{
    zone_mount_request, zone_status_response::Presence, PhysicalMountParent, PhysicalMountTarget,
};
use lib::transport_primitives::{
    create_node_channel, ClientConfig as ChannelConfig, SharedTlsConfig,
};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::{
        raft_query, raft_query_response, zone_api_service_client::ZoneApiServiceClient,
        QueryRequest, RaftQuery,
    },
    ClientConfig, RaftApiClient,
};
use std::{num::NonZeroU64, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parent_member_reads_a_published_file_without_hosting_its_volume() {
    let budget = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [publisher, reader] = [51, 52].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    let _publisher = publisher.start(bin, "sharedzone", budget).await;
    let mut operator = publisher.operator(budget).await;
    operator
        .zone_create("library", "new-library", "")
        .await
        .unwrap();
    crate::elected_zone(&publisher.data, publisher.port(), "library").await;
    let slot = "/agents/books";
    let op = "publish-books";
    let mount = operator
        .zone_mount("sharedzone", slot, "library", op, "")
        .await
        .unwrap();
    assert_eq!(mount.outcome, "MOUNTED");
    let path = "/agents/books/ledger";
    let body = b"original library on the publisher";
    let mut source = publisher.files(budget).await;
    source.write_file(path, body, "").await.unwrap();
    assert_eq!(source.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(source.read_file(path, "").await.unwrap(), body);

    std::fs::remove_file(reader.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&reader.identity, "sharedzone");
    let _reader = reader.discover(bin, &publisher, budget).await;
    let mut local = reader.operator(budget).await;
    assert_eq!(
        local.zone_status("library", "").await.unwrap().presence,
        Presence::LocalNotFound as i32
    );
    let record = local.get_zone_operation(op, "").await.unwrap();
    assert_eq!(record.status, "COMPLETED");
    assert_eq!(record.receipt.unwrap().mount, mount.mount);
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(reader.tls.clone())),
        ..Default::default()
    };
    let mut parent = RaftApiClient::connect(&reader.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id("sharedzone".into());
    tokio::time::timeout(budget, async {
        loop {
            let metadata = parent.get_metadata(slot, "sharedzone", false).await.unwrap();
            if matches!(metadata.result.and_then(|r| r.result), Some(raft_query_response::Result::GetMetadataResult(row)) if row.metadata.is_some()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("reader applies the published mount row");
    let mut files = reader.files(budget).await;
    let stat = files.stat(path, "").await;
    let bytes = files.read_file(path, "").await;
    eprintln!(
        "Published slot applied on a parent member without library. Stat {stat:?}. Read {bytes:?}."
    );
    assert_eq!(stat.unwrap().zone_id, "library");
    assert_eq!(bytes.unwrap(), body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrelated_ingress_mounts_two_original_disjoint_groups() {
    let budget = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [41, 42, 43].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    let _a = a.start(bin, "sharedzone", budget).await;
    for m in [&b, &c] {
        std::fs::remove_file(m.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&m.identity, "sharedzone");
    }
    let _b = b.discover(bin, &a, budget).await;
    let _c = c.discover(bin, &a, budget).await;
    for (member, zone) in [(&a, "catalog"), (&b, "library")] {
        let mut op = member.operator(budget).await;
        assert_eq!(
            op.zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
        crate::elected_zone(&member.data, member.port(), zone).await;
    }
    for (member, zone) in [
        (&a, "library"),
        (&b, "catalog"),
        (&c, "catalog"),
        (&c, "library"),
    ] {
        assert_eq!(
            member
                .operator(budget)
                .await
                .zone_status(zone, "")
                .await
                .unwrap()
                .presence,
            Presence::LocalNotFound as i32
        );
    }

    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(c.tls.clone())),
        ..Default::default()
    };
    let mut control = RaftApiClient::connect(&c.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id(contracts::CONTROL_ZONE_ID.into());
    let membership = control.get_cluster_info().await.unwrap().config.unwrap();
    let routes: Vec<_> = membership
        .voters
        .into_iter()
        .chain(membership.learners)
        .collect();
    let tls = ChannelConfig {
        tls: Some(c.tls.clone()),
        ..Default::default()
    };
    let mut selected = Vec::new();
    for (peer, zone, query) in [
        (
            a.id,
            "catalog",
            raft_query::Query::GetMountParent(Default::default()),
        ),
        (
            b.id,
            "library",
            raft_query::Query::GetMountTarget(Default::default()),
        ),
    ] {
        let route = routes
            .iter()
            .find(|r| r.id == peer)
            .expect("control member has an advertised route");
        let channel = create_node_channel(&route.address, &tls, NonZeroU64::new(peer).unwrap())
            .await
            .unwrap();
        let reply = ZoneApiServiceClient::new(channel)
            .query(QueryRequest {
                zone_id: zone.into(),
                read_from_leader: true,
                query: Some(RaftQuery { query: Some(query) }),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(reply.success, "{reply:?}");
        let id = match reply.result.unwrap().result.unwrap() {
            raft_query_response::Result::MountParent(r) => r.parent_id.unwrap(),
            raft_query_response::Result::MountTarget(r) => r.target_id.unwrap(),
            other => panic!("unexpected observation: {other:?}"),
        };
        let id = uuid::Uuid::from_slice(&id).unwrap();
        assert!(!id.is_nil());
        selected.push(id);
    }
    let [parent, target]: [uuid::Uuid; 2] = selected.try_into().unwrap();
    eprintln!("Independent ingress confirmed catalog {parent} and library {target} through their separate quorums");
    let mut api = c.operator(budget).await;
    let mount = api
        .zone_mount_target(
            zone_mount_request::Parent::ParentNamespace(PhysicalMountParent {
                zone_id: "catalog".into(),
                parent_id: parent.to_string(),
            }),
            "/books",
            zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
                zone_id: "library".into(),
                target_id: target.to_string(),
            }),
            "first-disjoint-mount",
            "",
        )
        .await;
    if mount.is_err() {
        let journal = api.get_zone_operation("first-disjoint-mount", "").await;
        eprintln!("Disjoint mount {mount:?}; control journal {journal:?}");
    }
    let receipt = mount.unwrap();
    assert_eq!(receipt.outcome, "MOUNTED");
    assert_eq!(receipt.mount.unwrap().i_links_count, 1);
}
