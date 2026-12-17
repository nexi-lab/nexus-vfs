//! Confirm an existing mount from machines outside the parent group.
use super::Member;
use lib::transport_primitives::{
    create_node_channel, ClientConfig as ChannelConfig, SharedTlsConfig,
};
use nexus_raft::transport::proto::{
    zone_api_service_client::ZoneApiServiceClient, QueryRequest, RaftQuery,
};
use nexus_raft::transport::{ClientConfig, RaftApiClient};
use std::num::NonZeroU64;
use uuid::Uuid;

pub(super) async fn connect(caller: &Member, server: &Member, zone: &str) -> RaftApiClient {
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(caller.tls.clone())),
        ..Default::default()
    };
    RaftApiClient::connect(&server.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id(zone.into())
}

pub(super) async fn generation(parent: &Member, namespace: Uuid, zone: &str, path: &str) -> u64 {
    use nexus_raft::transport::proto::{
        raft_query::Query, raft_query_response::Result, InspectMountSlot,
    };
    let config = ChannelConfig {
        tls: Some(parent.tls.clone()),
        ..Default::default()
    };
    let channel = create_node_channel(
        &parent.endpoint(),
        &config,
        NonZeroU64::new(parent.id).unwrap(),
    )
    .await
    .unwrap();
    let reply = ZoneApiServiceClient::new(channel)
        .query(QueryRequest {
            zone_id: zone.into(),
            read_from_leader: true,
            query: Some(RaftQuery {
                query: Some(Query::InspectMountSlot(InspectMountSlot {
                    parent_id: namespace.into_bytes().to_vec(),
                    release_path: Some(path.into()),
                })),
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reply.success, "{reply:?}");
    let Some(Result::MountSlot(slot)) = reply.result.unwrap().result else {
        panic!("missing mount slot")
    };
    assert!(!slot.missing && slot.parent_id == namespace.as_bytes());
    slot.generation.unwrap()
}

pub(super) async fn check_grant(
    target_client: &mut RaftApiClient,
    parent: &Member,
    ingress: &Member,
    outsider: &Member,
    namespace: Uuid,
    volume: Uuid,
) -> u64 {
    let first = generation(parent, namespace, "catalog", "/books").await;
    let granted = target_client
        .published_mount(namespace, "/books", first, volume)
        .await
        .unwrap();
    assert_eq!(granted.zone, "library");
    assert_eq!(granted.subtree, "/");
    assert_eq!(granted.target, volume.into_bytes());
    assert_eq!(granted.publication, None);
    let mut independent = connect(ingress, parent, "catalog").await;
    assert_eq!(
        independent
            .published_mount(namespace, "/books", first, volume)
            .await
            .unwrap(),
        granted
    );
    for (owner, slot, generation, target) in [
        (Uuid::new_v4(), "/books", first, volume),
        (namespace, "/books", first, Uuid::new_v4()),
        (namespace, "/books", first + 1, volume),
        (namespace, "/other", first, volume),
    ] {
        assert!(independent
            .published_mount(owner, slot, generation, target)
            .await
            .is_err());
    }
    let mut nonmember = connect(outsider, parent, "catalog").await;
    let error = nonmember
        .published_mount(namespace, "/books", first, volume)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("requires a control member"),
        "{error}"
    );
    first
}
