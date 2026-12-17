//! A cluster member as its peers see it: the member's own certificate on the
//! Raft port, and the messages a leader's transport delivers there.

use nexus_raft::transport::proto::{
    zone_api_service_client::ZoneApiServiceClient,
    zone_transport_service_client::ZoneTransportServiceClient, GetClusterInfoRequest,
    StepMessageRequest,
};
use tonic::transport::Channel;

/// A member's connection to the node at `port`, under the member's own
/// certificate.
pub async fn member_channel(port: u16, ca: &[u8], cert: &[u8], key: &[u8]) -> Channel {
    use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key))
        .domain_name(lib::transport_primitives::TlsConfig::CLUSTER_SERVER_NAME);
    Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .expect("valid uri")
        .tls_config(tls)
        .expect("tls config")
        .connect()
        .await
        .expect("the node accepts its peer")
}

/// The Raft id of the node behind `channel`.
pub async fn node_id(channel: &Channel) -> u64 {
    ZoneApiServiceClient::new(channel.clone())
        .get_cluster_info(GetClusterInfoRequest {
            zone_id: contracts::CONTROL_ZONE_ID.into(),
        })
        .await
        .expect("a member reports its control zone")
        .into_inner()
        .node_id
}

/// Deliver the heartbeat a leader `from` of `zone` sends its member `to`, over
/// `channel`, as the leader's transport delivers it.
pub async fn deliver_heartbeat(
    channel: &Channel,
    zone: &str,
    from: u64,
    to: u64,
) -> Result<(), tonic::Status> {
    use protobuf::Message as _;
    let mut heartbeat = raft_proto::eraftpb::Message {
        from,
        to,
        term: 1,
        ..Default::default()
    };
    heartbeat.set_msg_type(raft_proto::eraftpb::MessageType::MsgHeartbeat);
    ZoneTransportServiceClient::new(channel.clone())
        .step_message(StepMessageRequest {
            zone_id: zone.into(),
            message: heartbeat.write_to_bytes().unwrap(),
            sender_address: String::new(),
        })
        .await
        .map(drop)
}

/// The refusal a node gives a heartbeat for a zone whose deletion it has
/// recorded. The message leaves no replica directory under `data`.
pub async fn assert_deleted_zone_refuses(
    channel: &Channel,
    zone: &str,
    from: u64,
    to: u64,
    data: &str,
) {
    let refusal = deliver_heartbeat(channel, zone, from, to)
        .await
        .expect_err("a Raft message cannot bring a deleted zone back");
    assert_eq!(refusal.code(), tonic::Code::NotFound, "{refusal}");
    assert!(
        refusal.message().contains("has a recorded deletion"),
        "{refusal}"
    );
    assert!(
        !std::path::Path::new(data).join(zone).exists(),
        "the message must leave no replica of '{zone}'"
    );
}
