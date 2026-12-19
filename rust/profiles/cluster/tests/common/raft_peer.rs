//! A cluster member as its peers see it: the member's own certificate on the
//! Raft port, and the messages a leader's transport delivers there.

use nexus_raft::transport::proto::{
    zone_api_service_client::ZoneApiServiceClient,
    zone_transport_service_client::ZoneTransportServiceClient, GetClusterInfoRequest,
    StepMessageRequest,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tonic::transport::{Channel, Endpoint};

/// Where a member reaches the node at `port`, under the member's own
/// certificate.
pub fn member_endpoint(port: u16, ca: &[u8], cert: &[u8], key: &[u8]) -> Endpoint {
    use tonic::transport::{Certificate, ClientTlsConfig, Identity};
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key))
        .domain_name(lib::transport_primitives::TlsConfig::CLUSTER_SERVER_NAME);
    Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .expect("valid uri")
        .tls_config(tls)
        .expect("tls config")
}

/// A member's connection to the node at `port`, under the member's own
/// certificate.
pub async fn member_channel(port: u16, ca: &[u8], cert: &[u8], key: &[u8]) -> Channel {
    member_endpoint(port, ca, cert, key)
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

/// A leader keeps sending to a member it cannot reach. Deliver the heartbeat
/// `from` sends `to` for `zone` again and again while `during` runs, the
/// first of them before the node at `member` listens, and return how many
/// the node accepted, beside what `during` returned.
pub async fn heartbeats_accepted_during<T>(
    during: impl std::future::Future<Output = T>,
    member: Endpoint,
    zone: &str,
    from: u64,
    to: u64,
) -> (usize, T) {
    // A dial that began before the node listened is given up for a new one.
    let member = member.connect_timeout(Duration::from_millis(50));
    let accepted = AtomicUsize::new(0);
    let sending = async {
        loop {
            if let Ok(channel) = member.connect().await {
                if deliver_heartbeat(&channel, zone, from, to).await.is_ok() {
                    accepted.fetch_add(1, Ordering::Relaxed);
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let returned = tokio::select! {
        returned = during => returned,
        () = sending => unreachable!("the sender runs until it is dropped"),
    };
    (accepted.load(Ordering::Relaxed), returned)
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
