//! Ordinary authenticated file I/O after losing the writing daemon, then
//! restarting its surviving majority from disk. The initializer creates the founder
//! before the same executable serves its zone and admits the other members.
//! Set `NEXUS_BENCH_CLUSTER_BINARY` to exercise a separately built daemon.
use super::{await_endpoints, common, BUDGET, ZONE};
use kernel::kernel::vfs_proto::{ReadRequest, WriteRequest, WriteResponse};
use nexus_raft::transport::{generate_zone_ca, ClientConfig, RaftApiClient};

#[path = "../common/raft_member.rs"]
mod raft_member;
use raft_member::Member;

const FILE: &str = "/agents/ordinary-file";

async fn control(member: &Member, config: &ClientConfig) -> RaftApiClient {
    RaftApiClient::connect(&member.endpoint(), config.clone())
        .await
        .unwrap()
        .with_zone_id(ZONE.into())
}

async fn check_default_query_on_follower(member: &Member) {
    use nexus_raft::transport::proto::{
        raft_query, zone_api_service_client::ZoneApiServiceClient, QueryRequest, RaftQuery,
    };
    let config = lib::transport_primitives::ClientConfig {
        tls: Some(member.tls.clone()),
        ..Default::default()
    };
    let channel = lib::transport_primitives::create_channel(&member.endpoint(), &config)
        .await
        .unwrap();
    let reply = ZoneApiServiceClient::new(channel)
        .query(QueryRequest {
            zone_id: ZONE.into(),
            query: Some(RaftQuery {
                query: Some(raft_query::Query::GetFilePublication(Default::default())),
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reply.success && reply.result.is_none(), "{reply:?}");
    assert!(
        reply.leader_address.is_some(),
        "follower must direct the query to the leader"
    );
}

fn initialize(
    binary: &str,
    root: &std::path::Path,
    data: &std::path::Path,
    zones: &[&str],
) -> (u64, Vec<serde_json::Value>) {
    let result = std::process::Command::new(binary)
        .arg("--identity-dir")
        .arg(root.join("founder-identity"))
        .arg("--node-home")
        .arg(data)
        .arg("init-file-zone")
        .args(zones)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let node_id = nexus_raft::distributed_coordinator::read_node_id(data)
        .unwrap()
        .unwrap();
    let receipts = std::str::from_utf8(&result.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["node_id"], node_id.to_string());
            row
        })
        .collect();
    (node_id, receipts)
}

async fn write(client: &mut common::Vfs, path: &str, bytes: &[u8]) -> WriteResponse {
    let ack = client
        .rpc()
        .write(WriteRequest {
            path: path.into(),
            content: bytes.to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !ack.is_error,
        "{}",
        String::from_utf8_lossy(&ack.error_payload)
    );
    assert_eq!(ack.size, bytes.len() as i64);
    assert!(!ack.content_id.is_empty());
    ack
}

async fn verify(client: &mut common::Vfs, path: &str, ack: &WriteResponse, bytes: &[u8]) {
    let read = client
        .rpc()
        .read(ReadRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !read.is_error,
        "{}",
        String::from_utf8_lossy(&read.error_payload)
    );
    assert_eq!(read.size, ack.size);
    assert_eq!(read.gen, ack.gen);
    assert_eq!(read.content_id, ack.content_id);
    assert_eq!(read.content.len(), bytes.len());
    assert!(
        read.content == bytes,
        "regular file returned different bytes"
    );
    let stat = client.stat(path, "").await.unwrap();
    assert!(
        stat.found && !stat.is_error,
        "{}",
        String::from_utf8_lossy(&stat.error_payload)
    );
    assert_eq!(stat.zone_id, ZONE);
    assert_eq!(stat.gen, ack.gen);
    assert_eq!(stat.content_id, ack.content_id);
    assert_eq!(stat.size, ack.size);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn acknowledged_regular_file_survives_writer_loss_and_cold_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    let (ca, key) = generate_zone_ca("root").unwrap();
    let data = tmp.path().join("founder");
    let (node_id, receipts) = initialize(&binary, tmp.path(), &data, &[ZONE]);
    let [receipt] = receipts.as_slice() else {
        panic!("expected one file volume")
    };
    let original_lineage = uuid::Uuid::parse_str(receipt["publication"].as_str().unwrap()).unwrap();
    let a = Member::with_data(tmp.path(), data, node_id, &ca, &key);
    let [b, c] = [2, 3].map(|id| Member::new(tmp.path(), id, &ca, &key));
    for member in [&b, &c] {
        common::declare_voter(&member.identity, ZONE);
    }
    drop(a.start(&binary, ZONE, BUDGET).await);
    let agent = a.mint_agent("file-reader");
    let founder = a.start(&binary, ZONE, BUDGET).await;
    let left = b.discover(&binary, &a, BUDGET).await;
    let right = c.discover(&binary, &a, BUDGET).await;
    let all = [&a, &b, &c].map(Member::endpoint);
    let expected = all.iter().cloned().collect();
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(b.tls.clone())),
        ..Default::default()
    };
    let original = await_endpoints(ZONE, expected, all.to_vec(), config.clone()).await;
    let mut live = [(&a, founder), (&b, left), (&c, right)];
    let writer_index = live
        .iter()
        .position(|(member, _)| member.id == original.leader)
        .unwrap();
    live.rotate_left(writer_index);
    let [(writing, writer), (left_member, left), (right_member, right)] = live;
    check_default_query_on_follower(left_member).await;
    assert_eq!(
        control(left_member, &config)
            .await
            .get_file_publication()
            .await
            .unwrap(),
        Some(original_lineage)
    );
    let published = control(writing, &config)
        .await
        .get_file_publication()
        .await
        .unwrap()
        .expect("selected zone has a publication lineage");
    assert_eq!(published, original_lineage);
    let pair = vec![left_member.endpoint(), right_member.endpoint()];
    let check_majority = || {
        await_endpoints(
            ZONE,
            all.iter().cloned().collect(),
            pair.clone(),
            config.clone(),
        )
    };

    let mut origin = writing.connect_agent(&agent, BUDGET).await;
    let first = write(&mut origin, FILE, b"superseded").await;
    let bytes = (0..131_073).map(|v| (v % 251) as u8).collect::<Vec<_>>();
    let ack = write(&mut origin, FILE, &bytes).await;
    assert!(ack.gen > first.gen);
    drop(writer);
    drop(origin);
    let warm = check_majority().await;
    assert_eq!(warm.members, original.members);
    assert!(warm.term > original.term);
    let elected = if warm.leader == left_member.id {
        left_member
    } else {
        right_member
    };
    assert_eq!(
        control(elected, &config)
            .await
            .get_file_publication()
            .await
            .unwrap(),
        Some(published)
    );

    let mut reader = left_member.connect_agent(&agent, BUDGET).await;
    let mut peer = right_member.connect_agent(&agent, BUDGET).await;
    tokio::join!(
        verify(&mut reader, FILE, &ack, &bytes),
        verify(&mut peer, FILE, &ack, &bytes)
    );
    drop((left, right, reader, peer));
    let (left, right) = tokio::join!(
        left_member.discover(&binary, writing, BUDGET),
        right_member.discover(&binary, writing, BUDGET)
    );
    let cold = check_majority().await;
    assert_eq!(cold.members, original.members);
    assert!(cold.term > warm.term);
    let elected = if cold.leader == left_member.id {
        left_member
    } else {
        right_member
    };
    let follower = if elected.id == left_member.id {
        right_member
    } else {
        left_member
    };
    let confirmed = follower.confirm_publication(&binary, ZONE, published);
    assert!(
        confirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    let observed: serde_json::Value = serde_json::from_slice(&confirmed.stdout).unwrap();
    assert_eq!(observed["publication"], published.to_string());
    let mut leader = control(elected, &config).await;
    assert_eq!(
        leader.get_file_publication().await.unwrap(),
        Some(published)
    );
    let mut reader = left_member.connect_agent(&agent, BUDGET).await;
    let mut peer = right_member.connect_agent(&agent, BUDGET).await;
    tokio::join!(
        verify(&mut reader, FILE, &ack, &bytes),
        verify(&mut peer, FILE, &ack, &bytes)
    );
    let next = b"next version from a surviving writer";
    let next_ack = write(&mut peer, FILE, next).await;
    assert!(next_ack.gen > ack.gen);
    verify(&mut reader, FILE, &next_ack, next).await;

    let (_survivor, offline) = if cold.leader == left_member.id {
        (left, right)
    } else {
        (right, left)
    };
    drop(offline);
    assert!(
        leader.get_file_publication().await.is_err(),
        "isolated member certified its local selection"
    );
    assert_eq!(leader.get_cluster_info().await.unwrap().node_id, elected.id);
    let unavailable = elected.confirm_publication(&binary, ZONE, published);
    assert!(!unavailable.status.success() && unavailable.stdout.is_empty());
}

#[path = "mixed_volume.rs"]
mod mixed_volume;
