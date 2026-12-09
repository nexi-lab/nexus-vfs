use super::reader_preparation::node_tls;
use super::*;
use nexus_raft::transport::proto::nexus::raft::{
    raft_query, raft_query_response, GetLockOccupancy, QueryRequest, RaftQuery,
};

const ZONE: &str = "occupancy";

fn request(keys: &[&str], leader: bool) -> QueryRequest {
    QueryRequest {
        query: Some(RaftQuery {
            query: Some(raft_query::Query::GetLockOccupancy(GetLockOccupancy {
                lock_ids: keys.iter().map(|key| (*key).to_string()).collect(),
            })),
        }),
        read_from_leader: leader,
        zone_id: ZONE.into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leader_samples_live_holders_in_one_read_without_mutating_expired_records() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let server = PeerServer::start(node_tls(&ca, &key, 7)).await;
    let zone = server
        .registry
        .create_zone(ZONE, &tokio::runtime::Handle::current())
        .unwrap();
    zone.campaign().await.unwrap();
    let endpoint = server.endpoint.strip_prefix("http://").unwrap();
    let tls = node_tls(&ca, &key, 2);
    let mut client =
        ZoneApiServiceClient::new(connect(endpoint, &ca, tls.cert_pem, tls.key_pem).await);
    let now = nexus_raft::prelude::FullStateMachine::now();
    // A zero-duration grant expires at the serving leader's grant time.
    // Insert it last so no subsequent acquisition prunes the record.
    for (holder, ttl_secs) in [("fresh", 3600), ("expired", 0)] {
        zone.propose(Command::AcquireLock {
            path: "/seat".into(),
            lock_id: holder.into(),
            max_holders: 2,
            ttl_secs,
            holder_info: holder.into(),
            now_secs: now,
        })
        .await
        .unwrap();
    }
    let index = zone.leader_commit_index().await.unwrap();
    let keys: Vec<_> = ["/absent", "/seat"].into_iter().cycle().take(256).collect();
    let reply = client
        .query(request(&keys, true))
        .await
        .unwrap()
        .into_inner();
    let Some(raft_query_response::Result::LockOccupancyResult(result)) =
        reply.result.unwrap().result
    else {
        panic!("expected a lock occupancy result")
    };
    assert!(result.observed_at_unix_secs >= now);
    assert_eq!(result.unexpired_holders, [0, 1].repeat(128));
    assert_eq!(zone.leader_commit_index().await.unwrap(), index);
    assert_eq!(
        zone.with_state_machine(|sm| sm.get_lock("/seat").unwrap().unwrap().holders.len())
            .await,
        2
    );

    for invalid in [
        request(&[], true),
        request(&[""], true),
        request(&vec!["/seat"; 257], true),
        request(&["/seat"], false),
    ] {
        assert_eq!(
            client.query(invalid).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
    let (cert, secret) = generate_agent_cert("ordinary", &ca, &key).unwrap();
    let mut agent = ZoneApiServiceClient::new(connect(endpoint, &ca, cert, secret).await);
    assert_eq!(
        agent
            .query(request(&["/seat"], true))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    zone.propose_conf_change(raft::eraftpb::ConfChangeType::AddNode, 8, Vec::new())
        .await
        .unwrap();
    let result = client.query(request(&["/seat"], true)).await;
    match result {
        Ok(response) => assert!(!response.into_inner().success),
        Err(status) => assert_eq!(status.code(), tonic::Code::Unavailable),
    }
    drop(zone);
    server.shutdown().await;
}
