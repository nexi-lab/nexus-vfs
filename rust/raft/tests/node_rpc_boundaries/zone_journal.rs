use super::reader_preparation::node_tls;
use super::*;
use nexus_raft::transport::proto::nexus::raft::{
    zone_operation_decision::Change, ProposeResponse, ZoneOperationDecision,
};
use nexus_raft::zone_op_journal::JournalRecord;

const ID: &str = "create-library";

fn checked(change: Change) -> ProposeRequest {
    ProposeRequest {
        zone_id: "root".into(),
        forwarded: true,
        zone_operation: Some(ZoneOperationDecision {
            operation_id: ID.into(),
            change: Some(change),
        }),
        ..Default::default()
    }
}

fn terminal(record: &JournalRecord) -> ProposeRequest {
    let put = Command::PutControlState {
        namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
        key: ID.into(),
        value: serde_json::to_vec(record).unwrap(),
        if_absent: false,
    };
    ProposeRequest {
        raw_command: bincode::serialize(&put).unwrap(),
        forwarded: true,
        zone_id: "root".into(),
        ..Default::default()
    }
}

fn applied(response: ProposeResponse) -> bool {
    response.success
        && response.applied_index.is_some()
        && response.result.is_some_and(|r| r.success)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_can_forward_a_terminal_row_and_replay_only_its_original_decision() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let server = PeerServer::start(node_tls(&ca, &key, 7)).await;
    let addr = server.endpoint.strip_prefix("http://").unwrap();
    let tls = node_tls(&ca, &key, 2);
    let mut member = ZoneApiServiceClient::new(connect(addr, &ca, tls.cert_pem, tls.key_pem).await);
    let mut row = JournalRecord {
        operation_id: ID.into(),
        request_hash: 321,
        kind: "create".into(),
        zone_id: "library".into(),
        status: "PENDING".into(),
        receipt: None,
        error: None,
        updated_at_ms: 1,
    };
    let claim = checked(Change::Claim(serde_json::to_vec(&row).unwrap()));
    assert_eq!(
        member.propose(claim.clone()).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    admit_root_learners_without_routes(&server.registry, &[2]).await;
    assert!(applied(member.propose(claim).await.unwrap().into_inner()));
    // A released node's pending overwrite omits the timestamp it observed.
    assert_eq!(
        member.propose(terminal(&row)).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    row.status = "COMPLETED".into();
    row.receipt = Some(b"original receipt".to_vec());
    row.request_hash += 1;
    assert!(!applied(
        member.propose(terminal(&row)).await.unwrap().into_inner()
    ));
    row.request_hash -= 1;
    for _ in 0..2 {
        assert!(applied(
            member.propose(terminal(&row)).await.unwrap().into_inner()
        ));
    }
    row.receipt = Some(b"different receipt".to_vec());
    assert!(!applied(
        member.propose(terminal(&row)).await.unwrap().into_inner()
    ));
    let result = member
        .propose(checked(Change::RefreshObservedMs(1)))
        .await
        .unwrap()
        .into_inner();
    assert!(result.success);
    use nexus_raft::transport::proto::nexus::raft::raft_response::Result::ValueResult;
    let Some(ValueResult(bytes)) = result.result.unwrap().result else {
        panic!("competing takeover must return the retained receipt");
    };
    let winner: JournalRecord = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        winner.receipt.as_deref(),
        Some(b"original receipt".as_slice())
    );
    assert_eq!(winner.request_hash, row.request_hash);
    drop(member);
    server.shutdown().await;
}
