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
        mount_retirement: None,
        namespace_mount: None,
        pending_membership: None,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_returns_its_locally_applied_receipt_after_forwarding_to_the_voter() {
    use super::replica_transport::RunningNode;
    use nexus_raft::zone_op_journal::{BeginOutcome, JournalError};
    use nexus_raft::ZoneOpJournal;

    let (ca, key) = generate_zone_ca("root").unwrap();
    let first = RunningNode::start(1, node_tls(&ca, &key, 1)).await;
    let second = RunningNode::start(2, node_tls(&ca, &key, 2)).await;
    let runtime = tokio::runtime::Handle::current();
    let zone = "journal-group";
    let leader = first.registry.create_zone(zone, &runtime).unwrap();
    leader.campaign().await.unwrap();
    leader
        .propose_conf_change(raft::eraftpb::ConfChangeType::AddLearnerNode, 2, Vec::new())
        .await
        .unwrap();
    assert!(first.registry.learn_peer_address(zone, 2, &second.address));
    let admission = leader.applied_index();
    let learner = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(node) = second.registry.get_node(zone) {
                if node.leader_id() == Some(1) && node.applied_index() >= admission {
                    break node;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the learner must apply its own admission");
    let journal = ZoneOpJournal::new(learner, runtime);
    let applied = tokio::task::spawn_blocking(move || {
        let begin = || {
            journal
                .begin(ID, 321, "create", "library")
                .unwrap_or_else(|error| match error {
                    JournalError::Store(reason) | JournalError::Conflict(reason) => {
                        panic!("claim: {reason}")
                    }
                })
        };
        assert!(matches!(begin(), BeginOutcome::Begin));
        journal.complete(ID, b"receipt via learner").unwrap();
        let here = journal.get(ID).unwrap().unwrap();
        assert_eq!(
            here.receipt.as_deref(),
            Some(b"receipt via learner".as_slice())
        );
        let BeginOutcome::AlreadyInProgress(original) = begin() else {
            panic!("repeated claim won twice");
        };
        assert_eq!(original.receipt, here.receipt);
        assert!(journal.reject(ID, "late refusal").is_err());
        serde_json::to_value(here).unwrap()
    })
    .await
    .unwrap();
    let bytes = leader
        .with_state_machine(|sm| sm.get_control_state(contracts::CONTROL_NS_ZONE_OPS, ID))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        applied
    );
    drop(leader);
    drop(first.stop().await);
    drop(second.stop().await);
}
