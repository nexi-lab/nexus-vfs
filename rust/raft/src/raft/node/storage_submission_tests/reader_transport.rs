//! Protocol admission is serialized with durable preparation by the same driver.

use super::*;

fn heartbeat(term: u64) -> Message {
    let mut message = Message::default();
    message.set_msg_type(raft::eraftpb::MessageType::MsgHeartbeat);
    message.from = 2;
    message.to = 1;
    message.term = term;
    message
}

async fn exchange(
    handle: &ZoneConsensus<FullStateMachine>,
    driver: &mut ZoneConsensusDriver<FullStateMachine>,
    term: u64,
    protocol: RaftMessageProtocol,
) -> Result<()> {
    let mut request = Box::pin(handle.step_transport(heartbeat(term), protocol));
    assert!(poll(&mut request).is_pending());
    driver.process_messages();
    match poll(&mut request) {
        Poll::Ready(result) => result.map(drop),
        Poll::Pending => panic!("driver did not acknowledge protocol admission"),
    }
}

#[tokio::test]
async fn preparation_fences_an_already_queued_legacy_exchange_before_raft_step() {
    let (handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    exchange(&handle, &mut driver, 4, RaftMessageProtocol::Legacy)
        .await
        .unwrap();
    assert_eq!(driver.raw_node.raft.term, 4);
    let mut preparation = Box::pin(handle.prepare_replica_control_reader());
    assert!(poll(&mut preparation).is_pending());
    let mut legacy = Box::pin(handle.step_transport(heartbeat(20), RaftMessageProtocol::Legacy));
    assert!(poll(&mut legacy).is_pending());
    driver.process_messages();
    assert!(matches!(poll(&mut preparation), Poll::Ready(Ok(()))));
    assert!(matches!(
        poll(&mut legacy),
        Poll::Ready(Err(RaftError::UnsupportedOperation(
            "prepared reader requires replica-control transport"
        )))
    ));
    assert_eq!(
        driver.raw_node.raft.term, 4,
        "legacy traffic reached RawNode"
    );
    // The native enqueue entry has the same driver gate, even without a reply.
    handle.step(heartbeat(30)).await.unwrap();
    driver.process_messages();
    assert_eq!(driver.raw_node.raft.term, 4);
    exchange(
        &handle,
        &mut driver,
        5,
        RaftMessageProtocol::ReplicaControlV1,
    )
    .await
    .unwrap();
    assert_eq!(driver.raw_node.raft.term, 5);
}

#[tokio::test]
async fn versioned_ingress_prepares_and_cold_boot_preserves_required_egress() {
    let (handle, mut driver, directory) = node(MembershipPolicy::Managed);
    assert_eq!(driver.raft_message_protocol(), RaftMessageProtocol::Legacy);
    exchange(
        &handle,
        &mut driver,
        4,
        RaftMessageProtocol::ReplicaControlV1,
    )
    .await
    .unwrap();
    assert_eq!(
        driver.raft_message_protocol(),
        RaftMessageProtocol::ReplicaControlV1
    );
    assert!(driver
        .raw_node
        .store()
        .replica_control_reader_required()
        .unwrap());
    driver.advance().await.unwrap();
    drop(driver);
    drop(handle);
    let storage = RaftStorage::open(directory.path()).unwrap();
    let store = RedbStore::open(directory.path().join("state")).unwrap();
    let (handle, mut driver) = ZoneConsensus::new(
        RaftConfig::default(),
        storage,
        FullStateMachine::new(&store).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        driver.raft_message_protocol(),
        RaftMessageProtocol::ReplicaControlV1
    );
    let term = driver.raw_node.raft.term;
    assert!(
        exchange(&handle, &mut driver, term + 9, RaftMessageProtocol::Legacy)
            .await
            .is_err()
    );
    assert_eq!(driver.raw_node.raft.term, term);
    exchange(
        &handle,
        &mut driver,
        term + 1,
        RaftMessageProtocol::ReplicaControlV1,
    )
    .await
    .unwrap();
    assert_eq!(driver.raw_node.raft.term, term + 1);
    assert!(handle
        .state_machine
        .read()
        .await
        .replica_control_activation()
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn versioned_ingress_preserves_fixed_local_and_storage_domain_refusal() {
    let (local, mut driver, _directory) = node(MembershipPolicy::FixedLocal);
    let error = local
        .step_transport(heartbeat(8), RaftMessageProtocol::ReplicaControlV1)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("fixed local membership"));
    assert!(driver.msg_rx.is_empty());
    let (tx, rx) = oneshot::channel();
    local
        .msg_tx
        .try_send(RaftMsg::StepTransport {
            msg: heartbeat(8),
            protocol: RaftMessageProtocol::ReplicaControlV1,
            tx,
        })
        .unwrap();
    driver.process_messages();
    assert!(rx
        .await
        .unwrap()
        .unwrap_err()
        .to_string()
        .contains("fixed local membership"));
    assert!(!driver
        .raw_node
        .store()
        .replica_control_reader_required()
        .unwrap());

    let (handle, driver, _directory) = node(MembershipPolicy::Managed);
    for (command, protocol) in [
        (replica(), RaftMessageProtocol::Legacy),
        (conditional(), RaftMessageProtocol::ReplicaControlV1),
        (record(), RaftMessageProtocol::ReplicaControlV1),
        (
            Command::ActivateReplicaControl {
                operation_id: "wire-is-not-activation".into(),
            },
            RaftMessageProtocol::Legacy,
        ),
    ] {
        let mut message = heartbeat(8);
        message.set_msg_type(raft::eraftpb::MessageType::MsgAppend);
        let mut data = 0_u64.to_be_bytes().to_vec();
        data.extend(bincode::serialize(&command).unwrap());
        message.entries.push(raft::eraftpb::Entry {
            data: data.into(),
            ..Default::default()
        });
        assert!(handle
            .step_transport(message, protocol)
            .await
            .unwrap_err()
            .to_string()
            .contains("qualified fixed-local storage"));
        assert!(driver.msg_rx.is_empty());
    }
    assert!(!driver
        .raw_node
        .store()
        .replica_control_reader_required()
        .unwrap());
    drop(driver);
    assert!(matches!(
        handle
            .step_transport(heartbeat(9), RaftMessageProtocol::ReplicaControlV1)
            .await,
        Err(RaftError::ChannelClosed)
    ));
}

#[tokio::test]
async fn replication_replies_preserve_read_context_and_follow_the_current_leader() {
    use raft::eraftpb::MessageType;
    let (_handle, mut driver, _directory) = node(MembershipPolicy::Managed);
    let protocol = RaftMessageProtocol::Legacy;
    let mut request = heartbeat(7);
    request.context = b"read-barrier".to_vec().into();
    assert!(driver
        .step_with_replies(request.clone(), protocol)
        .unwrap()
        .is_empty());
    let mut emitted = driver
        .advance()
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.get_msg_type() == MessageType::MsgHeartbeatResponse)
        .unwrap();
    assert_eq!(emitted.context, request.context);
    let expected = emitted.clone();
    assert!(driver.hold_replication_reply(&mut emitted));
    let mut empty = expected.clone();
    empty.clear_context();
    assert!(driver.hold_replication_reply(&mut empty));
    let mut other = expected.clone();
    other.to = 3;
    assert!(!driver.hold_replication_reply(&mut other));
    let mut vote = expected.clone();
    vote.set_msg_type(MessageType::MsgRequestVoteResponse);
    assert!(!driver.hold_replication_reply(&mut vote));
    assert_eq!(
        driver.step_with_replies(heartbeat(7), protocol).unwrap(),
        std::slice::from_ref(&expected)
    );
    assert!(driver
        .step_with_replies(heartbeat(7), protocol)
        .unwrap()
        .is_empty());
    let mut old = expected;
    assert!(driver.hold_replication_reply(&mut old));
    let mut successor = heartbeat(8);
    successor.from = 3;
    assert!(driver
        .step_with_replies(successor, protocol)
        .unwrap()
        .is_empty());
    assert!(driver
        .step_with_replies(heartbeat(7), protocol)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn replication_replies_in_flight_at_peer_removal_cannot_prepare_or_step_the_leader() {
    use crate::raft::node::test_cluster::Cluster;
    use raft::eraftpb::MessageType::MsgHeartbeatResponse;
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let leader = cluster.handles[0].clone();
    let term = leader.term();
    let mut removal =
        Box::pin(leader.propose_conf_change(ConfChangeType::RemoveNode, 3, Vec::new()));
    assert!(poll(&mut removal).is_pending());
    for _ in 0..16 {
        cluster.round(|_| true).await;
    }
    assert_eq!(removal.await.unwrap().voters, [1, 2]);
    let driver = &mut cluster.drivers[0];
    let mut reply = Message {
        from: 3,
        to: 1,
        term,
        ..Default::default()
    };
    reply.set_msg_type(MsgHeartbeatResponse);
    let protocol = RaftMessageProtocol::ReplicaControlV1;
    driver.accept_replication_reply(reply.clone(), protocol);
    reply.from = 2;
    reply.term += 1;
    driver.accept_replication_reply(reply, protocol);
    assert_eq!(driver.raw_node.raft.term, term);
    assert!(driver.is_leader());
    assert!(!driver
        .raw_node
        .store()
        .replica_control_reader_required()
        .unwrap());
}
