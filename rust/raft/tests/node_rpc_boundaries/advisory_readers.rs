//! One leader prepares real disks across voting, learner and witness roles.
use super::member_preparation::{leader, routes};
use super::reader_preparation::{node_tls, pool};
use super::replica_transport::RunningNode;
use super::*;
use nexus_raft::{
    raft::{CommandResult, FullStateMachine, RaftStorage, StateMachine},
    transport::{NodeAddress, TransportError},
};
use raft::eraftpb::ConfChangeType;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_current_leader_prepares_all_roles_without_activating_grants() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = RunningNode::start(1, node_tls(&ca, &key, 1)).await;
    let learner = RunningNode::start(2, node_tls(&ca, &key, 2)).await;
    let zone = "advisory-preparation";
    let runtime = tokio::runtime::Handle::current();
    let peer = learner.registry.join_zone(zone, false, &runtime).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let address = common::node_bind_addr();
    let tls = node_tls(&ca, &key, 3);
    let mut registry = WitnessZoneRegistry::new(dir.path().to_owned(), 3, Some(tls.clone()));
    registry.set_peers(vec![NodeAddress::new(
        1,
        format!("http://{}", founder.address),
    )]);
    registry.set_self_address(format!("http://{address}"));
    let registry = Arc::new(registry);
    let witness = registry.auto_join_zone(zone, &runtime).unwrap();
    let server = RaftWitnessServer::new(
        registry.clone(),
        ServerConfig {
            bind_address: address.parse().unwrap(),
            tls: Some(tls),
            ..Default::default()
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    listener_ready(&address).await;
    let mut node = leader(&founder, zone, &[2]).await;
    assert!(founder
        .registry
        .learn_peer_address(zone, 2, &learner.address));
    node.propose_conf_change(ConfChangeType::AddNode, 3, address.as_bytes().to_vec())
        .await
        .unwrap();
    let seat = "/receiver";
    let owner = "original";
    let now = FullStateMachine::now();
    let grant = node
        .propose(Command::AcquireLock {
            path: seat.into(),
            lock_id: owner.into(),
            max_holders: 1,
            ttl_secs: 600,
            now_secs: now,
            holder_info: "receiver".into(),
        })
        .await
        .unwrap();
    let CommandResult::LockResult(grant) = grant else {
        panic!("expected an advisory grant");
    };
    assert!(grant.acquired);
    assert_eq!(grant.holders.len(), 1);
    let cut = node.applied_index();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let (learner_applied, witness_applied) = tokio::join!(
        peer.await_applied(cut, deadline),
        witness.await_applied(cut, deadline)
    );
    assert_eq!((learner_applied, witness_applied), (Ok(()), Ok(())));
    let clients = pool(node_tls(&ca, &key, 1));
    node.set_forward_ctx(
        clients.clone(),
        routes(1, &[(2, 2, &learner.address), (3, 3, &address)]),
        zone.into(),
    );
    let dest = NodeAddress::new(3, format!("http://{address}"));
    let follower_clients = pool(node_tls(&ca, &key, 2));
    let mut follower = follower_clients.get_node(&dest).await.unwrap();
    let mut current = clients.get_node(&dest).await.unwrap();
    for refusal in [
        follower
            .prepare_advisory_lease_reader(zone, node.term())
            .await
            .unwrap_err(),
        current
            .prepare_advisory_lease_reader(zone, node.term() - 1)
            .await
            .unwrap_err(),
    ] {
        assert!(
            matches!(refusal, TransportError::Status(ref status)
            if status.code() == tonic::Code::FailedPrecondition && status.message().contains("current leader and term")),
            "{refusal:?}"
        );
    }
    let image = node.with_state_machine(|s| s.snapshot().unwrap()).await;
    for _ in 0..2 {
        assert_eq!(
            node.prepare_advisory_lease_members()
                .await
                .unwrap()
                .member_ids(),
            vec![1, 2, 3]
        );
    }
    node.propose(Command::ExtendLock {
        path: seat.into(),
        lock_id: owner.into(),
        new_ttl_secs: 900,
        now_secs: now,
    })
    .await
    .unwrap();
    let renewed = node
        .with_state_machine(|s| s.get_lock(seat).unwrap())
        .await
        .unwrap();
    assert_eq!(renewed.holders.len(), 1);
    assert_eq!(renewed.holders[0].lock_id, owner);
    assert_eq!(renewed.holders[0].acquired_at, grant.holders[0].acquired_at);
    assert!(renewed.holders[0].expires_at > grant.holders[0].expires_at);
    assert!(!image.starts_with(&u64::MAX.to_le_bytes()));
    assert!(!node
        .with_state_machine(|s| s.snapshot().unwrap())
        .await
        .starts_with(&u64::MAX.to_le_bytes()));
    drop((
        node,
        peer,
        witness,
        current,
        follower,
        clients,
        follower_clients,
    ));
    let founder_disk = founder.stop().await;
    let learner_disk = learner.stop().await;
    stop.send(()).unwrap();
    task.await.unwrap();
    registry.shutdown().released().await;
    drop(registry);
    for original in [founder_disk, learner_disk, dir] {
        let disk = RaftStorage::open(original.path().join(zone).join("raft")).unwrap();
        assert!(disk.advisory_lease_reader_required().unwrap());
        assert!(!disk.replica_control_reader_required().unwrap());
    }
}
