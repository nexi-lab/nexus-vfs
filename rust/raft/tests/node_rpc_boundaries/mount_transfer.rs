use super::*;
use nexus_raft::raft::mount_references::{Decision, Operation};
use nexus_raft::transport::proto::{
    queued_mount_transfer::Effect, JournaledMountRequest, MountWithdrawalCall, QueuedMountTransfer,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mount_transfer_checks_transport_role_membership_and_committed_parent_work() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let server = PeerServer::start(reader_preparation::node_tls(&ca, &key, 7)).await;
    let address = server.endpoint.strip_prefix("http://").unwrap();
    let root = server.registry.get_node("root").unwrap();
    assert!(root.wait_for_leader(Duration::from_secs(10)));
    let target = [19; 16];
    let founded = root
        .commit_mount_reference(Operation::Found { target })
        .await
        .unwrap();
    assert_eq!(founded.decision, Decision::Accepted);
    let work = QueuedMountTransfer {
        journal_operation_id: None,
        parent_zone: "root".into(),
        target_zone: "root".into(),
        target_id: target.to_vec(),
        parent_id: vec![37; 16],
        sequence: 1,
        generation: 1,
        effect: Some(Effect::Release(true)),
    };

    let request = JournaledMountRequest {
        parent_zone: work.parent_zone.clone(),
        parent_id: work.parent_id.clone(),
        operation_id: "pending-mount-check".into(),
    };
    let withdrawal = MountWithdrawalCall {
        parent_zone: work.parent_zone.clone(),
        call_id: vec![11; 16],
    };
    let unregistered = reader_preparation::node_tls(&ca, &key, 99);
    for (cert, private_key) in [
        generate_agent_cert("observer", &ca, &key).unwrap(),
        generate_user_replica_cert("replica", "alice", 2, 300, &ca, &key).unwrap(),
        (unregistered.cert_pem, unregistered.key_pem),
    ] {
        let mut client =
            ZoneTransportServiceClient::new(connect(address, &ca, cert, private_key).await);
        assert_eq!(
            client
                .withdraw_mount(withdrawal.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .get_mount_withdrawal(withdrawal.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .confirm_queued_mount(work.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .apply_private_root_mount(work.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .apply_queued_mount(work.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .advance_journaled_mount(request.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(
            client
                .resolve_mount_target(work.clone())
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
    }

    let voter = reader_preparation::node_tls(&ca, &key, 7);
    let mut client =
        ZoneTransportServiceClient::new(connect(address, &ca, voter.cert_pem, voter.key_pem).await);
    assert_eq!(
        client
            .apply_private_root_mount(work.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        client
            .get_mount_withdrawal(withdrawal)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert!(
        !client
            .confirm_queued_mount(work.clone())
            .await
            .unwrap()
            .into_inner()
            .confirmed
    );
    let control = server
        .registry
        .create_zone(
            contracts::CONTROL_ZONE_ID,
            &tokio::runtime::Handle::current(),
        )
        .unwrap();
    control.campaign().await.unwrap();
    assert!(control.wait_for_leader(Duration::from_secs(10)));
    assert_eq!(
        client
            .advance_journaled_mount(request)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(
        client
            .resolve_mount_target(work.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    drop(control);
    let mut malformed = work;
    malformed.effect = None;
    assert_eq!(
        client
            .apply_queued_mount(malformed)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    drop(client);
    drop(root);
    server.shutdown_preserving_storage().await;
}
