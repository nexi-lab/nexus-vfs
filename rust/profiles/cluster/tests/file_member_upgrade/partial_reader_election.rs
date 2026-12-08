use super::*;
use nexus_raft::transport::call_join_zone_rpc;
use raft_proto::eraftpb::{Message, MessageType};

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_learner_can_rejoin_after_failed_target_founding_and_leadership_transfer() {
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let first = Member::new(directory.path(), 41, &ca, &key);
    let second = Member::new(directory.path(), 42, &ca, &key);
    let previous_member = Member::new(directory.path(), 43, &ca, &key);
    let owner = first.open_manager();
    let candidate = second.open_manager();
    let zone = owner.create_zone(ZONE).unwrap();
    assert!(zone.wait_for_leader(TIMEOUT));
    let peer = candidate.join_zone(ZONE, true).unwrap();
    let config = ClientConfig {
        tls: owner.registry().shared_tls(),
        ..Default::default()
    };
    let journey = async {
        let old = previous_member.start(&previous, BOOT_ZONE, TIMEOUT).await;
        let members = [&first, &second, &previous_member];
        second.join(&first.endpoint(), ZONE, true, TIMEOUT).await;
        previous_member
            .join(&first.endpoint(), ZONE, true, TIMEOUT)
            .await;
        second.join(&first.endpoint(), ZONE, false, TIMEOUT).await;
        let (initial, term, mut writer) = elected(&members, &config).await;
        let (initial_handle, next, next_handle) = if initial.id == first.id {
            (&zone, &second, &peer)
        } else {
            (&peer, &first, &zone)
        };
        let next_node = next_handle.consensus_node();
        let mut old_reader = client(&previous_member.endpoint(), &config).await;
        write_marker(&mut writer, "agreed").await;
        await_local_marker(&mut old_reader, "agreed").await;
        previous_member
            .join(&initial.endpoint(), ZONE, true, TIMEOUT)
            .await;
        let refused = initial_handle
            .consensus_node()
            .commit_mount_reference(nexus_raft::raft::mount_references::Operation::Found {
                target: [9; 16],
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, RaftError::ProposalRejected(message) if message.contains("43")
            && message.contains(&tonic::Code::Unimplemented.to_string())),
            "{refused}"
        );
        let untouched = writer
            .get_cluster_info()
            .await
            .unwrap()
            .storage_readers
            .unwrap()
            .prepared;
        let prepared = client(&next.endpoint(), &config)
            .await
            .get_cluster_info()
            .await
            .unwrap()
            .storage_readers
            .unwrap()
            .prepared;
        assert!(untouched.is_empty());
        assert_eq!(
            prepared,
            [nexus_raft::transport::proto::StorageReader::ManagedMountTargetV1 as i32]
        );
        previous_member
            .join(&initial.endpoint(), ZONE, true, TIMEOUT)
            .await;
        let before = writer.get_cluster_info().await.unwrap().config.unwrap();
        let mut transfer = Message::default();
        transfer.set_msg_type(MessageType::MsgTransferLeader);
        transfer.from = next.id;
        transfer.to = initial.id;
        initial_handle
            .consensus_node()
            .step(transfer)
            .await
            .unwrap();
        tokio::time::timeout(TIMEOUT, async {
            while !next_node.is_leader() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("target voter elected");
        let (now, new_term, mut writer) = elected(&members, &config).await;
        assert_eq!(now.id, next.id);
        assert!(new_term > term);
        write_marker(&mut writer, "new-leader-quorum").await;
        await_local_marker(&mut old_reader, "new-leader-quorum").await;
        assert!(!next_node
            .read_linearizable(|state| state.mount_target_initialized().unwrap())
            .await
            .unwrap());
        assert_eq!(
            writer.get_cluster_info().await.unwrap().config.unwrap(),
            before
        );
        let reply = call_join_zone_rpc(
            &now.endpoint(),
            ZONE,
            previous_member.id,
            previous_member.endpoint().trim_start_matches("https://"),
            true,
            Some(previous_member.tls.clone()),
            8,
        )
        .await
        .unwrap();
        assert!(
            reply.success,
            "learner {} read the write in term {new_term} after the failed format change in term {term}, but JoinZone returned {reply:?}",
            previous_member.id,
        );
        drop(old);
    };
    owner.runtime_handle().block_on(journey);
    drop((zone, peer));
    candidate.shutdown();
    owner.shutdown();
}
