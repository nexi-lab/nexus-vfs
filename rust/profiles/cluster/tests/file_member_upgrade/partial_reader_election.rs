use super::*;
use nexus_raft::transport::call_join_zone_rpc;
use raft_proto::eraftpb::{Message, MessageType};

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_learner_can_rejoin_after_failed_target_founding_and_leadership_transfer() {
    repeat_admission_after_election(Qualification::Interrupted);
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn replaced_learner_disk_still_requires_the_completed_format_after_leadership_transfer() {
    repeat_admission_after_election(Qualification::Completed);
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn explicit_selection_preserves_an_earlier_local_requirement_after_a_different_voter_is_elected() {
    repeat_admission_after_election(Qualification::CompletedFromPriorFloor);
}

#[derive(Clone, Copy, PartialEq)]
enum Qualification {
    Interrupted,
    Completed,
    CompletedFromPriorFloor,
}

fn repeat_admission_after_election(history: Qualification) {
    let complete_preparation = history != Qualification::Interrupted;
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
        if history == Qualification::CompletedFromPriorFloor {
            // The previous draft's Node RPC writes a local requirement. This
            // voter has no physical reader marker from the interrupted attempt.
            let pool = RaftClientPool::with_config(config.clone());
            let mut original = pool
                .get_node(&NodeAddress::new(initial.id, initial.endpoint()))
                .await
                .unwrap();
            original.prepare_mount_reference_reader(ZONE).await.unwrap();
            let group = initial_handle
                .consensus_node()
                .read_linearizable(|sm| sm.required_member_readers())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(group, 0);
        }
        let mut selection_index = None;
        let old = if complete_preparation {
            drop(old);
            let original = directory.path().join("original-learner");
            super::mount_reference_readers::copy_stopped_data(&previous_member.data, &original);
            let upgraded = previous_member
                .start(common::bin(), BOOT_ZONE, TIMEOUT)
                .await;
            let mut current = client(&previous_member.endpoint(), &config).await;
            await_local_marker(&mut current, "agreed").await;
            let authority = initial_handle.consensus_node();
            let before = authority.leader_commit_index().await.unwrap();
            assert_eq!(
                authority.prepare_mount_reference_members().await.unwrap(),
                [41, 42, 43]
            );
            let committed = authority.leader_commit_index().await.unwrap();
            assert!(committed > before);
            assert_eq!(
                authority.prepare_mount_reference_members().await.unwrap(),
                [41, 42, 43]
            );
            assert_eq!(authority.leader_commit_index().await.unwrap(), committed);
            selection_index = Some(committed);
            assert_ne!(
                authority
                    .read_linearizable(|sm| sm.required_member_readers())
                    .await
                    .unwrap()
                    .unwrap()
                    & nexus_raft::raft::MemberReader::MountReferences as u16,
                0
            );
            drop((upgraded, current));
            std::fs::rename(
                &previous_member.data,
                directory.path().join("upgraded-learner"),
            )
            .unwrap();
            std::fs::rename(original, &previous_member.data).unwrap();
            previous_member.start(&previous, BOOT_ZONE, TIMEOUT).await
        } else {
            old
        };
        let before = writer.get_cluster_info().await.unwrap().config.unwrap();
        let transfer_to_next = || async {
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
        };
        transfer_to_next().await;
        let (now, new_term, mut writer) = elected(&members, &config).await;
        assert_eq!(now.id, next.id);
        assert!(new_term > term);
        write_marker(&mut writer, "new-leader-quorum").await;
        let mut other_voter = client(&initial.endpoint(), &config).await;
        await_local_marker(&mut other_voter, "new-leader-quorum").await;
        if !complete_preparation {
            await_local_marker(&mut old_reader, "new-leader-quorum").await;
        }
        let required = next_node
            .read_linearizable(|state| state.required_member_readers())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            required & nexus_raft::raft::MemberReader::MountReferences as u16 != 0,
            complete_preparation
        );
        assert!(!next_node
            .read_linearizable(|state| state.mount_target_initialized().unwrap())
            .await
            .unwrap());
        assert_eq!(
            writer.get_cluster_info().await.unwrap().config.unwrap(),
            before
        );
        // A voter may lose its term between the quorum read and JoinZone. Only
        // a real redirect permits another transfer; any reader refusal is final.
        let reply = tokio::time::timeout(TIMEOUT, async {
            loop {
                let reply = call_join_zone_rpc(
                    &next.endpoint(),
                    ZONE,
                    previous_member.id,
                    previous_member.endpoint().trim_start_matches("https://"),
                    true,
                    Some(previous_member.tls.clone()),
                    8,
                )
                .await
                .unwrap();
                if reply.error.as_deref() != Some("not leader") {
                    return reply;
                }
                let (current, current_term, _) = elected(&members, &config).await;
                assert!(current_term >= new_term);
                if current.id == initial.id {
                    transfer_to_next().await;
                }
            }
        })
        .await
        .expect("target voter must finish the rejoin check during its own term");
        if complete_preparation {
            assert!(!reply.success, "restored disk was admitted: {reply:?}");
            assert!(reply
                .error
                .unwrap()
                .contains(&tonic::Code::Unimplemented.to_string()));
        } else {
            assert!(
                reply.success,
                "learner {} read the write in term {new_term} after the failed format change in term {term}, but JoinZone returned {reply:?}",
                previous_member.id,
            );
        }
        drop(old);
        if let Some(selected) = selection_index {
            let store =
                nexus_raft::storage::RedbStore::open(previous_member.data.join(ZONE).join("sm"))
                    .unwrap();
            let state = nexus_raft::raft::FullStateMachine::new(&store).unwrap();
            assert!(
                state.last_applied_index() < selected,
                "the released learner applied the selected format"
            );
        }
    };
    owner.runtime_handle().block_on(journey);
    drop((zone, peer));
    candidate.shutdown();
    owner.shutdown();
}
