use super::*;
use nexus_raft::raft::{
    mount_backup::{MountBackup, MountEnrollment, VerifiedMountParent},
    mount_parent::{Status, VerifiedMountReplica},
    ZonePersistence,
};
const ARCHIVE: &str = "original-archive";

fn cut(disk: &ZonePersistence) -> MountBackup {
    let hash = |path| {
        ring::digest::digest(&ring::digest::SHA256, &std::fs::read(path).unwrap())
            .as_ref()
            .try_into()
            .unwrap()
    };
    MountBackup {
        raft_sha256: hash(RaftStorage::database_path(&disk.raft_path())),
        state_sha256: hash(disk.sm_path()),
    }
}

fn original_target(founder: &Member) -> (Arc<ZoneManager>, MountBackup, uuid::Uuid) {
    let previous = founder.open_manager();
    for zone in [ZONE, ARCHIVE] {
        assert!(previous.create_zone(zone).unwrap().wait_for_leader(TIMEOUT));
    }
    previous.mount(ZONE, "/books", ARCHIVE, false).unwrap();
    previous.shutdown();
    drop(previous);
    let backup = cut(&ZonePersistence::open(&founder.data, ARCHIVE).unwrap());
    let id = uuid::Uuid::now_v7();
    let manager = founder.open_manager();
    let rt = manager.runtime_handle();
    let verified = manager
        .registry()
        .open_verified_mount_target(ARCHIVE, backup, &rt)
        .unwrap();
    assert!(manager.get_zone(ARCHIVE).unwrap().wait_for_leader(TIMEOUT));
    assert_eq!(
        rt.block_on(verified.enroll(id)).unwrap().decision,
        Decision::Accepted
    );
    assert!(manager.get_zone(ZONE).unwrap().wait_for_leader(TIMEOUT));
    (manager, backup, id)
}

async fn hand_back(
    to: &nexus_raft::raft::ZoneConsensus<nexus_raft::raft::FullStateMachine>,
    from: &nexus_raft::raft::ZoneConsensus<nexus_raft::raft::FullStateMachine>,
) -> u64 {
    use raft_proto::eraftpb::{Message, MessageType};
    let mut transfer = Message::default();
    transfer.set_msg_type(MessageType::MsgTransferLeader);
    transfer.from = to.id();
    to.step(transfer).await.unwrap();
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if to.is_leader() && from.leader_id() == Some(to.id()) {
                let read =
                    tokio::time::timeout(Duration::from_secs(2), from.read_linearizable(|_| ()))
                        .await;
                if matches!(read, Ok(Ok(()))) && to.is_leader() && from.leader_id() == Some(to.id())
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the other voter is leader before the replay");
    to.term()
}

#[test]
fn original_voter_can_finish_enrollment_after_a_raft_leadership_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, recovered, peer] = [41, 42, 43].map(|id| Member::new(dir.path(), id, &ca, &key));
    let (manager, target_cut, target_id) = original_target(&founder);
    let config = ClientConfig {
        tls: manager.registry().shared_tls(),
        ..Default::default()
    };
    let rt = manager.runtime_handle();
    let mut running = vec![(&founder, manager.clone())];
    for member in [&recovered, &peer] {
        let daemon = rt.block_on(async {
            let daemon = member.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
            member.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
            let mut writer = client(&founder.endpoint(), &config).await;
            write_marker(&mut writer, "learner").await;
            await_local_marker(&mut client(&member.endpoint(), &config).await, "learner").await;
            daemon
        });
        running.push((member, reopen(member, daemon, &config, "learner")));
    }
    let leader = rt.block_on(async {
        for member in [&recovered, &peer] {
            let (leader, _, _) = active(&running, &config).await;
            member.join(&leader.endpoint(), ZONE, false, TIMEOUT).await;
        }
        let (leader, _, mut writer) = active(&running, &config).await;
        write_marker(&mut writer, "before-recovery").await;
        for (member, _) in &running {
            let mut reader = client(&member.endpoint(), &config).await;
            await_local_marker(&mut reader, "before-recovery").await;
            assert_eq!(
                reader
                    .get_cluster_info()
                    .await
                    .unwrap()
                    .config
                    .unwrap()
                    .voters
                    .len(),
                3
            );
        }
        leader.id
    });
    let index = running
        .iter()
        .position(|(m, _)| m.id != leader && m.id != founder.id)
        .unwrap();
    let (recovered, stopped) = running.remove(index);
    stopped.shutdown();
    drop(stopped);
    let disk = ZonePersistence::open(&recovered.data, ZONE).unwrap();
    let backup = cut(&disk);
    let source =
        VerifiedMountReplica::read(&disk, backup.raft_sha256, backup.state_sha256).unwrap();
    let local = recovered.open_manager();
    let rt = local.runtime_handle();
    let recovered_target = local
        .registry()
        .open_verified_mount_target(ZONE, backup, &rt)
        .unwrap();
    let node = local.registry().get_node(ZONE).unwrap();
    assert!(local.registry().wait_for_zone_leader(ZONE, TIMEOUT));
    let original_leader = manager.registry().get_node(ZONE).unwrap();
    // Reopening can legitimately elect the restored member. Establish the remote
    // leader explicitly so that the next operation must run from a follower.
    rt.block_on(hand_back(&original_leader, &node));
    assert_eq!(node.leader_id(), Some(founder.id));
    let enrollment = Operation::EnrollOriginal {
        target: TARGET,
        backup: backup.commitment(ZONE),
    };
    rt.block_on(async {
        assert!(node
            .read_mount_reference_receipt(enrollment)
            .await
            .unwrap()
            .is_none());
        let id = uuid::Uuid::from_bytes(TARGET);
        let previous_term = node.term();
        let receipt = recovered_target.enroll(id).await.unwrap();
        assert!(node.is_leader() && node.term() > previous_term);
        assert_eq!(receipt.operation, enrollment);
        assert_eq!(receipt.decision, Decision::Accepted);
        let remote_term = hand_back(&original_leader, &node).await;
        assert_eq!(recovered_target.enroll(id).await.unwrap(), receipt);
        assert_eq!(node.leader_id(), Some(original_leader.id()));
        assert_eq!(original_leader.term(), remote_term);
        assert_eq!(
            manager
                .registry()
                .get_node(ZONE)
                .unwrap()
                .read_mount_reference_receipt(enrollment)
                .await
                .unwrap(),
            Some(receipt)
        );
        // The old parent is now a follower. Only a fresh parent reservation needs
        // it to lead. The physical target remains on the independently led group.
        let parent = VerifiedMountParent::resume(
            source,
            local.get_zone(ZONE).unwrap(),
            MountEnrollment::Target(id),
        )
        .await
        .unwrap();
        let target = manager.get_zone(ARCHIVE).unwrap();
        let first = parent
            .adopt("/books", &target, target_id, target_cut)
            .await
            .unwrap();
        assert_eq!(first.status, Status::Mounted);
        assert!(node.is_leader());
        let term = hand_back(&original_leader, &node).await;
        let repeated = parent
            .adopt("/books", &target, target_id, target_cut)
            .await
            .unwrap();
        assert_eq!(repeated.generation, first.generation);
        assert_eq!(repeated.status, Status::Mounted);
        assert_eq!(node.leader_id(), Some(original_leader.id()));
        assert_eq!(original_leader.term(), term);
    });
    local.shutdown();
    manager.shutdown();
}
