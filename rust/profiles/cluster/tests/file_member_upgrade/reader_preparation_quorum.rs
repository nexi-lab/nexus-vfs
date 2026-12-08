use super::*;
use nexus_raft::transport::{call_join_zone_rpc, proto::StorageReader};

async fn observed(member: &Member, config: &ClientConfig) -> Vec<i32> {
    client(&member.endpoint(), config)
        .await
        .get_cluster_info()
        .await
        .unwrap()
        .storage_readers
        .unwrap()
        .prepared
}

#[test]
fn disk_preparation_for_configured_and_joining_learners_requires_quorum() {
    let directory = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let first = Member::new(directory.path(), 41, &ca, &key);
    let second = Member::new(directory.path(), 43, &ca, &key);
    let learner = Member::new(directory.path(), 40, &ca, &key);
    let joining = Member::new(directory.path(), 44, &ca, &key);
    let owner = first.open_manager();
    let other = second.open_manager();
    let replica = learner.open_manager();
    let new_replica = joining.open_manager();
    let group = owner.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(TIMEOUT));
    other.join_zone(ZONE, true).unwrap();
    replica.join_zone(ZONE, true).unwrap();
    new_replica.join_zone(ZONE, true).unwrap();
    let config = ClientConfig {
        tls: owner.registry().shared_tls(),
        ..Default::default()
    };
    owner.runtime_handle().block_on(async {
        second.join(&first.endpoint(), ZONE, true, TIMEOUT).await;
        learner.join(&first.endpoint(), ZONE, true, TIMEOUT).await;
        second.join(&first.endpoint(), ZONE, false, TIMEOUT).await;
    });
    let mut voters = vec![(&first, owner), (&second, other)];
    let (leader_index, _) = election(&voters, &config);
    let (leader, manager) = voters.swap_remove(leader_index);
    let (offline, stopped) = voters.pop().unwrap();
    let node = manager.get_zone(ZONE).unwrap().consensus_node();
    let runtime = manager.runtime_handle();
    runtime.block_on(async {
        let mut writer = client(&leader.endpoint(), &config).await;
        node.enable_file_format().await.unwrap();
        write_marker(&mut writer, "two-voters-and-learner").await;
        for member in [offline, &learner] {
            await_local_marker(
                &mut client(&member.endpoint(), &config).await,
                "two-voters-and-learner",
            )
            .await;
        }
    });
    drop(group);
    stopped.shutdown();
    drop(stopped);
    runtime.block_on(async {
        let files = [StorageReader::FileBodiesV7 as i32];
        assert_eq!(observed(&learner, &config).await, files);
        assert!(observed(&joining, &config).await.is_empty());
        let leader_url = leader.endpoint();
        let join_url = joining.endpoint();
        let prepare = node.prepare_mount_reference_members();
        let admit = call_join_zone_rpc(
            &leader_url,
            ZONE,
            joining.id,
            join_url.trim_start_matches("https://"),
            true,
            Some(joining.tls.clone()),
            8,
        );
        let (preparation, admission) = tokio::join!(prepare, admit);
        assert!(preparation.is_err());
        assert!(!admission.unwrap().success);
        assert_eq!(observed(&learner, &config).await, files);
        assert!(observed(&joining, &config).await.is_empty());
        assert!(!node.membership().await.unwrap().is_learner(joining.id));
    });
    let restored = offline.open_manager();
    restored.get_zone(ZONE).unwrap();
    runtime.block_on(async {
        let (current, _, mut writer) = elected(&[leader, offline, &learner], &config).await;
        write_marker(&mut writer, "quorum-restored").await;
        let coordinator = if current.id == leader.id {
            &manager
        } else {
            &restored
        };
        assert_eq!(
            coordinator
                .get_zone(ZONE)
                .unwrap()
                .consensus_node()
                .prepare_mount_reference_members()
                .await
                .unwrap(),
            [40, 41, 43]
        );
        assert_eq!(
            observed(&learner, &config).await,
            [
                StorageReader::FileBodiesV7 as i32,
                StorageReader::ManagedMountTargetV1 as i32
            ]
        );
        joining.join(&current.endpoint(), ZONE, true, TIMEOUT).await;
        assert_eq!(
            observed(&joining, &config).await,
            observed(&learner, &config).await
        );
        write_marker(&mut writer, "new-learner").await;
        await_local_marker(
            &mut client(&joining.endpoint(), &config).await,
            "new-learner",
        )
        .await;
    });
    new_replica.shutdown();
    replica.shutdown();
    restored.shutdown();
    manager.shutdown();
}
