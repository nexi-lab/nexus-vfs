//! The target's Raft group arbitrates grants and retirement across leader loss.
use super::*;
use nexus_raft::raft::mount_references::{Change, Decision, Effect, Operation};

const TARGET: [u8; 16] = [9; 16];

fn transfer(parent: u8, sequence: u64, effect: Effect) -> Operation {
    Operation::Transfer {
        target: TARGET,
        change: Change {
            parent: [parent; 16],
            sequence,
            generation: 1,
            effect,
        },
    }
}

async fn active<'a>(
    members: &[RunningMember<'a>],
    config: &ClientConfig,
) -> (
    &'a Member,
    nexus_raft::raft::ZoneConsensus<nexus_raft::raft::FullStateMachine>,
    RaftApiClient,
) {
    let online: Vec<_> = members.iter().map(|(member, _)| *member).collect();
    let (leader, _, client) = elected(&online, config).await;
    let manager = &members
        .iter()
        .find(|(member, _)| member.id == leader.id)
        .unwrap()
        .1;
    (
        leader,
        manager.get_zone(ZONE).unwrap().consensus_node(),
        client,
    )
}

async fn submit_at_leader(
    members: &[RunningMember<'_>],
    config: &ClientConfig,
    operation: Operation,
) -> (u64, Decision) {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let (leader, node, _) = active(members, config).await;
            match node.commit_mount_reference(operation).await {
                Ok(receipt) => return (leader.id, receipt.decision),
                Err(RaftError::NotLeader { .. }) => tokio::task::yield_now().await,
                Err(error) => panic!("target operation {operation:?}: {error}"),
            }
        }
    })
    .await
    .expect("target group elects a leader and decides the operation")
}

async fn submit(members: &[RunningMember<'_>], config: &ClientConfig, op: Operation) -> Decision {
    submit_at_leader(members, config, op).await.1
}

#[test]
fn managed_mount_target_survives_leader_loss_and_cold_majority() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, second, third] = [41, 42, 43].map(|id| Member::new(dir.path(), id, &ca, &key));
    let manager = founder.open_manager();
    assert!(manager.create_zone(ZONE).unwrap().wait_for_leader(TIMEOUT));
    let config = ClientConfig {
        tls: manager.registry().shared_tls(),
        ..Default::default()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut running = vec![(&founder, manager)];
    for member in [&second, &third] {
        let daemon = runtime.block_on(async {
            let daemon = member.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
            member.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
            let mut writer = client(&founder.endpoint(), &config).await;
            write_marker(&mut writer, "learner").await;
            await_local_marker(&mut client(&member.endpoint(), &config).await, "learner").await;
            daemon
        });
        running.push((member, reopen(member, daemon, &config, "learner")));
    }

    let grant = Effect::Grant { publication: None };
    let close = Operation::Retire {
        target: TARGET,
        operation: [6; 16],
    };
    let lost = runtime.block_on(async {
        for member in [&second, &third] {
            let (leader, _, _) = active(&running, &config).await;
            member.join(&leader.endpoint(), ZONE, false, TIMEOUT).await;
        }
        let (_, _, mut writer) = active(&running, &config).await;
        write_marker(&mut writer, "membership-applied").await;
        for (member, _) in &running {
            let mut reader = client(&member.endpoint(), &config).await;
            await_local_marker(&mut reader, "membership-applied").await;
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
        assert_eq!(
            submit(&running, &config, Operation::Found { target: TARGET }).await,
            Decision::Accepted
        );
        // Stop the actual acknowledging leader before any subsequent proposal or readback.
        let (leader_id, granted) = submit_at_leader(&running, &config, transfer(1, 1, grant)).await;
        assert_eq!(granted, Decision::Accepted);
        leader_id
    });
    let lost = running
        .iter()
        .position(|(member, _)| member.id == lost)
        .unwrap();
    let (_, stopped) = running.remove(lost);
    stopped.shutdown();
    drop(stopped);

    runtime.block_on(async {
        let (leader, _, _) = active(&running, &config).await;
        let follower = running
            .iter()
            .find(|(member, _)| member.id != leader.id)
            .unwrap()
            .1
            .get_zone(ZONE)
            .unwrap()
            .consensus_node();
        assert!(!follower.is_leader());
        let original = transfer(1, 1, grant);
        let observed = follower
            .read_mount_reference_receipt(original)
            .await
            .unwrap()
            .expect("new majority retains the original leader's grant");
        let recovered = follower.commit_mount_reference(original).await.unwrap();
        assert_eq!(observed, recovered);
        assert_eq!(recovered.operation, original);
        assert_eq!(recovered.decision, Decision::Accepted);
        let different = transfer(1, 1, Effect::Release);
        assert!(follower
            .read_mount_reference_receipt(different)
            .await
            .unwrap()
            .is_none());
        assert_eq!(submit(&running, &config, close).await, Decision::InUse);
        assert_eq!(
            submit(&running, &config, transfer(1, 2, Effect::Release)).await,
            Decision::Accepted
        );
        let (granted, retired) = tokio::join!(
            submit(&running, &config, transfer(2, 1, grant)),
            submit(&running, &config, close),
        );
        match (granted, retired) {
            (Decision::Accepted, Decision::InUse) => {
                assert_eq!(
                    submit(&running, &config, transfer(2, 2, Effect::Release)).await,
                    Decision::Accepted
                );
                assert_eq!(submit(&running, &config, close).await, Decision::Accepted);
            }
            (Decision::Closed, Decision::Accepted) => {}
            pair => panic!("inconsistent grant and retirement: {pair:?}"),
        }
    });
    let mut survivors = Vec::new();
    for (member, manager) in running {
        manager.shutdown();
        drop(manager);
        survivors.push(member);
    }
    let mut cold: Vec<_> = survivors
        .into_iter()
        .map(|member| {
            let manager = member.open_manager();
            manager.get_zone(ZONE).unwrap();
            (member, manager)
        })
        .collect();
    runtime.block_on(async {
        assert_eq!(submit(&cold, &config, close).await, Decision::Accepted);
        assert_eq!(
            submit(&cold, &config, transfer(3, 1, grant)).await,
            Decision::Closed
        );
    });
    let (leader, node, _) = runtime.block_on(active(&cold, &config));
    let other = cold
        .iter()
        .position(|(member, _)| member.id != leader.id)
        .unwrap();
    let (_, stopped) = cold.remove(other);
    stopped.shutdown();
    drop(stopped);
    let minority = runtime
        .block_on(async {
            tokio::time::timeout(TIMEOUT, node.read_mount_reference_receipt(close)).await
        })
        .expect("a minority read completes with a barrier error");
    assert!(
        matches!(minority, Err(RaftError::ReadBarrierTimeout)),
        "a lone voter served an old receipt: {minority:?}"
    );
    let refused = runtime
        .block_on(node.commit_mount_reference(transfer(4, 1, grant)))
        .unwrap_err();
    assert!(
        matches!(
            &refused,
            RaftError::NotLeader { .. } | RaftError::ProposalOutcomeUnknown(_)
        ),
        "{refused}"
    );
    for (_, manager) in cold {
        manager.shutdown();
    }
}

pub(super) async fn reopen_public_api(
    member: &Member,
    binary: &str,
) -> (common::Daemon, common::ZoneRuntime) {
    let mut daemon = member.start(binary, BOOT_ZONE, TIMEOUT).await;
    daemon
        .wait_for_log("ZoneRuntimeService live", TIMEOUT)
        .await
        .unwrap();
    (daemon, public_api(member).await)
}

pub(super) async fn public_api(member: &Member) -> common::ZoneRuntime {
    let address: std::net::SocketAddr = member
        .endpoint()
        .strip_prefix("https://")
        .unwrap()
        .parse()
        .unwrap();
    common::ZoneRuntime::dial_tls(
        address.port(),
        &member.tls.ca_pem,
        &member.tls.cert_pem,
        &member.tls.key_pem,
        TIMEOUT,
    )
    .await
}

/// The operator can reach a cold target through the public deprovision RPC.
#[test]
fn managed_mount_target_grant_protects_public_deprovision_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let member = Member::new(dir.path(), 41, &ca, &key);
    let manager = member.open_manager();
    let config = ClientConfig {
        tls: manager.registry().shared_tls(),
        ..Default::default()
    };
    let granted_index = {
        let zone = manager.create_zone(ZONE).unwrap();
        assert!(zone.wait_for_leader(TIMEOUT));
        let node = zone.consensus_node();
        zone.runtime_handle().block_on(async {
            for operation in [
                Operation::Found { target: TARGET },
                transfer(1, 1, Effect::Grant { publication: None }),
            ] {
                assert_eq!(
                    node.commit_mount_reference(operation)
                        .await
                        .unwrap()
                        .decision,
                    Decision::Accepted
                );
            }
            let close = Operation::Retire {
                target: TARGET,
                operation: [7; 16],
            };
            assert_eq!(
                node.commit_mount_reference(close).await.unwrap().decision,
                Decision::InUse
            );
            write_marker(
                &mut client(&member.endpoint(), &config).await,
                "grant-committed",
            )
            .await;
        });
        zone.applied_index()
    };
    manager.shutdown();
    drop(manager);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (_daemon, mut api) = reopen_public_api(&member, common::bin()).await;
        let mut reader = client(&member.endpoint(), &config).await;
        await_local_marker(&mut reader, "grant-committed").await;
        let status = api.zone_status(ZONE, "").await.unwrap();
        assert!(status.cluster.unwrap().applied_index >= granted_index);
        let refusal = api
            .zone_deprovision(ZONE, "protect-outstanding-mount", "")
            .await
            .expect_err("a cold target with a committed grant must retain its replica");
        assert_eq!(refusal.code(), tonic::Code::FailedPrecondition, "{refusal}");
        await_local_marker(&mut reader, "grant-committed").await;
    });
    {
        let manager = member.open_manager();
        let zone = manager.get_zone(ZONE).unwrap();
        assert!(zone.wait_for_leader(TIMEOUT));
        let node = zone.consensus_node();
        let release = zone
            .runtime_handle()
            .block_on(node.commit_mount_reference(transfer(1, 2, Effect::Release)))
            .unwrap();
        assert_eq!(release.decision, Decision::Accepted);
        drop((node, zone));
        manager.shutdown();
    }
    runtime.block_on(async {
        let (_daemon, mut api) = reopen_public_api(&member, common::bin()).await;
        let mut reader = client(&member.endpoint(), &config).await;
        await_local_marker(&mut reader, "grant-committed").await;
        let old = api
            .zone_deprovision(ZONE, "protect-outstanding-mount", "")
            .await
            .unwrap_err();
        assert_eq!(old.code(), tonic::Code::FailedPrecondition);
        assert!(member.data.join(ZONE).is_dir());
        let closed = api
            .zone_deprovision(ZONE, "retire-released-mount", "")
            .await
            .unwrap();
        assert_eq!(closed.outcome, "DEPROVISIONED");
        assert!(
            !member.data.join(ZONE).exists(),
            "retired physical replica remains on disk"
        );
        let replay = api
            .zone_deprovision(ZONE, "retire-released-mount", "")
            .await
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.completed_at_ms, closed.completed_at_ms);
    });
    // Re-found the same logical name in a new physical group, retaining the control store.
    {
        let manager = member.open_manager();
        let zone = manager.create_zone(ZONE).unwrap();
        assert!(zone.wait_for_leader(TIMEOUT));
        let node = zone.consensus_node();
        zone.runtime_handle().block_on(async {
            let founded = node
                .commit_mount_reference(Operation::Found { target: [11; 16] })
                .await
                .unwrap();
            assert_eq!(founded.decision, Decision::Accepted);
            write_marker(
                &mut client(&member.endpoint(), &config).await,
                "replacement",
            )
            .await;
        });
        drop((node, zone));
        manager.shutdown();
    }
    runtime.block_on(async {
        let (_daemon, mut api) = reopen_public_api(&member, common::bin()).await;
        let mut reader = client(&member.endpoint(), &config).await;
        await_local_marker(&mut reader, "replacement").await;
        let status = api.zone_status(ZONE, "").await.unwrap();
        assert!(
            status.cluster.is_some() && status.deletion.is_none(),
            "{status:?}"
        );
        let old = api
            .zone_deprovision(ZONE, "retire-released-mount", "")
            .await
            .unwrap();
        assert!(old.replayed);
        let late = nexus_raft::transport::call_delete_zone(
            &member.endpoint(),
            ZONE,
            true,
            Some(member.tls.clone()),
            10,
        )
        .await
        .expect_err("a name-only peer notification cannot retire the replacement");
        assert!(
            late.to_string().contains("physical mount retirement"),
            "{late}"
        );
        await_local_marker(&mut reader, "replacement").await;
    });
}

#[test]
fn target_quorum_loss_before_deprovision_leaves_the_original_request_retryable() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, peer] = [41, 42].map(|id| Member::new(dir.path(), id, &ca, &key));
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(founder.tls.clone())),
        ..Default::default()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (_daemon, mut api) = reopen_public_api(&founder, common::bin()).await;
        api.zone_create(ZONE, "create-target", "").await.unwrap();
        let peer_daemon = peer.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut target = client(&founder.endpoint(), &config).await;
        write_marker(&mut target, "before-join").await;
        peer.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
        let mut observer = client(&peer.endpoint(), &config).await;
        write_marker(&mut target, "learner").await;
        await_local_marker(&mut observer, "learner").await;
        peer.join(&founder.endpoint(), ZONE, false, TIMEOUT).await;
        write_marker(&mut target, "both-voters").await;
        await_local_marker(&mut observer, "both-voters").await;
        drop((peer_daemon, observer));

        let id = "retire-after-read-recovers";
        let refusal =
            tokio::time::timeout(Duration::from_secs(10), api.zone_deprovision(ZONE, id, ""))
                .await
                .expect("a target without quorum must answer without a client deadline")
                .unwrap_err();
        assert_eq!(refusal.code(), tonic::Code::Unavailable, "{refusal}");
        assert_eq!(
            api.get_zone_operation(id, "").await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert!(api.zone_status(ZONE, "").await.unwrap().deletion.is_none());

        let _restarted = peer.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        await_local_marker(&mut client(&peer.endpoint(), &config).await, "both-voters").await;
        let receipt = tokio::time::timeout(TIMEOUT, async {
            loop {
                match api.zone_deprovision(ZONE, id, "").await {
                    Ok(receipt) => break receipt,
                    Err(status) if status.code() == tonic::Code::Unavailable => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(other) => panic!("failed to retire recovered target: {other}"),
                }
            }
        })
        .await
        .expect("original request completes when the target quorum returns");
        assert_eq!(receipt.outcome, "DEPROVISIONED");
        let replay = api.zone_deprovision(ZONE, id, "").await.unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.completed_at_ms, receipt.completed_at_ms);
    });
}

#[test]
fn original_target_enrollment_follows_new_voters_across_founder_loss() {
    use nexus_raft::raft::{
        mount_backup::MountBackup,
        mount_parent::{Status, VerifiedMountReplica},
        ZonePersistence,
    };
    const PARENT: &str = "catalog";
    const PATH: &str = "/archive";
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, second, third] = [41, 42, 43].map(|id| Member::new(dir.path(), id, &ca, &key));
    let previous = founder.open_manager();
    assert!(previous.create_zone(ZONE).unwrap().wait_for_leader(TIMEOUT));
    assert!(previous
        .create_zone(PARENT)
        .unwrap()
        .wait_for_leader(TIMEOUT));
    previous.mount(PARENT, PATH, ZONE, false).unwrap();
    assert_eq!(
        previous.get_links_count_linearizable(ZONE).unwrap(),
        Some(0)
    );
    let config = ClientConfig {
        tls: previous.registry().shared_tls(),
        ..Default::default()
    };
    previous.runtime_handle().block_on(async {
        write_marker(
            &mut client(&founder.endpoint(), &config).await,
            "before-enrollment",
        )
        .await;
    });
    previous.shutdown();
    drop(previous);

    let disk = ZonePersistence::open(&founder.data, ZONE).unwrap();
    let hash = |p: &std::path::Path| {
        ring::digest::digest(&ring::digest::SHA256, &std::fs::read(p).unwrap())
            .as_ref()
            .try_into()
            .unwrap()
    };
    let backup = MountBackup {
        raft_sha256: hash(&disk.raft_path().join("raft.redb")),
        state_sha256: hash(&disk.sm_path()),
    };
    let catalog = ZonePersistence::open(&founder.data, PARENT).unwrap();
    let catalog = VerifiedMountReplica::read(
        &catalog,
        hash(&catalog.raft_path().join("raft.redb")),
        hash(&catalog.sm_path()),
    )
    .unwrap();
    let manager = founder.open_manager();
    let rt = manager.runtime_handle();
    let verified = manager
        .registry()
        .open_verified_mount_target(ZONE, backup, &rt)
        .unwrap();
    assert!(manager
        .registry()
        .get_node(ZONE)
        .unwrap()
        .wait_for_leader(TIMEOUT));
    let receipt = rt
        .block_on(verified.enroll(uuid::Uuid::from_bytes(TARGET)))
        .unwrap();
    assert_eq!(receipt.decision, Decision::Accepted);
    drop(verified);
    let parent = manager
        .registry()
        .open_verified_mount_parent(catalog, &rt)
        .unwrap();
    assert!(manager.get_zone(PARENT).unwrap().wait_for_leader(TIMEOUT));
    let group = manager.get_zone(ZONE).unwrap();
    let grant = rt
        .block_on(parent.adopt(PATH, &group, uuid::Uuid::from_bytes(TARGET), backup))
        .unwrap();
    assert_eq!(grant.status, Status::Mounted);
    assert_eq!(manager.get_links_count_linearizable(ZONE).unwrap(), Some(1));
    drop((parent, group));

    let mut online = Vec::new();
    for member in [&second, &third] {
        let replica = member.open_manager();
        replica.join_zone(ZONE, true).unwrap();
        rt.block_on(async {
            member.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
            await_local_marker(
                &mut client(&member.endpoint(), &config).await,
                "before-enrollment",
            )
            .await;
            member.join(&founder.endpoint(), ZONE, false, TIMEOUT).await;
            let info = client(&member.endpoint(), &config)
                .await
                .get_cluster_info()
                .await
                .unwrap();
            assert!(info.storage_readers.unwrap().prepared.contains(
                &(nexus_raft::transport::proto::StorageReader::OriginalMountReconciliation as i32)
            ));
            let node = replica.registry().get_node(ZONE).unwrap();
            assert_eq!(
                node.read_mount_reference_receipt(receipt.operation)
                    .await
                    .unwrap(),
                Some(receipt.clone())
            );
        });
        online.push((member, replica));
    }
    manager.shutdown();
    drop(manager);
    let (leader, _) = election(&online, &config);
    assert_eq!(
        online[leader].1.get_links_count_linearizable(ZONE).unwrap(),
        Some(1)
    );
    let rt = online[leader].1.runtime_handle();
    rt.block_on(async {
        let member = online[leader].0;
        let node = online[leader].1.registry().get_node(ZONE).unwrap();
        let mut writer = client(&member.endpoint(), &config).await;
        await_local_marker(&mut writer, "before-enrollment").await;
        write_marker(&mut writer, "after-founder-loss").await;
        assert_eq!(
            node.read_mount_reference_receipt(receipt.operation)
                .await
                .unwrap(),
            Some(receipt)
        );
        assert_eq!(
            node.commit_mount_reference(Operation::Retire {
                target: TARGET,
                operation: [6; 16]
            })
            .await
            .unwrap()
            .decision,
            Decision::OriginalReferencesUnresolved
        );
        await_local_marker(
            &mut client(&online[1 - leader].0.endpoint(), &config).await,
            "after-founder-loss",
        )
        .await;
    });
    for (_, manager) in online {
        manager.shutdown();
    }
}

#[test]
fn original_voter_can_finish_enrollment_after_a_raft_leadership_transfer() {
    use nexus_raft::raft::{mount_backup::MountBackup, RaftStorage, ZonePersistence};
    use raft_proto::eraftpb::{Message, MessageType};
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, recovered, peer] = [41, 42, 43].map(|id| Member::new(dir.path(), id, &ca, &key));
    let manager = founder.open_manager();
    assert!(manager.create_zone(ZONE).unwrap().wait_for_leader(TIMEOUT));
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
    let hash = |path| {
        ring::digest::digest(&ring::digest::SHA256, &std::fs::read(path).unwrap())
            .as_ref()
            .try_into()
            .unwrap()
    };
    let backup = MountBackup {
        raft_sha256: hash(RaftStorage::database_path(&disk.raft_path())),
        state_sha256: hash(disk.sm_path()),
    };
    let local = recovered.open_manager();
    let rt = local.runtime_handle();
    let recovered_target = local
        .registry()
        .open_verified_mount_target(ZONE, backup, &rt)
        .unwrap();
    let node = local.registry().get_node(ZONE).unwrap();
    assert!(local.registry().wait_for_zone_leader(ZONE, TIMEOUT));
    // Restart can elect the recovered voter. Establish a remote leader for this trial.
    let founder_node = manager.registry().get_node(ZONE).unwrap();
    rt.block_on(async {
        let mut transfer = Message::default();
        transfer.set_msg_type(MessageType::MsgTransferLeader);
        transfer.from = founder_node.id();
        founder_node.step(transfer).await.unwrap();
        tokio::time::timeout(TIMEOUT, async {
            loop {
                if founder_node.is_leader() && node.leader_id() == Some(founder.id) {
                    let read = tokio::time::timeout(
                        Duration::from_secs(2),
                        node.read_linearizable(|_| ()),
                    )
                    .await;
                    if matches!(read, Ok(Ok(())))
                        && founder_node.is_leader()
                        && node.leader_id() == Some(founder.id)
                    {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the restored voter observes the remote leader");
    });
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
        let receipt = match recovered_target.enroll(id).await {
            Ok(receipt) => receipt,
            Err(RaftError::NotLeader { .. }) => {
                eprintln!("original voter declined fresh enrollment while another voter led");
                assert!(node
                    .read_mount_reference_receipt(enrollment)
                    .await
                    .unwrap()
                    .is_none());
                let mut transfer = Message::default();
                transfer.set_msg_type(MessageType::MsgTransferLeader);
                transfer.from = node.id();
                node.step(transfer).await.unwrap();
                tokio::time::timeout(TIMEOUT, async {
                    while !node.is_leader() {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .expect("current leader hands off to the authenticated recovered voter");
                recovered_target.enroll(id).await.unwrap()
            }
            Err(error) => panic!("original voter enrollment failed: {error}"),
        };
        assert_eq!(receipt.operation, enrollment);
        assert_eq!(receipt.decision, Decision::Accepted);
        assert_eq!(recovered_target.enroll(id).await.unwrap(), receipt);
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
    });
    local.shutdown();
    manager.shutdown();
}
