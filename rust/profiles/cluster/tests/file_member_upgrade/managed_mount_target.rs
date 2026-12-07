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

async fn submit(
    members: &[RunningMember<'_>],
    config: &ClientConfig,
    operation: Operation,
) -> Decision {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let (_, node, _) = active(members, config).await;
            match node.commit_mount_reference(operation).await {
                Ok(receipt) => return receipt.decision,
                Err(RaftError::NotLeader { .. }) => tokio::task::yield_now().await,
                Err(error) => panic!("target operation {operation:?}: {error}"),
            }
        }
    })
    .await
    .expect("target group elects a leader and decides the operation")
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
        assert_eq!(
            submit(&running, &config, Operation::Found { target: TARGET }).await,
            Decision::Accepted
        );
        assert_eq!(
            submit(&running, &config, transfer(1, 1, grant)).await,
            Decision::Accepted
        );
        let (leader, _, mut writer) = active(&running, &config).await;
        write_marker(&mut writer, "grant-committed").await;
        for (member, _) in &running {
            let mut reader = client(&member.endpoint(), &config).await;
            await_local_marker(&mut reader, "grant-committed").await;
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
    let lost = running
        .iter()
        .position(|(member, _)| member.id == lost)
        .unwrap();
    let (_, stopped) = running.remove(lost);
    stopped.shutdown();
    drop(stopped);

    runtime.block_on(async {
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
        let (_, _, mut writer) = active(&running, &config).await;
        write_marker(&mut writer, "retired").await;
        for (member, _) in &running {
            await_local_marker(&mut client(&member.endpoint(), &config).await, "retired").await;
        }
    });
    let mut survivors = Vec::new();
    for (member, manager) in running {
        manager.shutdown();
        drop(manager);
        survivors.push(member);
    }
    let cold: Vec<_> = survivors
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
    for (_, manager) in cold {
        manager.shutdown();
    }
}
