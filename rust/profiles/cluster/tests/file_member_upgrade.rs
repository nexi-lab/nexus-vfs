//! Exercise file-format activation across an in-place upgrade of a live member.

mod common;
#[path = "common/raft_member.rs"]
mod raft_member;

use std::{sync::Arc, time::Duration};

use common::Daemon;
use nexus_raft::raft::{RaftError, RaftStorage, StateMachine};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
    ClientConfig, NodeAddress, RaftApiClient, RaftClientPool, TransportError,
};
use nexus_raft::ZoneManager;
use raft_member::Member;

const BOOT_ZONE: &str = "personal";
const ZONE: &str = "rolling-files";
const KEY: &str = "/original";
const TIMEOUT: Duration = Duration::from_secs(45);

async fn client(address: &str, config: &ClientConfig) -> RaftApiClient {
    RaftApiClient::connect(address, config.clone())
        .await
        .unwrap()
        .with_zone_id(ZONE.into())
}

async fn await_local_marker(reader: &mut RaftApiClient, marker: &str) {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let result = reader
                .get_metadata(KEY, ZONE, false)
                .await
                .ok()
                .filter(|response| response.success)
                .and_then(|response| response.result)
                .and_then(|envelope| envelope.result);
            if matches!(result, Some(raft_query_response::Result::GetMetadataResult(row))
                if row.metadata.as_ref().is_some_and(|metadata| metadata.content_id == marker))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("replica did not apply {marker}"));
}

async fn write_marker(writer: &mut RaftApiClient, marker: &str) {
    let result = writer
        .put_metadata(FileMetadata {
            path: KEY.into(),
            zone_id: ZONE.into(),
            content_id: marker.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(result.success, "{result:?}");
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_learner_blocks_stream_delivery_until_its_in_place_upgrade() {
    use nexus_raft::prelude::{Command, CommandResult};
    use nexus_raft::transport::proto::StorageReader;

    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let version = std::process::Command::new(&previous)
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout).unwrap();
    let legacy = version.starts_with("nexusd-cluster v0.8.29-rc.23 ");
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(root.path(), 41, &ca, &key);
    let rolling = Member::new(root.path(), 43, &ca, &key);
    let leader = founder.open_manager();
    let group = leader.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(TIMEOUT));
    let node = group.consensus_node();
    let config = founder.client_config();
    let prefix = kernel::core::stream::wal::wal_stream_prefix("/ordered");
    let seat = "/agents/test/receiver.lock";
    let claim = Command::AcquireExclusiveLease {
        path: seat.into(),
        lock_id: "exclusive".into(),
        ttl_secs: 300,
        holder_info: kernel::kernel::stream_delivery::StreamLease::tag(&[5; 32]),
        now_secs: 0,
    };
    let request = Command::AppendStreamOnce {
        stream_prefix: prefix.clone(),
        request: [7; 32],
        data: b"one frame".to_vec(),
    };
    let codec = StorageReader::StreamDelivery as i32;
    leader.runtime_handle().block_on(async {
        let old = rolling.start(&previous, BOOT_ZONE, TIMEOUT).await;
        rolling.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
        let mut writer = client(&founder.endpoint(), &config).await;
        let mut reader = client(&rolling.endpoint(), &config).await;
        write_marker(&mut writer, "before-refusal").await;
        await_local_marker(&mut reader, "before-refusal").await;
        let info = reader.get_cluster_info().await.unwrap();
        assert_eq!(info.node_id, rolling.id);
        // rc.23 predates reader negotiation. Later peers can answer the
        // negotiation RPC without supporting the new stream log codec.
        if legacy {
            assert!(info.storage_readers.is_none());
        } else {
            let readers = info.storage_readers.as_ref().unwrap();
            assert!(!readers.prepared.contains(&codec));
        }
        let roster = info.config.unwrap();
        assert!(roster.learners.iter().any(|m| m.id == rolling.id));

        // The only voter is current and permits upgrades. An actual released
        // learner must still block entry into the new log format.
        let member = format!("member {}", rolling.id);
        for command in [claim.clone(), request.clone()] {
            let error = node.propose(command).await.unwrap_err();
            assert!(
                matches!(&error, RaftError::ProposalRejected(why) if why.contains(&member)),
                "{error}"
            );
            if !legacy {
                let refusal = format!("{member} did not confirm the StreamDelivery log codec");
                assert!(error.to_string().contains(&refusal), "{error}");
            }
        }
        let held = node.read_linearizable(|sm| sm.get_lock(seat)).await;
        assert!(held.unwrap().unwrap().is_none());
        let before = writer.get_cluster_info().await.unwrap();
        assert!(!before.storage_readers.unwrap().prepared.contains(&codec));
        let tail = node.read_linearizable(|sm| sm.stream_tail(&prefix)).await;
        assert_eq!(tail.unwrap().unwrap(), 0);
        write_marker(&mut writer, "after-refusal").await;
        await_local_marker(&mut reader, "after-refusal").await;
        old.stop().await;

        // Loss of the learner still leaves a voting quorum. It must not
        // turn the same request into an implicit format activation.
        node.propose(claim.clone()).await.unwrap_err();
        let offline = writer.get_cluster_info().await.unwrap();
        assert!(!offline.storage_readers.unwrap().prepared.contains(&codec));
        let held = node.read_linearizable(|sm| sm.get_lock(seat)).await;
        assert!(held.unwrap().unwrap().is_none());
        let reopened = rolling.start(&previous, BOOT_ZONE, TIMEOUT).await;
        let mut reader = client(&rolling.endpoint(), &config).await;
        await_local_marker(&mut reader, "after-refusal").await;
        let reopened_info = reader.get_cluster_info().await.unwrap();
        assert_eq!(reopened_info.node_id, rolling.id);
        assert_eq!(reopened_info.storage_readers, info.storage_readers);
        write_marker(&mut writer, "released-reopen").await;
        await_local_marker(&mut reader, "released-reopen").await;
        reopened.stop().await;

        let upgraded = rolling.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut reader = client(&rolling.endpoint(), &config).await;
        write_marker(&mut writer, "upgraded").await;
        await_local_marker(&mut reader, "upgraded").await;
        let before = reader.get_cluster_info().await.unwrap();
        assert_eq!(before.node_id, rolling.id);
        assert!(!before.storage_readers.unwrap().prepared.contains(&codec));
        let grant = node.propose(claim).await.unwrap();
        assert!(matches!(grant, CommandResult::LockResult(r) if r.acquired));
        let first = node.propose(request.clone()).await.unwrap();
        assert!(matches!(first, CommandResult::Value(offset) if offset == 0u64.to_be_bytes()));
        write_marker(&mut writer, "after-activation").await;
        await_local_marker(&mut reader, "after-activation").await;
        for member in [&mut writer, &mut reader] {
            let info = member.get_cluster_info().await.unwrap();
            assert!(info.storage_readers.unwrap().prepared.contains(&codec));
        }
        upgraded.stop().await;

        let restarted = rolling.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut reader = client(&rolling.endpoint(), &config).await;
        await_local_marker(&mut reader, "after-activation").await;
        let info = reader.get_cluster_info().await.unwrap();
        assert!(info.storage_readers.unwrap().prepared.contains(&codec));
        let replay = node.propose(request).await.unwrap();
        assert!(matches!(replay, CommandResult::StreamReplay(0)));
        let tail = node.read_linearizable(|sm| sm.stream_tail(&prefix)).await;
        assert_eq!(tail.unwrap().unwrap(), 1);
        restarted.stop().await;
    });
    leader.shutdown();
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_learner_must_upgrade_before_file_format_publication() {
    upgrade_member(false);
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn released_voter_must_upgrade_before_file_format_publication() {
    upgrade_member(true);
}

fn upgrade_member(voter: bool) {
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(root.path(), 41, &ca, &key);
    // Prepare the auxiliary voter before the released member refuses the protocol.
    let rolling = Member::new(root.path(), 43, &ca, &key);
    let third = voter.then(|| Member::new(root.path(), 42, &ca, &key));
    let leader_url = founder.endpoint();
    let peer_url = rolling.endpoint();
    let leader = founder.open_manager();
    let group = leader.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(TIMEOUT));
    let rt = leader.runtime_handle();
    let config = ClientConfig {
        tls: leader.registry().shared_tls(),
        ..Default::default()
    };
    let (current, extra) = rt.block_on(async {
        let auxiliary = if let Some(third) = &third {
            let daemon = third.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
            third.join(&leader_url, ZONE, true, TIMEOUT).await;
            Some(daemon)
        } else {
            None
        };
        let old = rolling.start(&previous, BOOT_ZONE, TIMEOUT).await;
        assert_previous_file_query_unsupported(&rolling).await;
        rolling.join(&leader_url, ZONE, true, TIMEOUT).await;
        let mut writer = client(&leader_url, &config).await;
        let mut reader = client(&peer_url, &config).await;
        assert_eq!(writer.get_file_publication().await.unwrap(), None);
        write_marker(&mut writer, "before-upgrade").await;
        await_local_marker(&mut reader, "before-upgrade").await;
        let prior = reader.get_cluster_info().await.unwrap();
        assert_eq!(prior.node_id, rolling.id);
        assert!(prior.storage_readers.is_none(), "the prior release supplies no storage observation");
        let peers = RaftClientPool::with_config(config.clone());
        let mut peer = peers
            .get_node(&NodeAddress::new(rolling.id, peer_url.clone()))
            .await
            .unwrap();
        assert!(matches!(peer.prepare_file_reader(ZONE).await,
            Err(TransportError::Status(status)) if status.code() == tonic::Code::Unimplemented));
        assert_refuses_released_member(&leader, &rolling).await;
        write_marker(&mut writer, "after-refusal").await;
        await_local_marker(&mut reader, "after-refusal").await;
        let mut expected = "after-refusal";
        let mut extra = None;
        if let (Some(third), Some(auxiliary)) = (&third, auxiliary) {
            // Reopen the same learner before promotion so its coordinator can
            // be exercised even if a subsequent election makes it leader.
            let auxiliary = tokio::task::block_in_place(|| {
                reopen(third, auxiliary, &config, "after-refusal")
            });
            let all = [&founder, third, &rolling];
            third.join(&leader_url, ZONE, false, TIMEOUT).await;
            let (leader_now, _, _) = elected(&all, &config).await;
            rolling.join(&leader_now.endpoint(), ZONE, false, TIMEOUT).await;
            let (leader_now, _, mut active) = elected(&all, &config).await;
            let roster = active.get_cluster_info().await.unwrap().config.unwrap();
            let mut voters: Vec<_> = roster.voters.into_iter().map(|v| v.id).collect();
            voters.sort_unstable();
            assert_eq!(voters, [founder.id, third.id, rolling.id]);
            assert!(roster.learners.is_empty() && roster.witnesses.is_empty());
            if leader_now.id == rolling.id {
                assert!(matches!(peer.prepare_file_reader(ZONE).await,
                    Err(TransportError::Status(status)) if status.code() == tonic::Code::Unimplemented));
            } else {
                let coordinator = if leader_now.id == founder.id {
                    &leader
                } else {
                    &auxiliary
                };
                assert_refuses_released_member(coordinator, &rolling).await;
            }
            auxiliary.shutdown_async().await;
            drop(auxiliary);
            let disk = RaftStorage::open(third.data.join(ZONE).join("raft")).unwrap();
            assert!(disk.file_reader_required().unwrap());
            drop(disk);
            let (_, _, mut writer) = elected(&[&founder, &rolling], &config).await;
            write_marker(&mut writer, "old-voter-majority").await;
            await_local_marker(&mut reader, "old-voter-majority").await;
            extra = Some(third.start(common::bin(), BOOT_ZONE, TIMEOUT).await);
            let mut recovered = client(&third.endpoint(), &config).await;
            await_local_marker(&mut recovered, "old-voter-majority").await;
        }
        drop(old);
        if let Some(third) = &third {
            expected = "current-voter-majority";
            let (_, _, mut serving) = elected(&[&founder, third], &config).await;
            write_marker(&mut serving, expected).await;
            let mut remaining = client(&third.endpoint(), &config).await;
            await_local_marker(&mut remaining, expected).await;
        }
        let current = rolling.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut reader = client(&peer_url, &config).await;
        await_local_marker(&mut reader, expected).await;
        let mut online = vec![&founder, &rolling];
        online.extend(third.as_ref());
        let (_, _, mut active) = elected(&online, &config).await;
        write_marker(&mut active, "restarted").await;
        await_local_marker(&mut reader, "restarted").await;
        let info = reader.get_cluster_info().await.unwrap();
        assert_eq!(info.node_id, rolling.id);
        assert!(info.storage_readers.unwrap().prepared.is_empty(), "the upgraded process reopened the original unprepared disk");
        let roster = info.config.unwrap();
        assert!(roster.voters.iter().any(|peer| peer.id == info.leader_id));
        assert_eq!(roster.learners.iter().any(|node| node.id == rolling.id), !voter);
        assert_eq!(roster.voters.iter().any(|node| node.id == rolling.id), voter);
        (current, extra)
    });
    if let Some(third) = third {
        let auxiliary = reopen(&third, extra.unwrap(), &config, "restarted");
        let updated = reopen(&rolling, current, &config, "restarted");
        drop(group);
        let mut members = vec![(&founder, leader), (&third, auxiliary), (&rolling, updated)];
        verify_activation_after_election(&mut members, &rolling, &config);
    } else {
        activate(&leader, &leader_url, &peer_url, &config);
        rt.block_on(current.stop());
        leader.shutdown();
    }
    let store = RaftStorage::open(rolling.data.join(ZONE).join("raft")).unwrap();
    assert!(store.file_reader_required().unwrap());
    let roster = store.initial_state_impl().unwrap().conf_state;
    assert_eq!(roster.learners.contains(&rolling.id), !voter);
    assert_eq!(roster.voters.contains(&rolling.id), voter);
}

fn reopen(
    member: &Member,
    daemon: Daemon,
    config: &ClientConfig,
    marker: &str,
) -> Arc<ZoneManager> {
    drop(daemon);
    let manager = member.open_manager();
    manager
        .get_zone(ZONE)
        .expect("upgraded member retains its zone");
    manager.runtime_handle().block_on(async {
        let mut reader = client(&member.endpoint(), config).await;
        await_local_marker(&mut reader, marker).await;
    });
    manager
}

type RunningMember<'a> = (&'a Member, Arc<ZoneManager>);

async fn assert_previous_file_query_unsupported(member: &Member) {
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(member.tls.clone())),
        ..Default::default()
    };
    let mut previous = RaftApiClient::connect(&member.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id(BOOT_ZONE.into());
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let info = previous.get_cluster_info().await.unwrap();
            assert_eq!(info.node_id, member.id);
            if info.is_leader {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("released personal zone elects its sole voter");
    let error = previous.get_file_publication().await.unwrap_err();
    assert!(
        matches!(error, TransportError::Rpc(ref reason) if reason.contains("Unknown query type")),
        "{error}"
    );
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    let failed = member.confirm_publication(&binary, BOOT_ZONE, uuid::Uuid::now_v7());
    assert!(!failed.status.success() && failed.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("Unknown query"),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
}

async fn assert_refuses_released_member(manager: &ZoneManager, old: &Member) {
    let node = manager.get_zone(ZONE).unwrap().consensus_node();
    let error = node.enable_file_format().await.unwrap_err();
    assert!(
        matches!(error, RaftError::ProposalRejected(ref why) if why.contains(&format!("member {}", old.id))),
        "{error}"
    );
    assert!(!node
        .read_linearizable(|state| state.file_format_enabled())
        .await
        .unwrap()
        .unwrap());
}

/// Return the serving client only after every online endpoint agrees on the
/// leader and term. All subsequent mutations still require their own receipt.
async fn elected<'a>(
    online: &[&'a Member],
    config: &ClientConfig,
) -> (&'a Member, u64, RaftApiClient) {
    tokio::time::timeout(TIMEOUT, async {
        let mut clients = Vec::new();
        for member in online {
            clients.push(client(&member.endpoint(), config).await);
        }
        loop {
            let mut views = Vec::new();
            for (member, client) in online.iter().zip(&mut clients) {
                if let Ok(view) = client.get_cluster_info().await {
                    assert_eq!(view.node_id, member.id);
                    views.push(view);
                }
            }
            if views.len() == online.len() {
                if let Some(index) = views
                    .iter()
                    .position(|view| view.is_leader && view.node_id == view.leader_id)
                {
                    let leader = &views[index];
                    if views
                        .iter()
                        .all(|view| view.leader_id == leader.node_id && view.term == leader.term)
                    {
                        return (online[index], leader.term, clients.swap_remove(index));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("online members agree on their elected coordinator")
}

fn election(online: &[RunningMember<'_>], config: &ClientConfig) -> (usize, u64) {
    let nodes: Vec<_> = online.iter().map(|(member, _)| *member).collect();
    let (member, term, _) = online[0]
        .1
        .runtime_handle()
        .block_on(elected(&nodes, config));
    (
        nodes
            .iter()
            .position(|candidate| candidate.id == member.id)
            .unwrap(),
        term,
    )
}

/// Stop the observed leader, commit on the surviving pair, then prepare with all
/// configured readers online. Reuse the stored Node identities at each restart.
fn verify_activation_after_election(
    members: &mut Vec<RunningMember<'_>>,
    rolling: &Member,
    config: &ClientConfig,
) {
    let (leader, term) = election(members, config);
    let (offline, stopped) = members.remove(leader);
    stopped.shutdown();
    drop(stopped);
    let (elected, new_term) = election(members, config);
    assert!(new_term > term);
    let runtime = members[elected].1.runtime_handle();
    runtime.block_on(async {
        let mut writer = client(&members[elected].0.endpoint(), config).await;
        write_marker(&mut writer, "new-majority").await;
        for (member, _) in members.iter() {
            let mut reader = client(&member.endpoint(), config).await;
            await_local_marker(&mut reader, "new-majority").await;
        }
    });
    let restored = offline.open_manager();
    restored
        .get_zone(ZONE)
        .expect("former leader restores the same zone");
    runtime.block_on(async {
        let mut reader = client(&offline.endpoint(), config).await;
        await_local_marker(&mut reader, "new-majority").await;
    });
    members.push((offline, restored));
    let (coordinator, _) = election(members, config);
    let (member, manager) = &members[coordinator];
    activate(manager, &member.endpoint(), &rolling.endpoint(), config);
    eprintln!("upgraded voters: stopped={} elected={} activated_by={} previous_term={term} elected_term={new_term}", offline.id, members[elected].0.id, member.id);

    let index = members
        .iter()
        .position(|(member, _)| member.id == rolling.id)
        .unwrap();
    let (_, upgraded) = members.remove(index);
    upgraded.shutdown();
    drop(upgraded);
    members[0].1.runtime_handle().block_on(async {
        let daemon = rolling.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut reader = client(&rolling.endpoint(), config).await;
        await_local_marker(&mut reader, "after-activation").await;
        daemon.stop().await;
    });
    for (_, manager) in members.iter() {
        manager.shutdown();
    }
}

fn activate(manager: &ZoneManager, write_url: &str, read_url: &str, config: &ClientConfig) {
    let node = manager.get_zone(ZONE).unwrap().consensus_node();
    manager.runtime_handle().block_on(async {
        let result = node.enable_file_format().await.unwrap();
        assert!(
            matches!(result, nexus_raft::raft::CommandResult::Success),
            "{result:?}"
        );
        assert!(node
            .read_linearizable(|state| state.file_format_enabled())
            .await
            .unwrap()
            .unwrap());
        let mut writer = client(write_url, config).await;
        assert_eq!(
            writer.get_file_publication().await.unwrap(),
            None,
            "enabling the reader format alone must not select file bodies"
        );
        let mut reader = client(read_url, config).await;
        let prepared = reader
            .get_cluster_info()
            .await
            .unwrap()
            .storage_readers
            .unwrap()
            .prepared;
        assert!(
            prepared.contains(&(nexus_raft::transport::proto::StorageReader::FileBodiesV7 as i32))
        );
        write_marker(&mut writer, "after-activation").await;
        await_local_marker(&mut reader, "after-activation").await;
    });
}

#[path = "file_member_upgrade/managed_mount_target.rs"]
mod managed_mount_target;
#[path = "file_member_upgrade/mount_reference_readers.rs"]
mod mount_reference_readers;
#[path = "file_member_upgrade/mount_reference_reconnect.rs"]
mod mount_reference_reconnect;
#[path = "file_member_upgrade/reader_preparation_quorum.rs"]
mod reader_preparation_quorum;

#[path = "file_member_upgrade/parent_mount.rs"]
mod parent_mount;

#[path = "file_member_upgrade/mount_publication.rs"]
mod mount_publication;

#[path = "file_member_upgrade/kernel_mount_withdrawal.rs"]
mod kernel_mount_withdrawal;

#[path = "file_member_upgrade/partial_reader_election.rs"]
mod partial_reader_election;
