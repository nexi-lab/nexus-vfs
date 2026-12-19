//! Check the released full learner's data reader on a reconnect without JoinZone.
use super::*;
use nexus_raft::raft::file_publication_trials::RaftStorageTrait;
use nexus_raft::transport::proto::nexus::raft::{SnapshotChunkRequest, StepBoundary};
use nexus_raft::transport::RaftClient;
use protobuf::Message as _;
use raft_proto::eraftpb::{ConfState, Entry, HardState, Message, MessageType, Snapshot};
use std::{fs, path::PathBuf};

#[derive(Debug, PartialEq)]
struct DurableLog {
    hard: HardState,
    membership: ConfState,
    last: u64,
    last_term: u64,
    snapshot: Snapshot,
}

fn stopped_log(member: &Member) -> DurableLog {
    let store = RaftStorage::open(member.data.join(ZONE).join("raft")).unwrap();
    let state = store.initial_state_impl().unwrap();
    let last = store.last_index_impl().unwrap();
    DurableLog {
        hard: state.hard_state,
        membership: state.conf_state,
        last,
        last_term: store.term(last).unwrap(),
        snapshot: store.snapshot(0, member.id).unwrap(),
    }
}

async fn require_wire_refusal(peer: &mut RaftClient, message: &Message, reason: &str) {
    for storage_v1 in [false, true] {
        let bytes = message.write_to_bytes().unwrap();
        let result = if storage_v1 {
            peer.step_storage_v1(bytes, ZONE.into(), String::new())
                .await
        } else {
            peer.step_message(bytes, ZONE.into(), String::new()).await
        };
        let error = result.unwrap_err();
        assert!(
            matches!(&error, TransportError::Rpc(text) if text.contains(reason)),
            "{error}"
        );
    }
}

async fn check_append(
    peer: &mut RaftClient,
    mut message: Message,
    prefix: &DurableLog,
    mut entry: Entry,
) {
    message.set_msg_type(MessageType::MsgAppend);
    message.index = prefix.last;
    message.log_term = prefix.last_term;
    message.commit = prefix.hard.commit;
    // A matching empty append exercises the same Node connection and log prefix.
    peer.step_storage_v1(
        message.write_to_bytes().unwrap(),
        ZONE.into(),
        String::new(),
    )
    .await
    .unwrap();
    entry.term = message.term;
    entry.index = message.index + 1;
    message.mut_entries().push(entry);
    require_wire_refusal(peer, &message, "variant index").await;
}

async fn check_snapshot(
    peer: &mut RaftClient,
    mut message: Message,
    prefix: &DurableLog,
    mut image: Snapshot,
) {
    assert!(
        image.get_metadata().index > prefix.last,
        "fixture must advance the learner"
    );
    message.set_msg_type(MessageType::MsgSnapshot);
    image
        .mut_metadata()
        .set_conf_state(prefix.membership.clone());
    image.mut_metadata().term = message.term;
    message.set_snapshot(image);
    let refusal = "unsupported control storage format";
    require_wire_refusal(peer, &message, refusal).await;
    let data = std::mem::take(&mut message.mut_snapshot().data);
    let metadata = message.get_snapshot().get_metadata();
    let mut chunk = SnapshotChunkRequest {
        zone_id: ZONE.into(),
        sender_node_id: message.from,
        boundary: StepBoundary::Legacy as i32,
        snapshot_index: metadata.index,
        snapshot_term: metadata.term,
        total_bytes: data.len() as u64,
        sha256: ring::digest::digest(&ring::digest::SHA256, &data)
            .as_ref()
            .to_vec(),
        ..Default::default()
    };
    for slice in data.chunks(data.len().div_ceil(2)) {
        chunk.data = slice.to_vec();
        let next = peer.snapshot_chunk(chunk.clone()).await.unwrap();
        assert_eq!(next, chunk.offset + slice.len() as u64);
        chunk.offset = next;
    }
    assert_eq!(chunk.offset, chunk.total_bytes);
    chunk.data.clear();
    chunk.message = message.write_to_bytes().unwrap();
    let error = peer.snapshot_chunk(chunk).await.unwrap_err();
    assert!(
        matches!(&error, TransportError::Status(status) if status.code() == tonic::Code::FailedPrecondition && status.message().contains(refusal)),
        "{error}"
    );
}

#[test]
#[ignore = "requires NEXUS_FILE_PRIOR_BINARY and NEXUS_REPLICA_FORMAT_FIXTURES"]
fn released_learner_checks_mount_log_and_snapshot_before_admitting_direct_replication() {
    let binary = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let fixtures = PathBuf::from(std::env::var_os("NEXUS_REPLICA_FORMAT_FIXTURES").unwrap());
    let entry =
        Entry::parse_from_bytes(&fs::read(fixtures.join("mount-entry.pb")).unwrap()).unwrap();
    let image =
        Snapshot::parse_from_bytes(&fs::read(fixtures.join("mount-image.pb")).unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(root.path(), 41, &ca, &key);
    let learner = Member::new(root.path(), 43, &ca, &key);
    let manager = founder.open_manager();
    let group = manager.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(TIMEOUT));
    let config = ClientConfig {
        tls: manager.registry().shared_tls(),
        ..Default::default()
    };
    manager.runtime_handle().block_on(async {
        let old = learner.start(&binary, BOOT_ZONE, TIMEOUT).await;
        learner.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
        let mut writer = client(&founder.endpoint(), &config).await;
        write_marker(&mut writer, "before-reconnect").await;
        await_local_marker(
            &mut client(&learner.endpoint(), &config).await,
            "before-reconnect",
        )
        .await;
        old.stop().await;
    });
    drop(group);
    manager.shutdown();
    drop(manager);
    let before = stopped_log(&learner);
    assert!(before.membership.learners.contains(&learner.id));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let old = learner.start(&binary, BOOT_ZONE, TIMEOUT).await;
        let pool = RaftClientPool::with_config(config.clone());
        let mut peer = pool
            .get_node(&NodeAddress::new(learner.id, learner.endpoint()))
            .await
            .unwrap();
        let message = Message {
            from: founder.id,
            to: learner.id,
            term: before.hard.term,
            ..Default::default()
        };
        check_append(&mut peer, message.clone(), &before, entry).await;
        check_snapshot(&mut peer, message, &before, image).await;
        drop((peer, pool));
        old.stop().await;
    });
    assert_eq!(stopped_log(&learner), before);

    let manager = founder.open_manager();
    assert!(manager.get_zone(ZONE).unwrap().wait_for_leader(TIMEOUT));
    manager.runtime_handle().block_on(async {
        let _old = learner.start(&binary, BOOT_ZONE, TIMEOUT).await;
        let mut reader = client(&learner.endpoint(), &config).await;
        await_local_marker(&mut reader, "before-reconnect").await;
        let mut writer = client(&founder.endpoint(), &config).await;
        write_marker(&mut writer, "after-reconnect").await;
        await_local_marker(&mut reader, "after-reconnect").await;
    });
    manager.shutdown();
}
