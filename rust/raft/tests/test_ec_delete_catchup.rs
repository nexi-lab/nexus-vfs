//! Metadata deletion and independent writes across an EC learner's absence.
#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "common/zone_cluster.rs"]
mod zone_cluster;

use nexus_raft::transport::proto::nexus::core::FileMetadata;
use nexus_raft::{Consistency, ZoneHandle};
use prost::Message;
use zone_cluster::{
    consensus, eventually, found, has_key, join_as_learner, restart_member, stop, Node, ZONE,
};

fn create(zone: &ZoneHandle, path: &str) -> u64 {
    let value = FileMetadata {
        path: path.into(),
        version: 1,
        ..Default::default()
    };
    tokio::task::block_in_place(|| zone.set_metadata(path, value.encode_to_vec(), Consistency::Ec))
        .expect("owner accepts the EC write")
        .expect("EC write returns its sequence")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Incremental,
    CompactedDelete,
    RestartedWriter,
}

async fn missed_delete(recovery: Recovery) -> bool {
    let compact = recovery == Recovery::CompactedDelete;
    std::env::set_var("NEXUS_EC_WAL_RETENTION", if compact { "2" } else { "128" });
    let founder = Node::new();
    let returning = Node::new();
    let owner = found(&founder, vec![]).await;
    let zone = owner.get_zone(ZONE).unwrap();
    let learner = returning.start(vec![founder.endpoint()]).await;
    join_as_learner(&learner, &returning, &founder, &returning.endpoint()).await;

    let deleted = "/ordinary/deleted-while-offline";
    let original_seq = create(&zone, deleted);
    eventually("learner to observe the original file", || {
        has_key(&learner, deleted)
    })
    .await;
    drop(zone);
    let independent = "/ordinary/created-on-the-learner";
    let owner = if recovery == Recovery::RestartedWriter {
        eventually(
            "the acknowledged original create to leave the WAL",
            || async { consensus(&owner).ec_wal_bounds().unwrap().0 > original_seq },
        )
        .await;
        stop(owner).await;
        create(&learner.get_zone(ZONE).unwrap(), independent);
        assert!(has_key(&learner, independent).await);
        stop(learner).await;
        let owner = restart_member(&founder, vec![]).await;
        assert!(!has_key(&owner, independent).await);
        owner
    } else {
        stop(learner).await;
        owner
    };
    let zone = owner.get_zone(ZONE).unwrap();
    let delete_seq = tokio::task::block_in_place(|| zone.delete_metadata(deleted, Consistency::Ec))
        .expect("owner accepts the EC delete")
        .expect("EC delete returns its sequence");
    assert!(!has_key(&owner, deleted).await);
    let first_later = create(&zone, "/ordinary/later-0");
    for i in 1..16 {
        create(&zone, &format!("/ordinary/later-{i}"));
    }
    if compact {
        eventually(
            "the deletion and first later write to leave the WAL",
            || async { consensus(&owner).ec_wal_bounds().unwrap().0 > first_later },
        )
        .await;
    } else {
        assert!(consensus(&owner).ec_wal_bounds().unwrap().0 <= delete_seq);
    }

    let learner = restart_member(&returning, vec![founder.endpoint()]).await;
    eventually(
        "the learner to acknowledge through the last write",
        || async {
            let (first, next) = consensus(&owner).ec_wal_bounds().unwrap();
            first == next
                && has_key(&learner, "/ordinary/later-0").await
                && has_key(&learner, "/ordinary/later-15").await
        },
    )
    .await;
    if recovery == Recovery::RestartedWriter {
        eventually(
            "both original disks to retain the learner's independent write",
            || async { has_key(&learner, independent).await && has_key(&owner, independent).await },
        )
        .await;
    }
    let retained = has_key(&learner, deleted).await;
    drop(zone);
    stop(learner).await;
    stop(owner).await;
    retained
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_learner_observes_an_offline_delete_after_compaction() {
    let incremental = missed_delete(Recovery::Incremental).await;
    let compacted_delete = missed_delete(Recovery::CompactedDelete).await;
    let restarted_writer = missed_delete(Recovery::RestartedWriter).await;
    assert_eq!(
        (incremental, compacted_delete, restarted_writer),
        (false, false, false),
        "deleted file still visible after incremental, compacted-delete or restarted-writer recovery"
    );
}
