//! An existing learner returns after the owner's delete has left the EC log.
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

async fn missed_delete(compact: bool) -> bool {
    std::env::set_var("NEXUS_EC_WAL_RETENTION", if compact { "2" } else { "128" });
    let founder = Node::new();
    let returning = Node::new();
    let owner = found(&founder, vec![]).await;
    let zone = owner.get_zone(ZONE).unwrap();
    let learner = returning.start(vec![founder.endpoint()]).await;
    join_as_learner(&learner, &returning, &founder, &returning.endpoint()).await;

    let deleted = "/ordinary/deleted-while-offline";
    create(&zone, deleted);
    eventually("learner to observe the original file", || {
        has_key(&learner, deleted)
    })
    .await;
    stop(learner).await;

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
    let retained = has_key(&learner, deleted).await;
    drop(zone);
    stop(learner).await;
    stop(owner).await;
    retained
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_learner_observes_an_offline_delete_after_compaction() {
    assert!(
        !missed_delete(false).await,
        "incremental replay retained the deleted file"
    );
    assert!(
        !missed_delete(true).await,
        "snapshot catch-up retained the deleted file"
    );
}
