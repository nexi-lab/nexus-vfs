use super::{common, raft_member::Member, BUDGET, OP, ZONE};
use std::time::Duration;
use tonic::Code;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "exercises the production takeover grace and requires NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn an_expired_create_cannot_complete_on_an_independent_namesake() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    retry_with_namesake(Some(&released)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_create_can_only_resume_on_its_original_member() {
    retry_with_namesake(None).await;
}

async fn retry_with_namesake(released: Option<&str>) {
    use nexus_raft::transport::generate_zone_ca;

    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [41, 42, 43].map(|id| Member::new(home.path(), id, &ca, &key));
    for peer in [&b, &c] {
        std::fs::remove_file(peer.data.join("tls/ca-key.pem")).unwrap();
    }
    let _founder = a.start(common::bin(), "discovery", BUDGET).await;
    let mut original = a.operator(BUDGET).await;
    let first = original.zone_create(ZONE, OP, "").await.unwrap();
    let voter = b.discover(common::bin(), &a, BUDGET).await;
    let joined = b
        .operator(BUDGET)
        .await
        .zone_join(ZONE, false, "second-voter", "")
        .await
        .unwrap();
    assert_eq!(joined.cluster.unwrap().voter_count, 2);
    let peer = c.discover(common::bin(), &a, BUDGET).await;
    let mut other = c.operator(BUDGET).await;
    let second = other.zone_create(ZONE, "namesake", "").await.unwrap();
    let volume = |receipt: &kernel::kernel::vfs_proto::ZoneReceipt| {
        receipt
            .evidence
            .iter()
            .find(|line| line.starts_with("physical volume "))
            .unwrap()
            .clone()
    };
    assert_ne!(volume(&first), volume(&second));
    drop(voter);
    let pending = "create-on-minority";
    assert_eq!(
        original
            .zone_create(ZONE, pending, "")
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    let claim = other.get_zone_operation(pending, "").await.unwrap();
    assert_eq!(claim.status, "PENDING");
    if released.is_some() {
        tokio::time::sleep(Duration::from_secs(121)).await;
    }
    let denied = other
        .zone_create(ZONE, pending, "")
        .await
        .expect_err("a namesake must not complete the original member's operation");
    assert_eq!(denied.code(), Code::FailedPrecondition, "{denied}");
    assert_eq!(
        original
            .get_zone_operation(pending, "")
            .await
            .unwrap()
            .status,
        "PENDING"
    );
    let _peer = if let Some(bin) = released {
        drop((other, peer));
        let peer = c.discover(bin, &a, BUDGET).await;
        other = c.operator(BUDGET).await;
        assert_eq!(
            other.get_zone_operation(pending, "").await.unwrap().status,
            "PENDING"
        );
        let refused = other.zone_create(ZONE, pending, "").await.unwrap_err();
        assert_eq!(refused.code(), Code::FailedPrecondition, "{refused}");
        assert!(refused.message().contains("different request"), "{refused}");
        assert_eq!(
            original.get_zone_operation(pending, "").await.unwrap(),
            claim
        );
        peer
    } else {
        peer
    };
    let _voter = b.discover(common::bin(), &a, BUDGET).await;
    let completed = original.zone_create(ZONE, pending, "").await.unwrap();
    assert_eq!(volume(&first), volume(&completed));
    let mut replay = other.zone_create(ZONE, pending, "").await.unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, completed);
    let record = other.get_zone_operation(pending, "").await.unwrap();
    assert_eq!(record.request_hash, claim.request_hash);
    assert_eq!(record.receipt.as_ref(), Some(&completed));
}
