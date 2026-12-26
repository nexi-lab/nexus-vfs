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

/// A cluster's upgrade can leave the control group's leader on the released
/// daemon while a member runs this build. That leader orders journal rows and
/// reads no zone operation. Each step of a request through the member reaches
/// it in the form it reads: the claim, the renewal of a request that stopped,
/// the completion and the replay. The leader reads the record that results.
/// The member then deletes the zone: the leader drops its replica when it is
/// told, reports the deletion and replays the member's receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_member_on_this_build_settles_its_requests_under_a_released_leader() {
    use nexus_raft::transport::generate_zone_ca;

    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b] = [41, 42].map(|id| Member::new(home.path(), id, &ca, &key));
    std::fs::remove_file(b.data.join("tls/ca-key.pem")).unwrap();
    let _leader = a.start(&released, "discovery", BUDGET).await;
    let mut leader = a.operator(BUDGET).await;
    let _member = b.discover(common::bin(), &a, BUDGET).await;
    let mut member = b.operator(BUDGET).await;

    // No leader admits a join of a zone that does not exist. The claim stays.
    let join = "join-under-a-released-leader";
    let early = member.zone_join(ZONE, true, join, "").await.unwrap_err();
    assert_eq!(early.code(), Code::Unavailable, "{early}");
    let claim = leader.get_zone_operation(join, "").await.unwrap();
    assert_eq!(claim.status, "PENDING");

    // The same request renews its claim and completes once the zone exists.
    let created = leader.zone_create(ZONE, OP, "").await.unwrap();
    assert_eq!(created.outcome, "CREATED");
    let joined = member.zone_join(ZONE, true, join, "").await.unwrap();
    assert_eq!(joined.outcome, "JOINED");
    let mut replay = member.zone_join(ZONE, true, join, "").await.unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, joined);
    let mut hashes = Vec::new();
    for operator in [&mut leader, &mut member] {
        let record = operator.get_zone_operation(join, "").await.unwrap();
        assert_eq!(record.status, "COMPLETED");
        assert_eq!(record.receipt.as_ref(), Some(&joined));
        hashes.push(record.request_hash);
    }
    assert_eq!(hashes[0], hashes[1]);

    let delete = "delete-under-a-released-leader";
    let replicas = [&a, &b].map(|holder| (holder.id, holder.data.join(ZONE).join("raft")));
    for (holder, replica) in &replicas {
        assert!(replica.exists(), "member {holder} holds a replica");
    }
    let deleted = member.zone_deprovision(ZONE, delete, "").await.unwrap();
    assert_eq!(deleted.outcome, "DEPROVISIONED");
    for (holder, replica) in &replicas {
        tokio::time::timeout(BUDGET, async {
            while replica.exists() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("member {holder} keeps its replica"));
    }
    let mut replay = leader.zone_deprovision(ZONE, delete, "").await.unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, deleted);
    for operator in [&mut leader, &mut member] {
        let status = operator.zone_status(ZONE, "").await.unwrap();
        assert_eq!(status.presence(), super::Presence::Deleted, "{status:?}");
    }
}

/// A join asks the members of the cluster. The node that founded the cluster
/// has no seed address, and the seed of another member does not hold every
/// zone. Each reaches the member that founded the zone among the members of
/// the control zone, and that member's group names both as its learners.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_is_joined_through_the_members_of_the_cluster() {
    use nexus_raft::transport::{generate_zone_ca, RaftApiClient};

    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [41, 42, 43].map(|id| Member::new(home.path(), id, &ca, &key));
    for peer in [&b, &c] {
        std::fs::remove_file(peer.data.join("tls/ca-key.pem")).unwrap();
    }
    let _founder = a.start(common::bin(), "discovery", BUDGET).await;
    let _owner = b.discover(common::bin(), &a, BUDGET).await;
    let _third = c.discover(common::bin(), &a, BUDGET).await;
    let created = b
        .operator(BUDGET)
        .await
        .zone_create(ZONE, OP, "")
        .await
        .unwrap();
    assert_eq!(created.outcome, "CREATED");

    // The third member's only seed is the founder, which does not hold the
    // zone. The founder has no seed.
    for (member, operation) in [(&c, "the-third-learns"), (&a, "the-founder-learns")] {
        let joined = member
            .operator(BUDGET)
            .await
            .zone_join(ZONE, true, operation, "")
            .await
            .unwrap_or_else(|refusal| panic!("member {}: {refusal}", member.id));
        assert_eq!(joined.outcome, "JOINED", "member {}", member.id);
    }

    let group = RaftApiClient::connect(&b.endpoint(), b.client_config())
        .await
        .unwrap()
        .with_zone_id(ZONE.into())
        .get_cluster_info()
        .await
        .unwrap();
    assert!(group.is_leader, "the member that founded the zone leads it");
    let config = group.config.unwrap();
    let voters: Vec<u64> = config.voters.iter().map(|node| node.id).collect();
    let mut learners: Vec<u64> = config.learners.iter().map(|node| node.id).collect();
    learners.sort_unstable();
    assert_eq!(voters, [b.id]);
    assert_eq!(learners, [a.id, c.id]);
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
