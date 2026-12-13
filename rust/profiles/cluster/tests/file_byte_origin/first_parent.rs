//! Establish a mount namespace through the elected parent with the original member set.
use super::{common, generate_zone_ca, volume, Duration, Member};
use crate::voting;
use nexus_raft::transport::proto::{
    zone_transport_service_client::ZoneTransportServiceClient, EstablishMountParentRequest,
};

const ZONE: &str = "sharedzone";
const BUDGET: Duration = Duration::from_secs(60);

async fn parent_commit(member: &Member) -> u64 {
    member
        .operator(BUDGET)
        .await
        .zone_status(ZONE, "")
        .await
        .unwrap()
        .cluster
        .unwrap()
        .commit_index
}

pub(super) async fn request_parent(
    from: &Member,
    to: &Member,
    zone: &str,
) -> Result<Vec<u8>, tonic::Status> {
    let config = lib::transport_primitives::ClientConfig {
        tls: Some(from.tls.clone()),
        ..Default::default()
    };
    let channel = lib::transport_primitives::create_channel(&to.endpoint(), &config)
        .await
        .unwrap();
    let request = EstablishMountParentRequest {
        zone_id: zone.into(),
    };
    Ok(ZoneTransportServiceClient::new(channel)
        .establish_mount_parent(request)
        .await?
        .into_inner()
        .parent_id
        .expect("established parent UUID"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parent_learner_can_request_the_first_mount() {
    use nexus_raft::identity::{load, persist_zone_intent, IdentityZoneRole};
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [leader, learner] = [42, 41].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let binary = common::bin();
    let serving = leader.start(binary, "sharedzone", BUDGET).await;
    std::fs::remove_file(learner.data.join("tls/ca-key.pem")).unwrap();
    let identity = load(&learner.identity).unwrap();
    persist_zone_intent(
        &learner.identity,
        &identity,
        "sharedzone",
        IdentityZoneRole::Learner,
    )
    .unwrap();
    let _learner = learner.discover(binary, &leader, BUDGET).await;

    let mut api = learner.operator(BUDGET).await;
    api.zone_create("library", "create-library", "")
        .await
        .unwrap();
    let mut data = crate::elected_zone(&learner.data, learner.port(), "library").await;
    let target = data
        .mount_identity(nexus_raft::transport::MountAuthority::Target, None)
        .await
        .unwrap()
        .unwrap()
        .to_string();
    let mut parent = crate::elected_zone(&leader.data, leader.port(), "sharedzone").await;
    let membership = parent.get_cluster_info().await.unwrap().config.unwrap();
    assert!(membership
        .learners
        .iter()
        .any(|member| member.id == learner.id));
    let founding = parent.get_mount_parent().await.unwrap().unwrap();
    let before = parent_commit(&leader).await;

    let mut reader = super::published_mount::connect(&leader, &learner, ZONE).await;
    let target_id = uuid::Uuid::parse_str(&target).unwrap();
    assert!(reader
        .published_mount(uuid::Uuid::new_v4(), "/agents/books", 1, target_id)
        .await
        .is_err());
    assert_eq!(parent.get_mount_parent().await.unwrap(), Some(founding));
    assert_eq!(parent_commit(&leader).await, before);

    let outsider = Member::new(tmp.path(), 43, &ca, &key);
    assert_eq!(
        request_parent(&outsider, &leader, "sharedzone")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(parent.get_mount_parent().await.unwrap(), Some(founding));
    assert_eq!(parent_commit(&leader).await, before);

    let grant = api
        .zone_mount_target(
            "sharedzone",
            "/agents/books",
            volume(&target),
            "first-grant",
            "",
        )
        .await
        .unwrap();
    assert_eq!(grant.outcome, "MOUNTED");
    assert_eq!(grant.mount.as_ref().unwrap().i_links_count, 1);
    let published = parent.get_mount_parent().await.unwrap().unwrap();
    assert_eq!(published, founding);
    assert_eq!(
        request_parent(&learner, &leader, "sharedzone")
            .await
            .unwrap(),
        published.as_bytes()
    );
    assert_eq!(
        request_parent(&leader, &learner, "sharedzone")
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    let replay = api
        .zone_mount_target(
            "sharedzone",
            "/agents/books",
            volume(&target),
            "first-grant",
            "",
        )
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount, grant.mount);
    let epoch = super::published_mount::generation(&leader, published, ZONE, "/agents/books").await;
    let observed = reader
        .published_mount(published, "/agents/books", epoch, target_id)
        .await
        .unwrap();
    assert_eq!(observed.zone, "library");
    assert_eq!(observed.subtree, "/");
    drop(serving);
    assert!(reader
        .published_mount(published, "/agents/books", epoch, target_id)
        .await
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_parent_after_election_qualifies_the_configured_members() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [51, 52, 53].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    let founder = a.start(bin, ZONE, BUDGET).await;
    for joiner in [&b, &c] {
        std::fs::remove_file(joiner.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&joiner.identity, ZONE);
    }
    let left = b.discover(bin, &a, BUDGET).await;
    let right = c.discover(bin, &a, BUDGET).await;
    let all = [a.endpoint(), b.endpoint(), c.endpoint()];
    let config = nexus_raft::transport::ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(b.tls.clone())),
        ..Default::default()
    };
    let election = |online| {
        voting::await_endpoints(
            ZONE,
            BUDGET,
            all.iter().cloned().collect(),
            online,
            config.clone(),
        )
    };
    let first = election(all.to_vec()).await;
    let mut live = [(&a, founder), (&b, left), (&c, right)];
    let index = live
        .iter()
        .position(|(member, _)| member.id == first.leader)
        .unwrap();
    live.rotate_left(index);
    let [(retired, daemon), (left, _left), (right, _right)] = live;
    drop(daemon);
    let new = election(vec![left.endpoint(), right.endpoint()]).await;
    assert!(new.term > first.term);
    assert_eq!(new.members, first.members);
    let (leader, follower) = if new.leader == left.id {
        (left, right)
    } else {
        (right, left)
    };
    let mut group = crate::elected_zone(&leader.data, leader.port(), ZONE).await;
    let founding = group.get_mount_parent().await.unwrap().unwrap();
    let before = parent_commit(leader).await;
    let err = request_parent(follower, leader, ZONE).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable, "{err}");
    assert_eq!(group.get_mount_parent().await.unwrap(), Some(founding));
    assert_eq!(parent_commit(leader).await, before);

    let _returned = retired.discover(bin, leader, BUDGET).await;
    let ready = election(all.to_vec()).await;
    let members = [&a, &b, &c];
    let current = members
        .iter()
        .copied()
        .find(|m| m.id == ready.leader)
        .unwrap();
    let mut peers = members.into_iter().filter(|m| m.id != ready.leader);
    let (one, two) = (peers.next().unwrap(), peers.next().unwrap());
    let (first, second) = tokio::join!(
        request_parent(one, current, ZONE),
        request_parent(two, current, ZONE)
    );
    assert!(first.is_ok() || second.is_ok(), "{first:?}, {second:?}");
    let published = group.get_mount_parent().await.unwrap().unwrap();
    assert_eq!(published, founding);
    for (caller, outcome) in [(one, first), (two, second)] {
        let id = match outcome {
            Ok(id) => id,
            Err(reason) => {
                // The driver refuses an overlapping reader selection before submission.
                assert_eq!(reason.code(), tonic::Code::Unavailable, "{reason}");
                assert!(
                    reason.message().contains("pending reader selection"),
                    "{reason}"
                );
                request_parent(caller, current, ZONE).await.unwrap()
            }
        };
        assert_eq!(id, published.as_bytes());
    }
}
