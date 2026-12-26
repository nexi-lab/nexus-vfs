use super::{common, view, Member, RaftApiClient, BUDGET, ZONE};
use kernel::{abc::meta_store::DT_DIR, kernel::vfs_proto::zone_status_response::Presence};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
    TransportError,
};
use std::time::Duration;

/// A second zone of the same members, in which the learner starts no
/// operation.
const IDLE: &str = "archive";

fn directory(path: &str) -> FileMetadata {
    FileMetadata {
        path: path.into(),
        zone_id: ZONE.into(),
        entry_type: DT_DIR.into(),
        ..Default::default()
    }
}

/// Whether a node runs the replica it holds of a zone. Asking opens nothing.
async fn presence(node: &mut common::ZoneRuntime, zone: &str) -> Presence {
    node.zone_status(zone, "").await.unwrap().presence()
}

/// Wait for a node to run its replica of a zone.
async fn runs(node: &mut common::ZoneRuntime, zone: &str) {
    tokio::time::timeout(BUDGET, async {
        while presence(node, zone).await != Presence::Resident {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("a voter opens {zone}, in which its learner hears no leader"));
}

/// The voters a member's own replica has applied, and whether it has applied
/// the learner's address record: a member that finds its record on restart
/// sends nothing to register it. `None` until the member holds the zone,
/// which it does from the first message of its leader.
async fn applied_members(api: &mut RaftApiClient, learner: u64) -> Option<(Vec<u64>, bool)> {
    match api.get_cluster_info().await {
        Ok(info) => {
            let info = info.config.unwrap();
            let mut voters: Vec<_> = info.voters.iter().map(|v| v.id).collect();
            voters.sort_unstable();
            let addressed = info
                .learners
                .iter()
                .any(|m| m.id == learner && !m.address.is_empty());
            Some((voters, addressed))
        }
        Err(TransportError::Status(status)) if status.code() == tonic::Code::NotFound => None,
        Err(error) => panic!("cluster information at {}: {error}", api.endpoint()),
    }
}

async fn read_directory(
    api: &mut RaftApiClient,
    path: &str,
    on_leader: bool,
) -> Option<FileMetadata> {
    let result = api.get_metadata(path, ZONE, on_leader).await.unwrap();
    assert!(result.success, "{result:?}");
    let Some(raft_query_response::Result::GetMetadataResult(row)) = result.result.unwrap().result
    else {
        panic!("expected a metadata reply");
    };
    row.metadata
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_wakes_cold_voters_and_its_writes_require_the_original_majority() {
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let members = [41, 42, 43, 44].map(|id| Member::new(root.path(), id, &ca, &key));
    let [founder, second, third, learner] = &members;
    let binary = common::bin();
    let mut daemons = Vec::new();
    for member in &members {
        daemons.push(member.start(binary, "personal", BUDGET).await);
        for zone in [ZONE, IDLE] {
            if member.id == founder.id {
                founder
                    .operator(BUDGET)
                    .await
                    .zone_create(zone, &format!("create-{zone}"), "")
                    .await
                    .unwrap();
            } else {
                member.join(&founder.endpoint(), zone, true, BUDGET).await;
                if member.id != learner.id {
                    member.join(&founder.endpoint(), zone, false, BUDGET).await;
                }
            }
        }
    }
    let initial = directory("/before");
    let mut owner = view(founder, ZONE).await;
    assert!(owner.put_metadata(initial.clone()).await.unwrap().success);
    for (member, zone) in members.iter().flat_map(|m| [(m, ZONE), (m, IDLE)]) {
        let mut api = view(member, zone).await;
        tokio::time::timeout(BUDGET, async {
            loop {
                let applied =
                    applied_members(&mut api, learner.id).await == Some((vec![41, 42, 43], true));
                if applied
                    && (zone == IDLE
                        || read_directory(&mut api, "/before", false).await
                            == Some(initial.clone()))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("original configuration and entry applied");
    }
    drop((daemons, owner));
    let _minority = second.start(binary, "personal", BUDGET).await;
    let _ingress = learner.start(binary, "personal", BUDGET).await;
    let mut monitor = second.operator(BUDGET).await;
    for zone in [ZONE, IDLE] {
        assert_eq!(
            presence(&mut monitor, zone).await,
            Presence::HostedNotResident,
            "{zone}"
        );
    }
    // The learner opens one zone, names no leader in it and starts nothing
    // there. It asks the zone's voters, and the voter that runs opens its
    // replica.
    let idle = view(learner, IDLE).await.get_cluster_info().await.unwrap();
    assert_eq!(idle.leader_id, 0);
    let mut ingress = learner.operator(BUDGET).await;
    runs(&mut monitor, IDLE).await;
    // The learner asks about the zones it has opened, and about no other.
    assert_eq!(presence(&mut ingress, IDLE).await, Presence::Resident);
    for node in [&mut ingress, &mut monitor] {
        assert_eq!(presence(node, ZONE).await, Presence::HostedNotResident);
    }

    let api = view(learner, ZONE).await;
    let mut attempts = tokio::task::JoinSet::new();
    for n in 0..12 {
        let mut api = api.clone();
        attempts.spawn(async move {
            api.put_metadata(directory(&format!("/minority-{n}")))
                .await
                .unwrap()
        });
    }
    while let Some(attempt) = attempts.join_next().await {
        let reply = attempt.unwrap();
        assert!(!reply.success, "minority acknowledged a write: {reply:?}");
    }
    // The learner opened the zone for its writes, and the voter was asked.
    runs(&mut monitor, ZONE).await;

    // With a second voter back the two elect once the learner has asked it,
    // before the learner starts anything more.
    let _majority = third.start(binary, "personal", BUDGET).await;
    let mut api = api;
    tokio::time::timeout(BUDGET, async {
        while api.get_cluster_info().await.unwrap().leader_id == 0 {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("the returned majority elects");
    let accepted = directory("/after");
    let reply = api.put_metadata(accepted.clone()).await.unwrap();
    assert!(reply.success && reply.applied_index.is_some(), "{reply:?}");
    for member in [second, third, learner] {
        let mut peer = view(member, ZONE).await;
        let on_leader = peer.get_cluster_info().await.unwrap().is_leader;
        tokio::time::timeout(BUDGET, async {
            while read_directory(&mut peer, "/after", on_leader).await != Some(accepted.clone()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("each surviving member applies the acknowledged write");
        assert_eq!(
            read_directory(&mut peer, "/before", on_leader).await,
            Some(initial.clone())
        );
        for n in 0..12 {
            assert!(
                read_directory(&mut peer, &format!("/minority-{n}"), on_leader)
                    .await
                    .is_none()
            );
        }
    }
    let last_leader = api.get_cluster_info().await.unwrap().leader_id;
    assert!([second.id, third.id].contains(&last_leader));
    drop((_minority, _majority));
    // Open both listeners before awaiting service readiness. A returning
    // voter may already be receiving election traffic from the other two nodes.
    let returned: Vec<_> = [founder, second, third]
        .into_iter()
        .filter(|m| m.id != last_leader)
        .collect();
    let mut voters: Vec<_> = returned
        .iter()
        .map(|m| m.spawn(binary, ("NEXUS_CLUSTER_INIT", "personal")))
        .collect();
    for voter in &mut voters {
        voter
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
    }

    // The original learner remains online and names the leader that is gone.
    // When that leader has been silent for an election timeout the learner
    // asks the zone's voters, and each one that returned opens the zone.
    for member in &returned {
        runs(&mut member.operator(BUDGET).await, ZONE).await;
    }
    // A write may still arrive before their election ends. Each write below
    // is a distinct operation, including after a transport error with an
    // uncertain outcome.
    let mut landed = None;
    for n in 0..3 {
        let row = directory(&format!("/after-second-election-{n}"));
        let written = api
            .put_metadata(row.clone())
            .await
            .is_ok_and(|r| r.success && r.applied_index.is_some());
        if written {
            landed = Some(row);
            break;
        }
    }
    let row =
        landed.expect("a warm learner must find the restored majority without its old leader");
    let elected = api.get_cluster_info().await.unwrap().leader_id;
    assert!(elected != 0 && elected != last_leader);
    assert_eq!(read_directory(&mut api, &row.path, false).await, Some(row));
}

/// A zone's only voter restarts and nothing on its node uses the zone. A
/// learner that was away for the voter's last write opens its own replica,
/// and starts no operation there: the voter opens the zone for it, and the
/// write reaches the learner's replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_that_starts_no_operation_receives_what_its_restarted_voter_committed() {
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let members = [51, 52].map(|id| Member::new(root.path(), id, &ca, &key));
    let [voter, learner] = &members;
    let binary = common::bin();
    let voting = voter.start(binary, "personal", BUDGET).await;
    voter
        .operator(BUDGET)
        .await
        .zone_create(ZONE, "create-library", "")
        .await
        .unwrap();
    let learning = learner.start(binary, "personal", BUDGET).await;
    learner.join(&voter.endpoint(), ZONE, true, BUDGET).await;
    let mut owner = view(voter, ZONE).await;
    let together = directory("/together");
    assert!(owner.put_metadata(together.clone()).await.unwrap().success);
    let mut replica = view(learner, ZONE).await;
    tokio::time::timeout(BUDGET, async {
        while applied_members(&mut replica, learner.id).await != Some((vec![voter.id], true))
            || read_directory(&mut replica, "/together", false).await != Some(together.clone())
        {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("the learner follows its voter");

    drop((learning, replica));
    let alone = directory("/alone");
    assert!(owner.put_metadata(alone.clone()).await.unwrap().success);
    drop((voting, owner));
    let _voting = voter.start(binary, "personal", BUDGET).await;
    let _learning = learner.start(binary, "personal", BUDGET).await;
    let mut monitor = voter.operator(BUDGET).await;
    assert_eq!(
        presence(&mut monitor, ZONE).await,
        Presence::HostedNotResident
    );

    // The learner opens its replica and reads it. Neither is an operation
    // that waits for a leader.
    let mut replica = view(learner, ZONE).await;
    replica.get_cluster_info().await.unwrap();
    tokio::time::timeout(BUDGET, async {
        while read_directory(&mut replica, "/alone", false).await != Some(alone.clone()) {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("the learner's replica receives what its voter committed without it");
    assert_eq!(presence(&mut monitor, ZONE).await, Presence::Resident);
    assert_eq!(
        replica.get_cluster_info().await.unwrap().leader_id,
        voter.id
    );
}
