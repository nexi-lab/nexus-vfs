use super::{common, view, Member, RaftApiClient, BUDGET, ZONE};
use kernel::{abc::meta_store::DT_DIR, kernel::vfs_proto::zone_status_response::Presence};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::nexus::{core::FileMetadata, raft::raft_query_response},
    TransportError,
};
use std::time::Duration;

/// A second zone of the same members, in which no operation waits.
const IDLE: &str = "archive";

fn directory(path: &str) -> FileMetadata {
    FileMetadata {
        path: path.into(),
        zone_id: ZONE.into(),
        entry_type: DT_DIR.into(),
        ..Default::default()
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
async fn a_learners_first_writes_wake_cold_voters_and_require_the_original_majority() {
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
                // A member holds a zone from the first message of its leader,
                // which may still be on its way.
                let applied = match api.get_cluster_info().await {
                    Ok(info) => {
                        let info = info.config.unwrap();
                        let mut ids: Vec<_> = info.voters.iter().map(|v| v.id).collect();
                        ids.sort_unstable();
                        // The learner's address record is applied too: a member
                        // that finds its record on restart sends nothing to
                        // register it.
                        ids == [41, 42, 43]
                            && info
                                .learners
                                .iter()
                                .any(|m| m.id == learner.id && !m.address.is_empty())
                    }
                    Err(TransportError::Status(status))
                        if status.code() == tonic::Code::NotFound =>
                    {
                        false
                    }
                    Err(error) => panic!("{zone} on member {}: {error}", member.id),
                };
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
            monitor.zone_status(zone, "").await.unwrap().presence,
            Presence::HostedNotResident as i32,
            "{zone}"
        );
    }
    // The learner opens both zones and names no leader in either. Its
    // operations wait in one of them.
    let idle = view(learner, IDLE).await.get_cluster_info().await.unwrap();
    assert_eq!(idle.leader_id, 0);
    assert_eq!(
        learner
            .operator(BUDGET)
            .await
            .zone_status(IDLE, "")
            .await
            .unwrap()
            .presence,
        Presence::Resident as i32
    );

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
    // The voter was asked about the zone with waiting operations, and about
    // no other.
    for (zone, presence) in [
        (ZONE, Presence::Resident),
        (IDLE, Presence::HostedNotResident),
    ] {
        assert_eq!(
            monitor.zone_status(zone, "").await.unwrap().presence,
            presence as i32,
            "{zone}"
        );
    }

    let _majority = third.start(binary, "personal", BUDGET).await;
    let mut api = api;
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
    // Its first write waits for another leader, and that wait asks the voters
    // that returned: each has opened the zone when the write ends, whether or
    // not their election ended within it. Each write below is a distinct
    // operation, including after a transport error with an uncertain outcome.
    let mut landed = None;
    for n in 0..3 {
        let row = directory(&format!("/after-second-election-{n}"));
        let written = api
            .put_metadata(row.clone())
            .await
            .is_ok_and(|r| r.success && r.applied_index.is_some());
        if n == 0 {
            for member in &returned {
                let status = member.operator(BUDGET).await.zone_status(ZONE, "").await;
                assert_eq!(
                    status.unwrap().presence,
                    Presence::Resident as i32,
                    "voter {}",
                    member.id
                );
            }
        }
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
