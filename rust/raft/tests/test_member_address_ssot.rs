//! Member addresses are replicated state: a restarted member reaches every
//! member its ConfState names from the zone's own records
//! (`docs/member-address.md`).
//!
//! The production failure this pins: a sole voter restarted after its log was
//! compacted past the learner's `AddLearnerNode` entry, with no `--peers`, and
//! dropped every message for the learner — the learner never initiates, so
//! nothing ever taught the leader its address, and the learner served stale
//! reads indefinitely.
//!
//! A witness never initiates either, and its state machine keeps no records:
//! it registers its own address through the same path, reading the zone's
//! records from its leader or a seed.
//!
//! A dedicated binary: `NEXUS_SC_SNAPSHOT_THRESHOLD` is read in
//! `ZoneConsensus::new`, so it is set once per process before any zone opens.

#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "common/zone_cluster.rs"]
mod zone_cluster;

use std::ops::Range;
use std::time::Duration;

use nexus_raft::ZoneManager;
use raft::eraftpb::ConfChangeType;
use zone_cluster::*;

/// Small enough that a few dozen writes compact past the membership entries.
const SNAPSHOT_THRESHOLD: usize = 16;
const WRITES_PAST_THRESHOLD: usize = 3 * SNAPSHOT_THRESHOLD;

fn configure_compaction() {
    std::env::set_var(
        "NEXUS_SC_SNAPSHOT_THRESHOLD",
        SNAPSHOT_THRESHOLD.to_string(),
    );
}

async fn write_batch(founder: &ZoneManager, indices: Range<usize>) {
    for index in indices {
        write(founder, &format!("/before/{index}")).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_joins_require_a_current_membership_receipt() {
    use nexus_raft::transport::proto::nexus::raft::{
        zone_api_service_client::ZoneApiServiceClient, JoinZoneRequest,
    };

    configure_compaction();
    let founder = Node::new();
    let voter = Node::new();
    let learner = Node::new();
    let leader = found(&founder, vec![]).await;
    wait_for_records(
        &leader,
        &[(founder.id, &founder.bind)],
        "the founder to register its own address",
    )
    .await;
    let second = voter.start(vec![founder.bind.clone()]).await;
    let observer = learner.start(vec![founder.bind.clone()]).await;
    join_as_learner(&second, &voter, &founder, &voter.bind).await;
    join_as_learner(&observer, &learner, &founder, &learner.bind).await;

    let mut client = ZoneApiServiceClient::connect(founder.endpoint())
        .await
        .unwrap();
    let join = |node: &Node, as_learner| JoinZoneRequest {
        zone_id: ZONE.into(),
        node_id: node.id,
        node_address: node.bind.clone(),
        as_learner,
    };
    eventually("promote the second voter", || {
        let mut client = client.clone();
        let request = join(&voter, false);
        async move {
            client
                .join_zone(request)
                .await
                .unwrap()
                .into_inner()
                .success
        }
    })
    .await;
    eventually(
        "both voters to apply the two-voter configuration",
        || async {
            consensus(&second)
                .membership()
                .await
                .unwrap()
                .is_voter(voter.id)
                && consensus(&leader)
                    .membership()
                    .await
                    .unwrap()
                    .is_voter(voter.id)
        },
    )
    .await;

    let requests = [join(&voter, false), join(&learner, true)];
    let check_roster = |config: nexus_raft::transport::proto::nexus::raft::ClusterConfig| {
        assert_eq!(config.voters.len(), 2);
        for expected in [&founder, &voter] {
            assert!(config
                .voters
                .iter()
                .any(|node| node.id == expected.id && node.address == expected.endpoint()));
        }
        assert_eq!(config.learners.len(), 1);
        assert_eq!(
            (config.learners[0].id, &config.learners[0].address),
            (learner.id, &learner.endpoint())
        );
    };
    for request in &requests {
        let reply = client
            .join_zone(request.clone())
            .await
            .unwrap()
            .into_inner();
        assert!(reply.success, "{:?}", reply.error);
        check_roster(reply.config.unwrap());
    }

    stop(second).await;
    assert!(
        consensus(&leader).is_leader(),
        "test the former majority's still-serving leader"
    );
    let repeat = |request| {
        let mut client = client.clone();
        async move {
            let reply = tokio::time::timeout(Duration::from_secs(15), client.join_zone(request))
                .await
                .expect("bounded membership read");
            match reply {
                Ok(reply) => assert!(
                    !reply.into_inner().success,
                    "join acknowledged without a majority"
                ),
                Err(status) => assert_eq!(status.code(), tonic::Code::Unavailable),
            }
        }
    };
    tokio::join!(repeat(requests[0].clone()), repeat(requests[1].clone()));

    let second = restart_member(&voter, vec![founder.bind.clone()]).await;
    eventually("one of the two voters to lead", || async {
        consensus(&leader).is_leader() || consensus(&second).is_leader()
    })
    .await;
    eventually("a confirmed roster after quorum recovery", || {
        let endpoint = if consensus(&leader).is_leader() {
            founder.endpoint()
        } else {
            voter.endpoint()
        };
        let request = join(&learner, true);
        async move {
            let mut client = ZoneApiServiceClient::connect(endpoint).await.unwrap();
            let Ok(reply) = client.join_zone(request).await else {
                return false;
            };
            let reply = reply.into_inner();
            if !reply.success {
                return false;
            }
            check_roster(reply.config.unwrap());
            true
        }
    })
    .await;
    stop(observer).await;
    stop(second).await;
    stop(leader).await;
}

/// The production failure, end to end: compaction drops the learner's
/// membership entry from the founder's log, the founder restarts alone
/// with no seeds, and its next write still reaches the learner — routed by
/// the replicated record, since a learner never sends first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_founder_reaches_its_learner_after_compaction() {
    configure_compaction();
    let founder = Node::new();
    let learner = Node::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let learner_zm = learner.start(Vec::new()).await;
    join_as_learner(&learner_zm, &learner, &founder, &learner.bind).await;
    let membership_index = consensus(&founder_zm).applied_index();

    let both = [
        (founder.id, founder.bind.as_str()),
        (learner.id, learner.bind.as_str()),
    ];
    wait_for_records(&founder_zm, &both, "the founder's records").await;
    // The learner holding its own record means its self-registration has
    // finished: from here on it only answers its leader, never sends first.
    wait_for_records(&learner_zm, &both, "the learner's records").await;

    // The leader retains a threshold behind the learner's acknowledged index.
    // Give it one full snapshot interval after it observes the learner's advance.
    let checkpoint = WRITES_PAST_THRESHOLD - SNAPSHOT_THRESHOLD;
    write_batch(&founder_zm, 0..checkpoint).await;
    let required = consensus(&founder_zm).applied_index();
    eventually(
        "the founder to observe the learner's first batch",
        || async {
            consensus(&founder_zm)
                .replication()
                .peers
                .iter()
                .any(|peer| peer.node_id == learner.id && peer.matched >= required)
        },
    )
    .await;
    write_batch(&founder_zm, checkpoint..WRITES_PAST_THRESHOLD).await;
    let last = format!("/before/{}", WRITES_PAST_THRESHOLD - 1);
    eventually("the learner to apply the last pre-restart write", || {
        has_key(&learner_zm, &last)
    })
    .await;

    stop(founder_zm).await;
    let first = first_retained_index(&founder.raft_dir());
    assert!(
        first > membership_index,
        "the founder's log must be compacted past the membership entries \
         (first retained index {first}, membership applied at {membership_index})"
    );

    let founder_zm = restart_member(&founder, Vec::new()).await;
    await_leader(&founder_zm, founder.id).await;
    // The zone's only voter leads from its reopening; its first round reads
    // the records into its routes before it sends anything.
    eventually(
        "the restarted founder to route to its learner from the record",
        || async {
            founder_zm
                .registry()
                .get_peers(ZONE)
                .unwrap()
                .get(&learner.id)
                .map(|route| route.endpoint.clone())
                == Some(learner.endpoint())
        },
    )
    .await;
    write(&founder_zm, "/after-restart").await;
    eventually(
        "the learner to receive a write made after the restart",
        || has_key(&learner_zm, "/after-restart"),
    )
    .await;
    assert_eq!(
        founder_zm.cluster_status(ZONE).leader_contact_age_ms,
        Some(0),
        "the leader is its own leader"
    );
    let heard = learner_zm
        .cluster_status(ZONE)
        .leader_contact_age_ms
        .expect("the learner heard from its leader");
    assert!(
        heard < 5_000,
        "the learner heard from its leader {heard} ms ago"
    );

    let info = cluster_info(&founder.endpoint()).await;
    let config = info.config.expect("cluster config");
    let learners: Vec<(u64, String)> = config
        .learners
        .iter()
        .map(|node| (node.id, node.address.clone()))
        .collect();
    assert_eq!(learners, vec![(learner.id, learner.endpoint())]);
    let voters: Vec<(u64, String)> = config
        .voters
        .iter()
        .map(|node| (node.id, node.address.clone()))
        .collect();
    assert_eq!(voters, vec![(founder.id, founder.endpoint())]);

    stop(learner_zm).await;
    stop(founder_zm).await;
}

/// Today's production state: the learner is in the founder's ConfState but
/// no record names its address (it joined without one, and the founder's log
/// is compacted). Restarted with a seed, the learner registers itself through
/// that seed and replication resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_without_a_record_registers_through_a_seed_after_restart() {
    configure_compaction();
    let founder = Node::new();
    let learner = Node::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let learner_zm = learner.start(Vec::new()).await;
    // An empty JoinZone address: the membership commits with no record.
    join_as_learner(&learner_zm, &learner, &founder, "").await;
    wait_for_records(
        &founder_zm,
        &[(founder.id, founder.bind.as_str())],
        "the founder's own record only",
    )
    .await;
    write_batch(&founder_zm, 0..WRITES_PAST_THRESHOLD).await;
    assert!(
        !founder_zm
            .registry()
            .get_peers(ZONE)
            .unwrap()
            .contains_key(&learner.id),
        "the founder has no route to an unregistered learner that never sent"
    );
    assert!(!has_key(&learner_zm, "/before/0").await);
    stop(learner_zm).await;

    let learner_zm = restart_member(&learner, vec![founder.bind.clone()]).await;
    let both = [
        (founder.id, founder.bind.as_str()),
        (learner.id, learner.bind.as_str()),
    ];
    wait_for_records(
        &founder_zm,
        &both,
        "the learner's registration on the founder",
    )
    .await;
    write(&founder_zm, "/after-registration").await;
    eventually("the registered learner to catch up", || {
        has_key(&learner_zm, "/after-registration")
    })
    .await;
    wait_for_records(&learner_zm, &both, "the learner's own replicated records").await;

    stop(learner_zm).await;
    stop(founder_zm).await;
}

/// A member restarted on a new port updates its record; the leader routes to
/// the new address once the put commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_restarted_on_a_new_port_is_reachable_again() {
    configure_compaction();
    let founder = Node::new();
    let mut learner = Node::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let learner_zm = learner.start(Vec::new()).await;
    join_as_learner(&learner_zm, &learner, &founder, &learner.bind).await;
    let old_bind = learner.bind.clone();
    wait_for_records(
        &learner_zm,
        &[
            (founder.id, founder.bind.as_str()),
            (learner.id, old_bind.as_str()),
        ],
        "the learner's records",
    )
    .await;
    stop(learner_zm).await;

    // No seeds: the learner reaches the founder through its replicated record.
    learner.bind = common::node_bind_addr();
    let learner_zm = restart_member(&learner, Vec::new()).await;
    let moved = [
        (founder.id, founder.bind.as_str()),
        (learner.id, learner.bind.as_str()),
    ];
    wait_for_records(
        &founder_zm,
        &moved,
        "the moved learner's record on the founder",
    )
    .await;
    write(&founder_zm, "/after-move").await;
    eventually("the moved learner to receive new writes", || {
        has_key(&learner_zm, "/after-move")
    })
    .await;
    let info = cluster_info(&founder.endpoint()).await;
    assert_eq!(
        info.config
            .expect("cluster config")
            .learners
            .iter()
            .map(|node| (node.id, node.address.clone()))
            .collect::<Vec<_>>(),
        vec![(learner.id, learner.endpoint())]
    );

    stop(learner_zm).await;
    stop(founder_zm).await;
}

/// RemoveNode deletes the member's record in the same apply as the change:
/// the record is gone the moment the committed removal returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remove_node_deletes_the_record_with_the_membership() {
    configure_compaction();
    let founder = Node::new();
    let learner = Node::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let learner_zm = learner.start(Vec::new()).await;
    join_as_learner(&learner_zm, &learner, &founder, &learner.bind).await;
    wait_for_records(
        &founder_zm,
        &[
            (founder.id, founder.bind.as_str()),
            (learner.id, learner.bind.as_str()),
        ],
        "both records",
    )
    .await;

    let leader = consensus(&founder_zm);
    let membership = leader
        .propose_conf_change(ConfChangeType::RemoveNode, learner.id, Vec::new())
        .await
        .expect("RemoveNode commits");
    assert!(membership.learners.is_empty());
    assert_eq!(
        records(&founder_zm).await,
        vec![(founder.id, founder.bind.clone())],
        "the applied removal took the record with it"
    );
    eventually(
        "the removed member's route to leave the peer map",
        || async {
            !founder_zm
                .registry()
                .get_peers(ZONE)
                .unwrap()
                .contains_key(&learner.id)
        },
    )
    .await;

    stop(learner_zm).await;
    stop(founder_zm).await;
}

/// The state of a witness that joined before member addresses were recorded:
/// a voter of the founder's zone with no record, and the founder's log
/// compacted past the change that added it. The founder reaches the witness
/// only through an observation held in memory, as it once did through a
/// hostname-derived seed. Returns the index the membership change applied at.
async fn witness_without_a_record(
    founder: &Node,
    founder_zm: &ZoneManager,
    witness: &Witness,
) -> (RunningWitness, u64) {
    wait_for_records(
        founder_zm,
        &[(founder.id, founder.bind.as_str())],
        "the founder's own record",
    )
    .await;
    let running = witness.start_unregistered().await;
    assert!(founder_zm
        .registry()
        .learn_peer_address(ZONE, witness.id, &witness.bind));
    let mut voters = consensus(founder_zm)
        .propose_conf_change(ConfChangeType::AddNode, witness.id, Vec::new())
        .await
        .expect("AddNode(witness) commits")
        .voters;
    voters.sort();
    let mut expected = vec![founder.id, witness.id];
    expected.sort();
    assert_eq!(voters, expected);
    let membership_index = consensus(founder_zm).applied_index();
    eventually("the witness to follow the founder", || async {
        running.follows(founder.id)
    })
    .await;
    // Every write of the two-voter zone commits with the witness's ack.
    write_batch(founder_zm, 0..WRITES_PAST_THRESHOLD).await;
    assert_eq!(
        records(founder_zm).await,
        vec![(founder.id, founder.bind.clone())],
        "no record names the witness"
    );
    (running, membership_index)
}

/// A witness without a record registers its own once it boots, and the
/// founder, restarted after compaction with no seeds, reaches it from that
/// record: the founder cannot even lead the two-voter zone without the
/// witness's vote, and every write needs the witness's ack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_booted_witness_registers_and_a_restarted_founder_reaches_it() {
    configure_compaction();
    let founder = Node::new();
    let witness = Witness::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let (unregistered, membership_index) =
        witness_without_a_record(&founder, &founder_zm, &witness).await;

    unregistered.stop().await;
    let booted = witness.boot(&[&founder], &[ZONE]).await;
    let both = [
        (founder.id, founder.bind.as_str()),
        (witness.id, witness.bind.as_str()),
    ];
    wait_for_records(
        &founder_zm,
        &both,
        "the witness's registration on the founder",
    )
    .await;

    stop(founder_zm).await;
    let first = first_retained_index(&founder.raft_dir());
    assert!(
        first > membership_index,
        "the founder's log must be compacted past the witness's membership entry \
         (first retained index {first}, membership applied at {membership_index})"
    );

    let founder_zm = restart_member(&founder, Vec::new()).await;
    await_leader(&founder_zm, founder.id).await;
    assert_eq!(
        founder_zm
            .registry()
            .get_peers(ZONE)
            .unwrap()
            .get(&witness.id)
            .map(|route| route.endpoint.clone()),
        Some(witness.endpoint()),
        "the restarted founder routes to its witness from the record"
    );
    write(&founder_zm, "/after-restart").await;
    eventually("the witness to follow the restarted founder", || async {
        booted.follows(founder.id)
    })
    .await;

    let info = cluster_info(&founder.endpoint()).await;
    let mut voters: Vec<(u64, String)> = info
        .config
        .expect("cluster config")
        .voters
        .iter()
        .map(|node| (node.id, node.address.clone()))
        .collect();
    voters.sort();
    let mut expected = vec![
        (founder.id, founder.endpoint()),
        (witness.id, witness.endpoint()),
    ];
    expected.sort();
    assert_eq!(voters, expected);

    booted.stop().await;
    stop(founder_zm).await;
}

/// The witness and its founder restart together while no record names the
/// witness: the founder has no route to it and cannot lead alone. The witness
/// resumes the zone from its own storage at boot and registers through its
/// seed; that registration routes the founder to it, and the witness's vote
/// elects the founder that commits the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_and_its_founder_restarted_together_reach_each_other() {
    configure_compaction();
    let founder = Node::new();
    let witness = Witness::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let (unregistered, _) = witness_without_a_record(&founder, &founder_zm, &witness).await;
    stop(founder_zm).await;
    unregistered.stop().await;

    let founder_zm = restart_member(&founder, Vec::new()).await;
    // A founder that could lead without the witness's vote would have been
    // elected by now.
    tokio::time::sleep(election_window()).await;
    assert_ne!(
        consensus(&founder_zm).leader_id(),
        Some(founder.id),
        "the founder cannot lead the two-voter zone without the witness's vote"
    );
    assert!(
        !founder_zm
            .registry()
            .get_peers(ZONE)
            .unwrap()
            .contains_key(&witness.id),
        "the restarted founder has no route to an unregistered witness"
    );

    let booted = witness.boot(&[&founder], &[ZONE]).await;
    await_leader(&founder_zm, founder.id).await;
    wait_for_records(
        &founder_zm,
        &[
            (founder.id, founder.bind.as_str()),
            (witness.id, witness.bind.as_str()),
        ],
        "the witness's registration on the founder",
    )
    .await;
    write(&founder_zm, "/after-registration").await;

    booted.stop().await;
    stop(founder_zm).await;
}
