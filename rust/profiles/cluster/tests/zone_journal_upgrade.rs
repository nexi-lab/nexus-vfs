//! Exercise journal activation and learner-originated writes across a rolling upgrade.
mod common;
#[path = "common/raft_member.rs"]
mod raft_member;

use nexus_raft::prelude::{Command, CommandResult, StateMachine};
use nexus_raft::transport::{generate_zone_ca, ClientConfig, RaftApiClient, TransportError};
use nexus_raft::zone_op_journal::{BeginOutcome, JournalError, ZoneOpJournal};
use raft_member::Member;
use std::time::Duration;

#[test]
#[ignore = "requires a released daemon in NEXUS_ZONE_PRIOR_BINARY"]
fn the_original_learner_must_upgrade_before_journal_transitions_can_commit() {
    const ZONE: &str = "journal-upgrade";
    const ID: &str = "original-operation";
    let previous = std::env::var("NEXUS_ZONE_PRIOR_BINARY").expect("previous daemon");
    let budget = Duration::from_secs(45);
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(root.path(), 41, &ca, &key);
    let rolling = Member::new(root.path(), 42, &ca, &key);
    let manager = founder.open_manager();
    let group = manager.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(budget));
    let journal = ZoneOpJournal::new(group.consensus_node(), group.runtime_handle());
    let rt = manager.runtime_handle();
    let client = ClientConfig {
        tls: manager.registry().shared_tls(),
        ..Default::default()
    };
    let await_learner = || async {
        let mut api = RaftApiClient::connect(&rolling.endpoint(), client.clone())
            .await
            .unwrap()
            .with_zone_id(ZONE.into());
        tokio::time::timeout(budget, async {
            loop {
                if let Ok(info) = api.get_cluster_info().await {
                    if info.node_id == rolling.id
                        && info.leader_id == founder.id
                        && info
                            .config
                            .is_some_and(|c| c.learners.iter().any(|m| m.id == rolling.id))
                    {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the original learner observes the configured voter");
    };
    let prior = rt.block_on(async {
        let daemon = rolling.start(&previous, "personal", budget).await;
        rolling.join(&founder.endpoint(), ZONE, true, budget).await;
        await_learner().await;
        daemon
    });
    let historical_id = "completed-before-upgrade";
    let historical = serde_json::json!({
        "operation_id": historical_id, "request_hash": 3, "zone_id": "books",
        "kind": "create", "status": "COMPLETED", "updated_at_ms": 7,
        "receipt": [4, 5, 6], "error": null
    });
    let node = group.consensus_node();
    let seeded = rt
        .block_on(node.propose(Command::PutControlState {
            namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
            key: historical_id.into(),
            value: serde_json::to_vec(&historical).unwrap(),
            if_absent: true,
        }))
        .unwrap();
    assert!(matches!(seeded, CommandResult::Success));
    let required_readers = || {
        rt.block_on(node.read_linearizable(|sm| sm.required_member_readers()))
            .unwrap()
            .unwrap()
    };
    let before = required_readers();
    assert!(matches!(
        journal.begin(historical_id, 3, "create", "books"),
        Ok(BeginOutcome::AlreadyInProgress(row)) if row.receipt.as_deref() == Some(&[4, 5, 6])
    ));
    assert_eq!(required_readers(), before);
    assert!(matches!(
        journal.begin(ID, 9, "create", "documents"),
        Err(JournalError::Store(reason)) if reason.contains("42")
    ));
    assert!(journal.get(ID).unwrap().is_none());
    drop(prior);

    let upgraded = rolling.open_manager();
    rt.block_on(await_learner());
    let peer = upgraded.get_zone(ZONE).expect("reopen original membership");
    assert_eq!(peer.leader_id(), Some(founder.id));
    let follower = ZoneOpJournal::new(peer.consensus_node(), peer.runtime_handle());
    assert!(matches!(
        follower.begin(ID, 9, "create", "documents"),
        Ok(BeginOutcome::Begin)
    ));
    follower.complete(ID, b"original receipt").unwrap();
    let winner = journal.get(ID).unwrap().unwrap();
    assert_eq!(
        winner.receipt.as_deref(),
        Some(b"original receipt".as_slice())
    );
    assert!(journal.reject(ID, "late refusal").is_err());
    assert_eq!(follower.get(ID).unwrap().unwrap().receipt, winner.receipt);
    drop(follower);
    drop(peer);
    upgraded.shutdown();
    drop(upgraded);
    rt.block_on(async {
        // The released daemon can still serve independent volumes on this Node.
        let mut old = rolling.start(&previous, "personal", budget).await;
        let mut ordinary = RaftApiClient::connect(&rolling.endpoint(), client.clone())
            .await
            .unwrap()
            .with_zone_id("personal".into());
        assert_eq!(
            ordinary.get_cluster_info().await.unwrap().node_id,
            rolling.id
        );
        let mut sealed = ordinary.with_zone_id(ZONE.into());
        let error = sealed.get_cluster_info().await.unwrap_err();
        assert!(
            matches!(error, TransportError::Status(ref s) if s.code() == tonic::Code::Unavailable),
            "{error}"
        );
        old.wait_for_log("unsupported Raft log-boundary format", budget)
            .await
            .unwrap();
    });
    let recovered = rolling.open_manager();
    let peer = recovered.get_zone(ZONE).unwrap();
    let replay = ZoneOpJournal::new(peer.consensus_node(), peer.runtime_handle());
    assert_eq!(replay.get(ID).unwrap().unwrap().receipt, winner.receipt);
    recovered.shutdown();
    manager.shutdown();
}
