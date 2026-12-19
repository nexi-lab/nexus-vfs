//! Typed authorities keep distinct proposal doors over the real Raft driver.

use super::*;
use crate::raft::{FullStateMachine, MembershipPolicy, ZonePersistence};
use crate::storage::RedbStore;
use contracts::node_identity::{NodeIdentity, NodeIdentityRequest};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use tempfile::TempDir;

mod activation;
mod crl_format;
#[path = "../../../tests/common/durable_storage_fixtures.rs"]
mod durable_storage_fixtures;
mod managed_activation;
mod member_preparation;
mod mount_references;
mod reader_preparation;
mod reader_transport;
mod zone_journal_recovery;

fn node(
    policy: MembershipPolicy,
) -> (
    ZoneConsensus<FullStateMachine>,
    ZoneConsensusDriver<FullStateMachine>,
    TempDir,
) {
    let dir = TempDir::new().unwrap();
    let storage = RaftStorage::open(dir.path()).unwrap();
    let store = RedbStore::open(dir.path().join("state")).unwrap();
    let state = FullStateMachine::new(&store).unwrap();
    let config = RaftConfig {
        id: 1,
        membership_policy: policy,
        ..Default::default()
    };
    let (handle, driver) = ZoneConsensus::new(config, storage, state, None).unwrap();
    (handle, driver, dir)
}

/// Run every round `driver` owes. A zone's only voter persists its term and
/// applies the term's first entry in the rounds it owes from construction.
async fn settle(driver: &mut ZoneConsensusDriver<FullStateMachine>) {
    while driver.has_ready() {
        assert!(driver.advance().await.unwrap().is_empty());
    }
}

/// A zone's only voter leads from construction. This one has since heard of a
/// later term: it follows, and its store holds every round it owed.
async fn stepped_down(
    policy: MembershipPolicy,
) -> (
    ZoneConsensus<FullStateMachine>,
    ZoneConsensusDriver<FullStateMachine>,
    TempDir,
) {
    let (handle, mut driver, dir) = node(policy);
    assert!(handle.is_leader());
    settle(&mut driver).await;
    let later = driver.raw_node.raft.term + 1;
    driver
        .raw_node
        .raft
        .become_follower(later, raft::INVALID_ID);
    settle(&mut driver).await;
    assert!(!handle.is_leader());
    (handle, driver, dir)
}

fn poll<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

async fn finish<F: Future>(
    driver: &mut ZoneConsensusDriver<FullStateMachine>,
    future: F,
) -> F::Output {
    let mut future = Box::pin(future);
    assert!(poll(&mut future).is_pending());
    driver.process_messages();
    settle(driver).await;
    match poll(&mut future) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("local operation remained pending after persistence and apply"),
    }
}

fn replica() -> Command {
    Command::ReserveNodeIdentity(Box::new(NodeIdentityRequest {
        operation_id: "typed-protocol-node".into(),
        identity: NodeIdentity {
            node_id: 42,
            subject_public_key_sha256: [4; 32],
        },
    }))
}

fn record() -> Command {
    Command::AdmitRecordIoOwner {
        key: "/protocol/owner".into(),
        expected_version: vec![7; 24],
    }
}

fn conditional() -> Command {
    Command::AdoptProtectedMetadata {
        key: "/protocol/owner".into(),
        expected_image: None,
        incarnation: [1; 16],
    }
}

fn signed_crl() -> Command {
    let (ca, _) = crate::transport::generate_zone_ca("storage-protocol").unwrap();
    Command::ApplyCrlControl(Box::new(contracts::crl_control::CrlControlRequest {
        operation_id: "typed-crl-issuer".into(),
        change: contracts::crl_control::CrlControlChange::LocalIssuer {
            expected_revision: None,
            ca_pem: Some(ca),
        },
    }))
}

#[tokio::test]
async fn wrong_storage_door_refuses_before_enqueue_and_correct_door_commits() {
    let (handle, mut driver, _dir) = node(MembershipPolicy::FixedLocal);
    assert!(handle.is_leader());
    assert!(matches!(
        handle
            .commit_replica_control(Command::ActivateReplicaControl {
                operation_id: "ordinary-door".into(),
            })
            .await,
        Err(RaftError::UnsupportedOperation(_))
    ));
    let before = handle.state_machine.read().await.snapshot().unwrap();
    for (command, owner) in [
        (conditional(), StorageProtocol::ConditionalMetadata),
        (record(), StorageProtocol::RecordLifetime),
        (replica(), StorageProtocol::ReplicaControl),
        (signed_crl(), StorageProtocol::SignedCrl),
    ] {
        for wrong in [
            StorageProtocol::ConditionalMetadata,
            StorageProtocol::RecordLifetime,
            StorageProtocol::ReplicaControl,
            StorageProtocol::SignedCrl,
        ] {
            if wrong != owner {
                assert!(matches!(
                    handle.submit_storage_command(command.clone(), wrong).await,
                    Err(RaftError::InvalidState(_))
                ));
            }
        }
        assert!(matches!(
            handle.propose(command.clone()).await,
            Err(RaftError::Config(_))
        ));
        assert!(matches!(
            handle.propose_ec(command).await,
            Err(RaftError::Config(_))
        ));
    }
    assert!(matches!(
        handle.commit_replica_control(Command::Noop).await,
        Err(RaftError::InvalidState(_))
    ));
    assert!(matches!(
        handle.commit_record_storage(Command::Noop).await,
        Err(RaftError::InvalidState(_))
    ));
    assert!(matches!(
        handle.commit_crl_control(Command::Noop).await,
        Err(RaftError::InvalidState(_))
    ));
    assert!(driver.msg_rx.is_empty());
    assert_eq!(
        handle.state_machine.read().await.snapshot().unwrap(),
        before
    );

    let adopted = finish(
        &mut driver,
        handle.adopt_protected_metadata("/protocol/owner".into(), None, [1; 16]),
    )
    .await
    .unwrap();
    assert!(matches!(
        adopted,
        CommandResult::ProtectedMetadata { protected: true }
    ));
    let written = finish(
        &mut driver,
        handle.replace_conditional_metadata(
            "/protocol/owner".into(),
            b"live owner".to_vec(),
            None,
            [2; 16],
        ),
    )
    .await
    .unwrap();
    let version = match written {
        CommandResult::ConditionalMetadata {
            committed: true,
            current,
        } => current.version.expect("committed owner revision"),
        other => panic!("owner write failed: {other:?}"),
    };
    assert!(matches!(
        finish(
            &mut driver,
            handle.commit_record_storage(Command::AdmitRecordIoOwner {
                key: "/protocol/owner".into(),
                expected_version: version.clone(),
            }),
        )
        .await
        .unwrap(),
        CommandResult::Success
    ));
    finish(&mut driver, handle.commit_replica_control(replica()))
        .await
        .unwrap();
    let outcome = finish(&mut driver, handle.commit_crl_control(signed_crl()))
        .await
        .unwrap();
    let CommandResult::Value(bytes) = outcome else {
        panic!("typed CRL result");
    };
    assert!(matches!(
        bincode::deserialize::<contracts::crl_control::CrlControlOutcome>(&bytes).unwrap(),
        contracts::crl_control::CrlControlOutcome::LocalIssuerChanged(_)
    ));
    let state = handle.state_machine.read().await;
    assert_eq!(state.node_identity(42).unwrap().unwrap().node_id, 42);
    assert!(state
        .live_record_io_domain("/protocol/owner", &version)
        .is_ok());
    assert!(state.last_applied_index() > 0);
}

#[tokio::test]
async fn managed_membership_does_not_implicitly_enable_any_storage_protocol() {
    let (handle, mut driver, _dir) = node(MembershipPolicy::Managed);
    let before = handle.state_machine.read().await.snapshot().unwrap();
    for (command, protocol) in [
        (conditional(), StorageProtocol::ConditionalMetadata),
        (record(), StorageProtocol::RecordLifetime),
        (replica(), StorageProtocol::ReplicaControl),
        (signed_crl(), StorageProtocol::SignedCrl),
    ] {
        assert!(matches!(
            handle.submit_storage_command(command, protocol).await,
            Err(RaftError::UnsupportedOperation(_))
        ));
    }
    assert!(driver.msg_rx.is_empty());
    assert_eq!(
        handle.state_machine.read().await.snapshot().unwrap(),
        before
    );
    assert!(matches!(
        finish(&mut driver, handle.propose(Command::Noop))
            .await
            .unwrap(),
        CommandResult::Success
    ));
}

/// The storage completion reports a replacement committed at its entry's
/// index as what it is: the entry was not applied, and the zone changed its
/// leader.
#[tokio::test]
async fn a_superseded_storage_proposal_is_reported_as_not_applied() {
    let put = |path: &str| Command::SetMetadata {
        key: path.into(),
        value: path.as_bytes().to_vec(),
    };
    let mut cluster = super::test_cluster::Cluster::new();
    cluster.elect(0).await;
    let first = cluster.handles[0]
        .submit_to_channel(&put("/first"))
        .unwrap();
    cluster.round(|m| m.from != 1 && m.to != 1).await;
    cluster.elect(1).await;
    let second = cluster.handles[1]
        .submit_to_channel(&put("/second"))
        .unwrap();
    for _ in 0..12 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(second.await, Ok(Ok(CommandResult::Success))));
    let error = super::storage_activation::await_storage_commit(first)
        .await
        .unwrap_err();
    assert!(
        matches!(error, RaftError::ProposalSuperseded { .. }),
        "{error}"
    );
    assert!(error.met_no_leader() && !error.proposal_outcome_unknown());
}
