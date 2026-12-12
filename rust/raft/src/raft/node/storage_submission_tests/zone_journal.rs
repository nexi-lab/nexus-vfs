use super::*;
use crate::zone_op_journal::{BeginOutcome, ZoneOpJournal, STATUS_COMPLETED};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_takeover_cannot_erase_a_committed_zone_receipt() {
    let (handle, mut driver, _dir) = node(MembershipPolicy::FixedLocal);
    finish(&mut driver, handle.campaign()).await.unwrap();
    let make_journal = || ZoneOpJournal::new(handle.clone(), tokio::runtime::Handle::current());
    let id = "recover-original-operation";
    let initial = make_journal();
    let claim = tokio::task::spawn_blocking(move || {
        assert!(matches!(
            initial.begin(id, 42, "create", "library"),
            Ok(BeginOutcome::Begin)
        ));
    });
    drive_until(&mut driver, || claim.is_finished()).await;
    claim.await.unwrap();

    // Both real journal calls observe the pending record before either proposal applies.
    let pending = make_journal().get(id).unwrap().unwrap();
    let writer = make_journal();
    let decision = tokio::task::spawn_blocking(move || writer.complete(id, b"original receipt"));
    let first = tokio::time::timeout(Duration::from_secs(5), driver.msg_rx.recv())
        .await
        .expect("the completing writer submits its operation")
        .unwrap();
    let recovering = make_journal();
    let takeover = tokio::task::spawn_blocking(move || recovering.refresh(&pending));
    let second = tokio::time::timeout(Duration::from_secs(5), driver.msg_rx.recv())
        .await
        .expect("the recovering writer submits before the first operation applies")
        .unwrap();
    driver.handle_msg(first);
    driver.handle_msg(second);
    drive_until(&mut driver, || {
        decision.is_finished() && takeover.is_finished()
    })
    .await;
    decision.await.unwrap().unwrap();
    let retained = takeover
        .await
        .unwrap()
        .unwrap()
        .expect("replay the winning receipt");
    assert_eq!(
        retained.receipt.as_deref(),
        Some(b"original receipt".as_slice())
    );

    let record = make_journal().get(id).unwrap().unwrap();
    assert_eq!(record.status, STATUS_COMPLETED);
    assert_eq!(
        record.receipt.as_deref(),
        Some(b"original receipt".as_slice())
    );
}

async fn drive_until(driver: &mut ZoneConsensusDriver<FullStateMachine>, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done() {
            driver.process_messages();
            // As in the transport loop, submit pending reads before asking
            // raw Raft whether it has an entry or a read state to process.
            assert!(driver.advance().await.unwrap().is_empty());
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the journal calls finish after their proposals apply");
}

#[tokio::test]
async fn an_existing_claim_retains_one_decision_across_legacy_writes_snapshot_and_reopen() {
    use super::member_preparation::drive;
    use crate::raft::{StorageReaders, ZoneOperationChange};
    use crate::zone_op_journal::{JournalRecord, STATUS_PENDING, STATUS_REJECTED};

    for policy in [MembershipPolicy::FixedLocal, MembershipPolicy::Managed] {
        let (handle, mut driver, _dir) = node(policy);
        finish(&mut driver, handle.campaign()).await.unwrap();
        let id = "operation-before-upgrade";
        // This is the representation written by the released journal, before
        // a physical mount or retirement was recorded on a claim.
        let before = serde_json::json!({
            "operation_id": id, "request_hash": 42, "kind": "create", "zone_id": "library",
            "status": "PENDING", "updated_at_ms": 20, "receipt": null, "error": null
        })
        .to_string()
        .into_bytes();
        let old_put = |if_absent| Command::PutControlState {
            namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
            key: id.into(),
            value: before.clone(),
            if_absent,
        };
        let update = |change| Command::UpdateZoneOperation {
            id: id.into(),
            at_ms: 10,
            change,
        };
        let first = drive(&mut driver, handle.propose(old_put(true)))
            .await
            .unwrap();
        assert!(matches!(first, CommandResult::Success));
        let index = handle.last_index();
        assert!(drive(
            &mut driver,
            handle.propose(update(ZoneOperationChange::Reject("too early".into())))
        )
        .await
        .is_err());
        assert_eq!(handle.last_index(), index);

        drive(&mut driver, handle.ensure_zone_operation_reader())
            .await
            .unwrap();
        let refresh = update(ZoneOperationChange::Refresh { observed_ms: 20 });
        assert!(matches!(
            drive(&mut driver, handle.propose(refresh.clone()))
                .await
                .unwrap(),
            CommandResult::Success
        ));
        let CommandResult::Value(row) = drive(&mut driver, handle.propose(refresh)).await.unwrap()
        else {
            panic!("two takeovers claimed the same pending observation");
        };
        let renewed: JournalRecord = serde_json::from_slice(&row).unwrap();
        assert_eq!(
            (renewed.status.as_str(), renewed.updated_at_ms),
            (STATUS_PENDING, 21)
        );
        assert!(matches!(
            drive(
                &mut driver,
                handle.propose(update(ZoneOperationChange::Reject("first refusal".into())))
            )
            .await
            .unwrap(),
            CommandResult::Success
        ));
        let CommandResult::Value(retained) = drive(
            &mut driver,
            handle.propose(update(ZoneOperationChange::Complete(b"late".to_vec()))),
        )
        .await
        .unwrap() else {
            panic!("a completion replaced a committed refusal")
        };
        let record: JournalRecord = serde_json::from_slice(&retained).unwrap();
        assert_eq!(record.status, STATUS_REJECTED);
        assert_eq!(record.error.as_deref(), Some("first refusal"));

        let old_delete = Command::DeleteControlState {
            namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
            key: id.into(),
        };
        for old in [old_put(false), old_delete] {
            assert!(matches!(
                drive(&mut driver, handle.propose(old)).await,
                Ok(CommandResult::Error(_)) | Err(RaftError::ProposalRejected(_))
            ));
        }
        let snapshot = handle.state_machine.read().await.snapshot().unwrap();
        let target = TempDir::new().unwrap();
        let store = RedbStore::open(target.path().join("state")).unwrap();
        let mut state = FullStateMachine::new(&store).unwrap();
        assert!(state
            .restore_snapshot_for_reader(&snapshot, policy, StorageReaders::default())
            .is_err());
        let readers = StorageReaders {
            zone_operations: true,
            ..Default::default()
        };
        state
            .restore_snapshot_for_reader(&snapshot, policy, readers)
            .unwrap();
        drop(state);
        drop(store);
        let store = RedbStore::open(target.path().join("state")).unwrap();
        let state = FullStateMachine::new(&store).unwrap();
        assert!(state
            .validate_storage_reader(policy, StorageReaders::default())
            .is_err());
        state.validate_storage_reader(policy, readers).unwrap();
        assert_eq!(
            state
                .get_control_state(contracts::CONTROL_NS_ZONE_OPS, id)
                .unwrap(),
            Some(retained)
        );
    }
}
