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
    let writer = make_journal();
    let decision = tokio::task::spawn_blocking(move || writer.complete(id, b"original receipt"));
    let first = tokio::time::timeout(Duration::from_secs(5), driver.msg_rx.recv())
        .await
        .expect("the completing writer submits its operation")
        .unwrap();
    let recovering = make_journal();
    let takeover = tokio::task::spawn_blocking(move || recovering.refresh(id));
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
    takeover.await.unwrap().unwrap();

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
            while driver.has_ready() {
                assert!(driver.advance().await.unwrap().is_empty());
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the journal calls finish after their proposals apply");
}
