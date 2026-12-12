//! Order a zone-journal decision against a previous caller whose reply was lost.
use super::super::test_cluster::{poll, Cluster};
use super::*;
use raft::eraftpb::MessageType;

const NS: &str = contracts::CONTROL_NS_ZONE_OPS;
const ID: &str = "create-archive";

fn row(status: &str, stamp: i64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "operation_id": ID, "kind": "create", "zone_id": "archive", "request_hash": 7,
        "status": status, "updated_at_ms": stamp, "error": null,
        "receipt": (status == "COMPLETED").then_some(vec![1, 2, 3]),
    }))
    .unwrap()
}

fn put(value: Vec<u8>, if_absent: bool) -> Command {
    Command::PutControlState {
        namespace: NS.into(),
        key: ID.into(),
        value,
        if_absent,
    }
}

#[tokio::test]
async fn a_quorum_read_can_precede_an_unanswered_zone_completion_in_the_leaders_log() {
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let leader = cluster.handles[0].clone();
    let pending = row("PENDING", 1);
    let terminal = row("COMPLETED", 2);
    let mut claim = Box::pin(leader.propose(put(pending.clone(), true)));
    assert!(poll(&mut claim).is_pending());
    for _ in 0..8 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(
        poll(&mut claim),
        Poll::Ready(Ok(CommandResult::Success))
    ));
    let prior = leader.applied_index();

    // Queue the entry emitted by the released leader before a binary upgrade.
    let completion = leader
        .enqueue_proposal(&put(terminal.clone(), false))
        .unwrap();
    let mut withheld = Vec::new();
    cluster
        .round(|msg| {
            if msg.from == leader.id()
                && msg.get_msg_type() == MessageType::MsgAppend
                && !msg.entries.is_empty()
            {
                withheld.push(msg.clone());
                return false;
            }
            true
        })
        .await;
    assert!(!withheld.is_empty());
    let tail = leader.last_index();
    assert_eq!(tail, prior + 1);
    assert_eq!(leader.commit_index(), prior);
    drop(completion);

    let mut applied = Box::pin(leader.await_applied(
        tail,
        tokio::time::Instant::now() + std::time::Duration::from_secs(30),
    ));
    assert!(poll(&mut applied).is_pending());
    let mut read = Box::pin(leader.read_linearizable(|sm| sm.get_control_state(NS, ID)));
    assert!(poll(&mut read).is_pending());
    let mut quorum_answer = false;
    for _ in 0..12 {
        cluster
            .round(|msg| {
                if msg.get_msg_type() == MessageType::MsgAppend && !msg.entries.is_empty() {
                    withheld.push(msg.clone());
                    return false;
                }
                quorum_answer |= msg.to == leader.id()
                    && msg.get_msg_type() == MessageType::MsgHeartbeatResponse
                    && !msg.context.is_empty();
                true
            })
            .await;
    }
    assert!(quorum_answer);
    assert!(matches!(poll(&mut read), Poll::Ready(Ok(Ok(Some(bytes)))) if bytes == pending));
    assert_eq!(leader.applied_index(), prior);
    assert!(poll(&mut applied).is_pending());

    // The first checked decision must cover a tail it did not admit itself.
    let mut takeover = Box::pin(
        leader.decide_zone_operation(ID, crate::zone_op_journal::JournalUpdate::Refresh(1)),
    );
    for _ in 0..16 {
        assert!(poll(&mut takeover).is_pending());
        cluster
            .round(|msg| {
                if msg.get_msg_type() == MessageType::MsgAppend && !msg.entries.is_empty() {
                    withheld.push(msg.clone());
                    return false;
                }
                true
            })
            .await;
    }
    assert_eq!(leader.last_index(), tail);
    for msg in withheld {
        cluster.handles[msg.to as usize - 1]
            .msg_tx
            .try_send(RaftMsg::Step { msg })
            .unwrap();
    }
    for _ in 0..12 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(poll(&mut applied), Poll::Ready(Ok(()))));
    let mut retained = None;
    for _ in 0..16 {
        if let Poll::Ready(result) = poll(&mut takeover) {
            let Ok(CommandResult::Value(bytes)) = result else {
                panic!("expected the committed original, got {result:?}");
            };
            retained = Some(bytes);
            break;
        }
        cluster.round(|_| true).await;
    }
    assert_eq!(retained.as_deref(), Some(terminal.as_slice()));
    for replica in &cluster.handles {
        assert!(replica.applied_index() >= tail);
        assert_eq!(
            replica
                .state_machine
                .read()
                .await
                .get_control_state(NS, ID)
                .unwrap()
                .as_ref(),
            Some(&terminal)
        );
    }
}

#[tokio::test]
async fn the_next_leaders_applied_state_decides_an_unanswered_zone_write() {
    for successor_received in [false, true] {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let original = cluster.handles[0].clone();
        let successor = cluster.handles[1].clone();
        let pending = row("PENDING", 1);
        let terminal = row("COMPLETED", 2);
        let claim = original
            .submit_to_channel(&put(pending.clone(), true))
            .unwrap();
        for _ in 0..8 {
            cluster.round(|_| true).await;
        }
        assert!(matches!(claim.await, Ok(Ok(CommandResult::Success))));
        let term = original.term();
        let applied = original.applied_index();
        let abandoned = original
            .enqueue_proposal(&put(terminal.clone(), false))
            .unwrap();
        for _ in 0..3 {
            cluster
                .round(|m| successor_received && m.to == successor.id())
                .await;
        }
        let tail = original.last_index();
        assert_eq!(tail, applied + 1);
        assert_eq!(original.commit_index(), applied);
        assert_eq!(successor.last_index() == tail, successor_received);
        drop(abandoned);

        cluster.elect(1).await;
        assert!(successor.term() > term);
        // Both successors apply through the old index. Only the one which
        // inherited the completion can return that receipt to a retry.
        assert!(successor.applied_index() >= tail);
        let expected = if successor_received {
            &terminal
        } else {
            &pending
        };
        for member in &cluster.handles {
            assert_eq!(
                member
                    .with_state_machine(|s| s.get_control_state(NS, ID))
                    .await
                    .unwrap()
                    .as_ref(),
                Some(expected)
            );
        }
    }
}

#[tokio::test]
async fn the_original_row_survives_two_decisions_prepared_at_the_same_log_position() {
    use crate::zone_op_journal::{JournalRecord, JournalUpdate};
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let leader = cluster.handles[0].clone();
    let claim = leader
        .submit_to_channel(&put(row("PENDING", 1), true))
        .unwrap();
    for _ in 0..8 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(claim.await, Ok(Ok(CommandResult::Success))));

    let mut finish =
        Box::pin(leader.decide_zone_operation(ID, JournalUpdate::Complete(b"original receipt")));
    let mut renew = Box::pin(leader.decide_zone_operation(ID, JournalUpdate::Refresh(1)));
    assert!(poll(&mut finish).is_pending());
    assert!(poll(&mut renew).is_pending());
    for _ in 0..12 {
        cluster.round(|_| true).await;
    }
    let before = leader.last_index();
    // The next poll of each caller reads the same applied PENDING row and
    // queues its conditional append. The driver has not processed either.
    assert!(poll(&mut finish).is_pending());
    assert!(poll(&mut renew).is_pending());
    assert_eq!(leader.last_index(), before);
    for _ in 0..12 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(
        poll(&mut finish),
        Poll::Ready(Ok(CommandResult::Success))
    ));
    assert!(poll(&mut renew).is_pending());
    for _ in 0..12 {
        cluster.round(|_| true).await;
    }
    let Poll::Ready(Ok(CommandResult::Value(retained))) = poll(&mut renew) else {
        panic!("the losing refresh must replay the committed receipt");
    };
    let row: JournalRecord = serde_json::from_slice(&retained).unwrap();
    assert_eq!(row.receipt.as_deref(), Some(b"original receipt".as_slice()));
    assert_eq!(leader.last_index(), before + 1);
    for member in &cluster.handles {
        assert_eq!(
            member
                .with_state_machine(|sm| sm.get_control_state(NS, ID))
                .await
                .unwrap()
                .as_ref(),
            Some(&retained)
        );
    }
}

#[tokio::test]
async fn unrelated_appends_do_not_starve_a_zone_decision() {
    use crate::zone_op_journal::JournalUpdate;
    let mut cluster = Cluster::new();
    cluster.elect(0).await;
    let leader = cluster.handles[0].clone();
    let claim = leader
        .submit_to_channel(&put(row("PENDING", 1), true))
        .unwrap();
    for _ in 0..8 {
        cluster.round(|_| true).await;
    }
    assert!(matches!(claim.await, Ok(Ok(CommandResult::Success))));
    let mut finish =
        Box::pin(leader.decide_zone_operation(ID, JournalUpdate::Complete(b"receipt")));
    // Keep an unrelated write in flight even as every network message is delivered.
    // One hundred rounds are sufficient for many independent quorum reads and commits.
    for generation in 0..100 {
        let other = Command::SetMetadata {
            key: "/unrelated".into(),
            value: vec![generation],
        };
        drop(leader.submit_to_channel(&other).unwrap());
        cluster.round(|_| true).await;
        assert!(leader.last_index() > leader.applied_index());
        if let Poll::Ready(outcome) = poll(&mut finish) {
            assert!(matches!(outcome, Ok(CommandResult::Success)), "{outcome:?}");
            return;
        }
    }
    panic!("an unrelated Raft write in flight prevented the receipt from committing");
}
