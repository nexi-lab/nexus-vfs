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

    let mut completion = Box::pin(leader.propose(put(terminal.clone(), false)));
    assert!(poll(&mut completion).is_pending());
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
