//! Admission of linearizable reads into the driver's Raft ReadIndex protocol.

use super::{RaftError, Result, StateMachine, TermLeader, ZoneConsensusDriver, READ_ROUNDS_BUDGET};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub(super) type ReadContext = [u8; 32];

/// Raft echoes an opaque context across nodes and retains it until quorum.
/// The prefix separates nodes and restarts. Within it, contexts sort in
/// admission order by their big-endian sequence.
pub(super) struct ReadRequestIds {
    prefix: [u8; 24],
    next: Option<u64>,
}

impl ReadRequestIds {
    pub(super) fn new(node_id: u64) -> Self {
        let mut prefix = [0; 24];
        prefix[..8].copy_from_slice(&node_id.to_be_bytes());
        prefix[8..].copy_from_slice(&rand::random::<[u8; 16]>());
        Self {
            prefix,
            next: Some(0),
        }
    }

    pub(super) fn allocate(&mut self) -> Option<ReadContext> {
        let next = self.next?;
        self.next = next.checked_add(1);
        let mut context = [0; 32];
        context[..24].copy_from_slice(&self.prefix);
        context[24..].copy_from_slice(&next.to_be_bytes());
        Some(context)
    }
}

/// What a ReadIndex request answers once the leader confirms it.
pub(super) enum ReadReply {
    /// Resolve once the local state machine has applied through the read
    /// index: a linearizable read.
    Applied(oneshot::Sender<Result<()>>),
    /// Resolve with the read index itself — the leader's commit index,
    /// confirmed — for a caller that waits for its own target.
    Index(oneshot::Sender<Result<u64>>),
    /// Resolve with the term and leader the driver holds when the round is
    /// answered: the leadership a quorum confirmed.
    Leader(oneshot::Sender<Result<TermLeader>>),
}

impl ReadReply {
    fn is_closed(&self) -> bool {
        match self {
            Self::Applied(tx) => tx.is_closed(),
            Self::Index(tx) => tx.is_closed(),
            Self::Leader(tx) => tx.is_closed(),
        }
    }
}

pub(super) struct PendingRead {
    reply: ReadReply,
    submitted: Option<(u64, Instant)>,
}

// A read asked in one term is asked again at once in the next, so the leader
// an election names takes it without this wait. The timed repeat is for a
// round lost within a term, and leaves a second round inside the read's own
// share of its budget, wherever in the budget an election ended. All callers
// pending at the time of a retry share one request, even during a partition.
pub(super) const READ_RETRY_INTERVAL: Duration = READ_ROUNDS_BUDGET.checked_div(2).unwrap();

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// Keep a ReadIndex request until Raft can accept it. A newly elected
    /// leader drops ReadIndex until it commits its first entry.
    pub(super) fn queue_read(&mut self, reply: ReadReply) {
        let Some(id) = self.read_request_ids.allocate() else {
            let exhausted = || RaftError::Config("ReadIndex request sequence exhausted".into());
            match reply {
                ReadReply::Applied(tx) => {
                    let _ = tx.send(Err(exhausted()));
                }
                ReadReply::Index(tx) => {
                    let _ = tx.send(Err(exhausted()));
                }
                ReadReply::Leader(tx) => {
                    let _ = tx.send(Err(exhausted()));
                }
            }
            return;
        };
        self.pending_reads_by_ctx.insert(
            id,
            PendingRead {
                reply,
                submitted: None,
            },
        );
    }

    pub(super) fn discard_closed_reads(&mut self) {
        self.pending_reads_by_ctx
            .retain(|_, read| !read.reply.is_closed());
    }

    pub(super) fn submit_ready_reads(&mut self, now: Instant) {
        let mut newest = loop {
            let Some(entry) = self.pending_reads_by_ctx.last_entry() else {
                return;
            };
            if !entry.get().reply.is_closed() {
                break entry;
            }
            entry.remove();
        };
        if self.raw_node.raft.leader_id == 0 || !self.raw_node.raft.commit_to_current_term() {
            return;
        }

        let term = self.raw_node.raft.term;
        if let Some((sent_term, sent_at)) = newest.get().submitted {
            if term == sent_term && now.saturating_duration_since(sent_at) < READ_RETRY_INTERVAL {
                return;
            }
        }
        let id = *newest.key();
        tracing::trace!(read_request_id = ?id, term, "raft.driver.read_index");
        self.raw_node.read_index(id.to_vec());
        newest.get_mut().submitted = Some((term, now));
    }

    pub(super) async fn promote_read_states(&mut self, states: Vec<raft::ReadState>) {
        if states.is_empty() {
            return;
        }
        let applied = self.state_machine.read().await.last_applied_index();
        let leader = self.term_leader();
        for state in states {
            let Ok(id) = ReadContext::try_from(state.request_ctx.as_slice()) else {
                tracing::warn!(
                    ctx_len = state.request_ctx.len(),
                    "raft.read_index: unexpected request_ctx length, dropping"
                );
                continue;
            };
            if self.commit_probe.answers(&id) {
                self.replication
                    .write()
                    .record_leader_commit(state.index, Instant::now());
                continue;
            }
            if !self
                .pending_reads_by_ctx
                .get(&id)
                .is_some_and(|read| read.submitted.is_some())
            {
                continue;
            }
            // A quorum round started after every caller through this context arrived.
            // A delayed reply can complete that prefix only.
            while let Some(entry) = self.pending_reads_by_ctx.first_entry() {
                if entry.key() > &id {
                    break;
                }
                let request = entry.remove();
                match request.reply {
                    ReadReply::Index(tx) => {
                        let _ = tx.send(Ok(state.index));
                    }
                    ReadReply::Leader(tx) => {
                        let _ = tx.send(Ok(leader));
                    }
                    ReadReply::Applied(tx) if applied >= state.index => {
                        let _ = tx.send(Ok(()));
                    }
                    ReadReply::Applied(tx) => self.applied_waiters.push((state.index, tx)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::node::{test_cluster::*, RaftMsg};
    use raft::eraftpb::{Message, MessageType};
    #[cfg(all(feature = "grpc", has_protos))]
    use std::future::Future;
    #[cfg(all(feature = "grpc", has_protos))]
    use std::pin::Pin;
    use std::task::Poll;
    use std::time::Duration;

    /// Whether `context` is a linearizable read `driver` still holds — as
    /// opposed to its commit probe, which shares the ReadIndex wire.
    fn is_pending_read(driver: &Driver, context: &[u8]) -> bool {
        driver
            .pending_reads_by_ctx
            .keys()
            .any(|pending| pending[..] == *context)
    }

    /// A zone's only voter leads from construction, and its reads wait for
    /// the first entry of its term to commit and apply.
    #[tokio::test]
    async fn read_at_a_sole_voters_opening_waits_for_its_terms_first_commit() {
        let (handle, mut driver, _dir) = node(1, &[]);
        assert!(handle.is_leader());
        assert!(!driver.raw_node.raft.commit_to_current_term());
        let mut read = Box::pin(handle.read_linearizable(StateMachine::last_applied_index));
        assert!(poll(&mut read).is_pending());
        driver.process_messages();
        // Exercise the exact open -> read -> persist ordering without a
        // scheduler race, sleeps, retries or a longer timeout.
        driver.advance().await.unwrap();
        assert!(driver.raw_node.raft.commit_to_current_term());
        assert!(poll(&mut read).is_pending());
        assert!(driver.has_ready(), "the waiting read must prevent parking");
        driver.advance().await.unwrap();
        assert!(matches!(poll(&mut read), Poll::Ready(Ok(index)) if index >= 2));
        assert!(driver.pending_reads_by_ctx.is_empty());
        assert!(driver.applied_waiters.is_empty());
    }

    /// A member of a zone that has no leader yet holds its read through its
    /// own election and answers it from the term it opens.
    #[tokio::test]
    async fn read_queued_before_election_completes_after_commit_and_apply() {
        let mut cluster = Cluster::new();
        let candidate = cluster.handles[0].clone();
        let mut read = Box::pin(candidate.read_linearizable(StateMachine::last_applied_index));
        assert!(poll(&mut read).is_pending());
        cluster.round(|_| true).await;
        assert!(poll(&mut read).is_pending());
        cluster.elect(0).await;
        for _ in 0..4 {
            cluster.round(|_| true).await;
        }
        assert!(matches!(poll(&mut read), Poll::Ready(Ok(index)) if index >= 1));
        assert!(cluster.drivers[0].pending_reads_by_ctx.is_empty());
        assert!(cluster.drivers[0].applied_waiters.is_empty());
    }

    #[cfg(all(feature = "grpc", has_protos))]
    #[tokio::test]
    async fn confirmed_read_deadline_covers_waiting_for_the_state_machine() {
        let (handle, mut driver, _dir) = node(1, &[]);
        driver.advance().await.unwrap();
        let mut read = Box::pin(handle.confirmed_read(|_| -> crate::raft::Result<()> {
            panic!("a timed-out read must not evaluate its query")
        }));
        assert!(poll(&mut read).is_pending());
        driver.process_messages();
        driver.advance().await.unwrap();
        assert!(driver.pending_reads_by_ctx.is_empty() && driver.applied_waiters.is_empty());

        let writer = handle.state_machine.write().await;
        assert!(poll(&mut read).is_pending());
        let result = tokio::time::timeout(3 * crate::raft::REPLICA_READ_BUDGET, read)
            .await
            .expect("the read budget must also bound lock acquisition");
        assert!(matches!(
            result,
            Err(crate::raft::RaftError::ReadBarrierTimeout)
        ));
        drop(writer);
    }

    #[cfg(all(feature = "grpc", has_protos))]
    #[tokio::test]
    async fn a_released_store_answers_where_it_applied_and_any_other_waits_for_a_leader() {
        use crate::raft::{MemberReader, RaftStorage, StorageUpgrade};

        // Each node is one of two voters, and the other is away: no replica
        // here hears a leader.
        let released = tempfile::TempDir::new().unwrap();
        let (handle, _driver) =
            open_governed(1, &[1, 2], released.path(), StorageUpgrade::refused());
        assert!(!handle.storage_upgradable());
        let applied = handle
            .confirmed_unless_released(|sm| Ok(sm.last_applied_index()))
            .await
            .expect("a store that keeps the released format answers where it has applied");
        assert_eq!(
            applied,
            handle.state_machine.read().await.last_applied_index()
        );

        // One store may leave the format. The other left it under an earlier
        // process, and this process may not take a store out.
        let may_leave = tempfile::TempDir::new().unwrap();
        let has_left = tempfile::TempDir::new().unwrap();
        RaftStorage::open(has_left.path())
            .unwrap()
            .governed_by(StorageUpgrade::allowed())
            .prepare_local_reader(MemberReader::MetadataPresence)
            .unwrap();
        for (directory, upgrade) in [
            (may_leave.path(), StorageUpgrade::allowed()),
            (has_left.path(), StorageUpgrade::refused()),
        ] {
            let (handle, mut driver) = open_governed(1, &[1, 2], directory, upgrade);
            assert!(handle.storage_upgradable());
            let mut read = Box::pin(handle.confirmed_unless_released(
                |_| -> crate::raft::Result<()> {
                    panic!("a read without a leader must not answer")
                },
            ));
            assert!(poll(&mut read).is_pending());
            driver.process_messages();
            driver.advance().await.unwrap();
            assert!(poll(&mut read).is_pending());
            let result = tokio::time::timeout(3 * crate::raft::REPLICA_READ_BUDGET, read)
                .await
                .expect("the read budget bounds the wait for a leader");
            assert!(matches!(
                result,
                Err(crate::raft::RaftError::ReadBarrierTimeout)
            ));
        }
    }

    /// A read its caller gave up while the leader's term was still opening
    /// is gone by the round that opens the term, which leaves nothing to do.
    #[tokio::test]
    async fn cancelled_read_is_removed_before_its_term_opens() {
        let (handle, mut driver, _dir) = node(1, &[]);
        assert!(!driver.raw_node.raft.commit_to_current_term());
        let mut read = Box::pin(handle.read_linearizable(|_| ()));
        assert!(poll(&mut read).is_pending());
        driver.process_messages();
        assert_eq!(driver.pending_reads_by_ctx.len(), 1);
        drop(read);
        driver.advance().await.unwrap();
        assert!(driver.raw_node.raft.commit_to_current_term());
        assert!(driver.pending_reads_by_ctx.is_empty());
        assert!(!driver.has_ready());
    }

    #[tokio::test]
    async fn follower_read_before_leader_exists_uses_read_index_after_election() {
        let mut cluster = Cluster::new();
        let follower = cluster.handles[2].clone();
        let mut read = Box::pin(follower.read_linearizable(StateMachine::last_applied_index));
        assert!(poll(&mut read).is_pending());
        cluster.round(|_| true).await;
        assert!(poll(&mut read).is_pending());
        cluster.elect(0).await;
        assert!(matches!(poll(&mut read), Poll::Ready(Ok(index)) if index >= 1));
    }

    #[tokio::test]
    async fn committed_term_does_not_replace_read_index_quorum() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let leader = cluster.handles[0].clone();
        let mut read = Box::pin(leader.read_linearizable(|_| ()));
        assert!(poll(&mut read).is_pending());
        let mut held = Vec::new();
        for _ in 0..4 {
            cluster
                .round(|message| {
                    held.push(message.clone());
                    false
                })
                .await;
            assert!(poll(&mut read).is_pending());
        }
        assert!(held.iter().any(
            |message| message.get_msg_type() == MessageType::MsgHeartbeat
                && !message.context.is_empty()
        ));
        for msg in held {
            cluster.handles[msg.to as usize - 1]
                .msg_tx
                .try_send(RaftMsg::Step { msg })
                .unwrap();
        }
        for _ in 0..4 {
            cluster.round(|_| true).await;
        }
        assert!(matches!(poll(&mut read), Poll::Ready(Ok(()))));
    }

    #[tokio::test]
    async fn pending_follower_read_keeps_its_context_across_leader_change() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let follower = cluster.handles[2].clone();
        let mut read = Box::pin(follower.read_linearizable(|_| ()));
        assert!(poll(&mut read).is_pending());
        let mut forwarded = Vec::new();
        cluster
            .round(|message| {
                if message.get_msg_type() == MessageType::MsgReadIndex {
                    forwarded.push(message.entries[0].data.clone());
                    false
                } else {
                    true
                }
            })
            .await;
        // Followers' commit probes are ReadIndex traffic too; the read is the
        // one its node still holds pending.
        let context = forwarded
            .into_iter()
            .find(|context| is_pending_read(&cluster.drivers[2], context))
            .expect("read was forwarded to the original leader");
        assert!(poll(&mut read).is_pending());
        let term = cluster.drivers[2].raw_node.raft.term;
        campaign(&cluster.handles[1], &mut cluster.drivers[1]);
        let mut resubmitted = false;
        for _ in 0..12 {
            cluster
                .round(|message| {
                    if message.get_msg_type() == MessageType::MsgReadIndex
                        && message.entries[0].data == context
                    {
                        assert_eq!(message.to, 2);
                        resubmitted = true;
                    }
                    true
                })
                .await;
        }
        assert!(cluster.handles[1].is_leader());
        assert!(cluster.drivers[2].raw_node.raft.term > term);
        assert!(resubmitted);
        assert!(matches!(poll(&mut read), Poll::Ready(Ok(()))));
    }

    fn carries_read(message: &Message, kind: MessageType, id: &ReadContext) -> bool {
        message.get_msg_type() == kind
            && message
                .entries
                .first()
                .is_some_and(|e| e.data[..] == id[..])
    }

    /// A follower's read loses one round in a zone that names its leader
    /// `leaderless` after the read arrived. The repeat answers the read while
    /// the follower's clock is inside the replica read budget.
    async fn recover_single_read(loss: MessageType, leaderless: Duration) {
        let mut cluster = Cluster::new();
        if leaderless.is_zero() {
            cluster.elect(0).await;
        }
        let follower = cluster.handles[2].clone();
        let mut read = Box::pin(follower.read_linearizable(StateMachine::last_applied_index));
        assert!(poll(&mut read).is_pending());
        cluster.drivers[2].process_messages();
        let id = *cluster.drivers[2]
            .pending_reads_by_ctx
            .keys()
            .next()
            .unwrap();
        // The cluster fixture schedules elections explicitly, so each
        // driver's tick clock, the one advance_ready reads, moves only here.
        let arrival = cluster.drivers[2].last_tick;
        if !leaderless.is_zero() {
            cluster
                .round(|m| {
                    assert!(!carries_read(m, MessageType::MsgReadIndex, &id));
                    true
                })
                .await;
            cluster.drivers[2].last_tick += leaderless;
            campaign(&cluster.handles[0], &mut cluster.drivers[0]);
        }
        let mut dropped = 0;
        let mut sent = 0;
        for _ in 0..16 {
            cluster
                .round(|m| {
                    sent += usize::from(carries_read(m, MessageType::MsgReadIndex, &id));
                    if dropped == 0 && carries_read(m, loss, &id) {
                        dropped += 1;
                        return false;
                    }
                    true
                })
                .await;
        }
        assert_eq!(dropped, 1);
        assert_eq!(sent, 1);
        let term = cluster.drivers[2].raw_node.raft.term;
        let tick_before_retry = READ_RETRY_INTERVAL - Duration::from_nanos(1);
        cluster.drivers[2].last_tick += tick_before_retry;
        cluster
            .round(|m| {
                assert!(!carries_read(m, MessageType::MsgReadIndex, &id));
                true
            })
            .await;
        assert!(poll(&mut read).is_pending());
        cluster.drivers[2].last_tick += Duration::from_nanos(1);
        for _ in 0..8 {
            cluster
                .round(|m| {
                    sent += usize::from(carries_read(m, MessageType::MsgReadIndex, &id));
                    true
                })
                .await;
        }
        assert_eq!(sent, 2, "one retry of the original request");
        assert_eq!(cluster.drivers[2].raw_node.raft.term, term);
        assert!(matches!(poll(&mut read), Poll::Ready(Ok(index)) if index >= 1));
        assert!(cluster.drivers[2].last_tick - arrival < crate::raft::REPLICA_READ_BUDGET);
    }

    #[tokio::test]
    async fn lone_follower_read_recovers_from_one_lost_request() {
        recover_single_read(MessageType::MsgReadIndex, Duration::ZERO).await;
    }

    #[tokio::test]
    async fn lone_follower_read_recovers_from_one_lost_reply() {
        recover_single_read(MessageType::MsgReadIndexResp, Duration::ZERO).await;
    }

    #[tokio::test]
    async fn a_read_that_waited_out_the_longest_election_recovers_a_lost_round_in_its_budget() {
        recover_single_read(
            MessageType::MsgReadIndex,
            crate::raft::node::LONGEST_ELECTION_WAIT,
        )
        .await;
    }

    #[tokio::test]
    async fn concurrent_reads_share_one_round_per_retry_and_still_require_quorum() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let follower = cluster.handles[2].clone();
        let mut reads: Vec<_> = (0..64)
            .map(|_| Box::pin(follower.leader_commit_index()))
            .collect();
        for read in &mut reads {
            assert!(poll(read).is_pending());
        }
        cluster.drivers[2].process_messages();
        let ids: Vec<_> = cluster.drivers[2]
            .pending_reads_by_ctx
            .keys()
            .copied()
            .collect();
        assert_eq!(ids.len(), 64);
        let mut sent = Vec::new();
        for _ in 0..3 {
            for _ in 0..5 {
                cluster
                    .round(|m| {
                        if m.get_msg_type() == MessageType::MsgReadIndex {
                            if let Some(id) = ids.iter().find(|id| m.entries[0].data[..] == id[..])
                            {
                                sent.push(*id);
                            }
                        }
                        m.from != 1 || m.get_msg_type() != MessageType::MsgHeartbeat
                    })
                    .await;
            }
            assert!(reads.iter_mut().all(|read| poll(read).is_pending()));
            cluster.drivers[2].last_tick += READ_RETRY_INTERVAL;
        }
        assert_eq!(sent, vec![*ids.last().unwrap(); 3]);
        for _ in 0..8 {
            cluster.round(|_| true).await;
        }
        for read in &mut reads {
            assert!(matches!(poll(read), Poll::Ready(Ok(index)) if index >= 1));
        }
        assert!(cluster.drivers[2].pending_reads_by_ctx.is_empty());
    }

    #[tokio::test]
    async fn late_or_duplicate_response_cannot_release_a_later_caller() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let follower = cluster.handles[2].clone();
        let mut first = Box::pin(follower.leader_commit_index());
        assert!(poll(&mut first).is_pending());
        cluster.drivers[2].process_messages();
        let id = *cluster.drivers[2]
            .pending_reads_by_ctx
            .keys()
            .next()
            .unwrap();
        let mut response = None;
        for _ in 0..8 {
            cluster
                .round(|m| {
                    if carries_read(m, MessageType::MsgReadIndexResp, &id) {
                        response = Some(m.clone());
                        return false;
                    }
                    true
                })
                .await;
        }
        let response = response.expect("response from the first quorum");
        let mut second = Box::pin(follower.read_linearizable(|_| ()));
        assert!(poll(&mut second).is_pending());
        for _ in 0..2 {
            follower
                .msg_tx
                .try_send(RaftMsg::Step {
                    msg: response.clone(),
                })
                .unwrap();
            cluster
                .round(|m| m.get_msg_type() != MessageType::MsgReadIndex)
                .await;
            assert!(poll(&mut second).is_pending());
        }
        assert!(matches!(poll(&mut first), Poll::Ready(Ok(_))));
        cluster.drivers[2].last_tick += READ_RETRY_INTERVAL;
        for _ in 0..8 {
            cluster.round(|_| true).await;
        }
        assert!(matches!(poll(&mut second), Poll::Ready(Ok(()))));
    }

    #[tokio::test]
    async fn simultaneous_reads_from_all_replicas_have_distinct_contexts() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let handles = cluster.handles.clone();
        let mut reads: Vec<_> = handles
            .iter()
            .map(|handle| Box::pin(handle.read_linearizable(StateMachine::last_applied_index)))
            .collect();
        for read in &mut reads {
            assert!(poll(read).is_pending());
        }
        for _ in 0..12 {
            cluster.round(|_| true).await;
        }
        for (node, read) in reads.iter_mut().enumerate() {
            assert!(
                matches!(poll(read), Poll::Ready(Ok(index)) if index >= 1),
                "node {node}'s read must retain its own quorum response"
            );
        }
        assert!(cluster
            .drivers
            .iter()
            .all(|driver| driver.pending_reads_by_ctx.is_empty()));
    }

    #[tokio::test]
    async fn delayed_response_from_before_restart_cannot_complete_a_new_read() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let old_handle = cluster.handles[2].clone();
        let mut old_read = Box::pin(old_handle.read_linearizable(|_| ()));
        assert!(poll(&mut old_read).is_pending());
        let mut responses = Vec::new();
        for _ in 0..8 {
            cluster
                .round(|message| {
                    if message.to == 3 && message.get_msg_type() == MessageType::MsgReadIndexResp {
                        responses.push(message.clone());
                        false
                    } else {
                        true
                    }
                })
                .await;
        }
        let mut answers = responses
            .into_iter()
            .filter(|message| is_pending_read(&cluster.drivers[2], &message.entries[0].data));
        let response = answers.next().expect("leader confirmed the original read");
        assert!(answers.next().is_none(), "the read is confirmed once");
        let original_term = response.term;
        assert!(poll(&mut old_read).is_pending());
        drop(old_read);
        drop(old_handle);
        drop(cluster.handles.pop().unwrap());
        drop(cluster.drivers.pop().unwrap());

        let (handle, driver) = open_node(3, &[1, 2, 3], cluster._dirs[2].path());
        cluster.handles.push(handle);
        cluster.drivers.push(driver);
        let new_handle = cluster.handles[2].clone();
        let mut new_read = Box::pin(new_handle.read_linearizable(|_| ()));
        assert!(poll(&mut new_read).is_pending());
        cluster.handles[2]
            .msg_tx
            .try_send(RaftMsg::Step { msg: response })
            .unwrap();
        cluster.drivers[2].process_messages();
        cluster.drivers[2].advance().await.unwrap();
        assert_eq!(cluster.drivers[2].raw_node.raft.term, original_term);
        assert!(
            poll(&mut new_read).is_pending(),
            "the prior driver's response must not authorize the new read"
        );

        // Keep the same leader and term, so only the request incarnation
        // separates the old response from this reader's quorum exchange.
        cluster.drivers[0].raw_node.ping();
        for _ in 0..8 {
            cluster.round(|_| true).await;
        }
        assert_eq!(cluster.drivers[2].raw_node.raft.term, original_term);
        assert!(matches!(poll(&mut new_read), Poll::Ready(Ok(()))));
    }

    /// The leader commits and applies `/forwarded` while node 3 hears
    /// nothing — what a follower holds once the leader answered its forward.
    #[cfg(all(feature = "grpc", has_protos))]
    async fn commit_unseen_by_node_3(cluster: &mut Cluster) -> crate::raft::CommandResult {
        let leader = cluster.handles[0].clone();
        let mut write = Box::pin(leader.propose(crate::raft::Command::SetMetadata {
            key: "/forwarded".into(),
            value: b"v".to_vec(),
        }));
        for _ in 0..12 {
            cluster.round(|message| message.to != 3).await;
            if let Poll::Ready(result) = poll(&mut write) {
                return result.expect("the leader commits with node 2");
            }
        }
        panic!("the leader commits with node 2");
    }

    #[cfg(all(feature = "grpc", has_protos))]
    #[tokio::test]
    async fn shared_quorum_proof_does_not_skip_the_older_readers_apply_fence() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        commit_unseen_by_node_3(&mut cluster).await;
        let committed = cluster.handles[0].applied_index();
        let follower = cluster.handles[2].clone();
        let mut applied = Box::pin(follower.read_linearizable(StateMachine::last_applied_index));
        let mut index = Box::pin(follower.leader_commit_index());
        assert!(poll(&mut applied).is_pending());
        assert!(poll(&mut index).is_pending());
        for _ in 0..8 {
            cluster
                .round(|m| m.to != 3 || m.get_msg_type() == MessageType::MsgReadIndexResp)
                .await;
        }
        assert!(matches!(poll(&mut index), Poll::Ready(Ok(i)) if i >= committed));
        assert!(follower.applied_index() < committed);
        assert!(poll(&mut applied).is_pending());
        cluster.drivers[0].raw_node.ping();
        for _ in 0..12 {
            cluster.round(|_| true).await;
        }
        assert!(matches!(poll(&mut applied), Poll::Ready(Ok(i)) if i >= committed));
    }

    /// Drive the cluster, a heartbeat per round standing in for the ticks the
    /// harness does not run, until `visible` resolves.
    #[cfg(all(feature = "grpc", has_protos))]
    async fn settle<F>(
        cluster: &mut Cluster,
        visible: &mut Pin<Box<F>>,
        deliver: impl Fn(&Message) -> bool,
    ) -> F::Output
    where
        F: Future,
    {
        let give_up = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < give_up {
            cluster.drivers[0].raw_node.ping();
            cluster.round(&deliver).await;
            if let Poll::Ready(output) = poll(visible) {
                return output;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the follower's answer never came");
    }

    #[cfg(all(feature = "grpc", has_protos))]
    fn has_forwarded_write(driver: &Driver) -> bool {
        driver
            .state_machine
            .try_read()
            .expect("state machine idle between rounds")
            .get_metadata("/forwarded")
            .unwrap()
            .is_some()
    }

    /// A forwarded write is reported only once the follower's own replica has
    /// applied it — whether the leader named the index covering it (this
    /// build) or left `ProposeResponse.applied_index` off the wire (a leader
    /// that predates it), in which case the follower learns the leader's
    /// commit index through ReadIndex rather than taking the absent field
    /// as index 0.
    #[cfg(all(feature = "grpc", has_protos))]
    #[tokio::test]
    async fn a_forwarded_write_is_reported_once_visible_here_whether_or_not_the_leader_names_its_index(
    ) {
        for reported in [true, false] {
            let mut cluster = Cluster::new();
            cluster.elect(0).await;
            let result = commit_unseen_by_node_3(&mut cluster).await;
            let index = cluster.handles[0].applied_index();
            let follower = cluster.handles[2].clone();
            assert!(follower.applied_index() < index);
            let mut visible = Box::pin(follower.applied_here(
                crate::raft::proposal::Committed {
                    result,
                    index: reported.then_some(index),
                },
                tokio::time::Instant::now() + Duration::from_secs(30),
            ));
            assert!(
                poll(&mut visible).is_pending(),
                "not reported while this replica lacks the write (index reported: {reported})"
            );
            settle(&mut cluster, &mut visible, |_| true)
                .await
                .expect("the write becomes visible here");
            assert!(
                has_forwarded_write(&cluster.drivers[2]),
                "reported: {reported}"
            );
            assert!(follower.applied_index() >= index);
            assert!(follower.own_writes_applied());
        }
    }

    /// A follower that learns the covering index but cannot apply through it
    /// in time says so — with the index — and keeps it as the floor its reads
    /// wait for.
    #[cfg(all(feature = "grpc", has_protos))]
    #[tokio::test]
    async fn an_unreported_index_learned_but_not_applied_in_time_is_committed_not_visible() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let result = commit_unseen_by_node_3(&mut cluster).await;
        let entry = cluster.handles[0].applied_index();
        let follower = cluster.handles[2].clone();
        let mut visible = Box::pin(follower.applied_here(
            crate::raft::proposal::Committed {
                result,
                index: None,
            },
            // Room for the ReadIndex round trip on a loaded host; the apply
            // can never happen, since node 3 receives no appends.
            tokio::time::Instant::now() + Duration::from_secs(3),
        ));
        let starved = |message: &Message| {
            message.to != 3
                || !matches!(
                    message.get_msg_type(),
                    MessageType::MsgAppend | MessageType::MsgSnapshot
                )
        };
        match settle(&mut cluster, &mut visible, starved).await {
            Err(crate::raft::RaftError::CommittedNotVisible {
                index: Some(index),
                applied,
                ..
            }) => {
                assert!(index >= entry, "the leader's commit covers the write");
                assert!(applied < entry);
            }
            other => panic!("expected CommittedNotVisible with the learned index, got {other:?}"),
        }
        assert!(!has_forwarded_write(&cluster.drivers[2]));
        assert!(!follower.own_writes_applied(), "reads here wait for it");
    }

    #[test]
    fn read_request_sequence_never_wraps_to_an_existing_context() {
        let mut ids = ReadRequestIds::new(7);
        let first = ids.allocate().unwrap();
        assert_eq!(&first[..8], &7_u64.to_be_bytes());
        assert_eq!(&first[24..], &0_u64.to_be_bytes());
        ids.next = Some(u64::MAX);
        let last = ids.allocate().unwrap();
        assert_eq!(&last[..24], &first[..24]);
        assert_eq!(&last[24..], &u64::MAX.to_be_bytes());
        assert_ne!(first, last);
        assert!(ids.allocate().is_none());
        assert!(ids.allocate().is_none());
    }
}
