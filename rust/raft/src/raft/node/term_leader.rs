//! The leader a member follows in a term, and a quorum's confirmation of it.

use super::{
    bounded_replica_read, channel_try_send_err, oneshot, RaftError, RaftMsg, Result, StateMachine,
    ZoneConsensus, ZoneConsensusDriver,
};

/// The leader a member follows in a term. A term has one leader, so two equal
/// values with a leader name the same leadership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermLeader {
    pub term: u64,
    /// `None` while the member knows no leader.
    pub leader: Option<u64>,
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// The leader this member follows, from its published status. The term is
    /// read first: a value torn across a status update names a term the
    /// member has left, so it equals no later confirmation and costs its
    /// caller one more ask.
    pub fn term_leader(&self) -> TermLeader {
        let term = self.term();
        TermLeader {
            term,
            leader: self.leader_id(),
        }
    }

    /// The leader a quorum confirms in a ReadIndex round that starts after
    /// this call, as the driver holds it when the round is answered.
    /// `ReadBarrierTimeout` when no leader answers within the replica read
    /// budget.
    pub async fn confirmed_term_leader(&self) -> Result<TermLeader> {
        bounded_replica_read(async {
            let (tx, rx) = oneshot::channel();
            self.msg_tx
                .try_send(RaftMsg::ConfirmLeader { tx })
                .map_err(channel_try_send_err)?;
            rx.await.map_err(|_| RaftError::ChannelClosed)?
        })
        .await
    }

    /// Whether the leader in `seen` has led its term from that observation
    /// through this call. Terms only grow and a term has one leader, so the
    /// same leader in the same term, confirmed by a quorum round that starts
    /// now, led throughout. An observation without a leader, another leader
    /// or term, and a round the zone does not answer now (no leader within
    /// the read budget, or a driver whose queue is full) are `false`. An
    /// error is a driver that takes no round at any time.
    pub async fn leader_held_since(&self, seen: TermLeader) -> Result<bool> {
        match self.confirmed_term_leader().await {
            Ok(confirmed) => Ok(seen.leader.is_some() && confirmed == seen),
            Err(RaftError::ReadBarrierTimeout | RaftError::ChannelFull(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn term_leader(&self) -> TermLeader {
        let raft = &self.raw_node.raft;
        TermLeader {
            term: raft.term,
            leader: (raft.leader_id != 0).then_some(raft.leader_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_cluster::{poll, Cluster};
    use super::*;
    use std::task::Poll;

    async fn settle(cluster: &mut Cluster) {
        for _ in 0..8 {
            cluster.round(|_| true).await;
        }
    }

    #[tokio::test]
    async fn the_same_leader_in_the_same_term_has_held() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        for member in 0..3 {
            let handle = cluster.handles[member].clone();
            let seen = handle.term_leader();
            assert_eq!(seen.leader, Some(1));
            let mut held = Box::pin(handle.leader_held_since(seen));
            assert!(poll(&mut held).is_pending());
            settle(&mut cluster).await;
            assert!(
                matches!(poll(&mut held), Poll::Ready(Ok(true))),
                "member {member}"
            );
        }
    }

    #[tokio::test]
    async fn a_round_answered_under_another_leader_has_not_held() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let follower = cluster.handles[2].clone();
        let seen = follower.term_leader();
        cluster.elect(1).await;
        let mut held = Box::pin(follower.leader_held_since(seen));
        assert!(poll(&mut held).is_pending());
        settle(&mut cluster).await;
        assert!(matches!(poll(&mut held), Poll::Ready(Ok(false))));

        let mut confirmed = Box::pin(follower.confirmed_term_leader());
        assert!(poll(&mut confirmed).is_pending());
        settle(&mut cluster).await;
        let Poll::Ready(Ok(confirmed)) = poll(&mut confirmed) else {
            panic!("the new leader answers the round");
        };
        assert_eq!(confirmed.leader, Some(2));
        assert!(confirmed.term > seen.term);
        assert_eq!(confirmed, cluster.drivers[2].term_leader());
    }

    #[tokio::test]
    async fn an_observation_without_a_leader_has_not_held() {
        let mut cluster = Cluster::new();
        let member = cluster.handles[1].clone();
        let seen = member.term_leader();
        assert_eq!(seen.leader, None);
        cluster.elect(0).await;
        let mut held = Box::pin(member.leader_held_since(seen));
        assert!(poll(&mut held).is_pending());
        settle(&mut cluster).await;
        assert!(matches!(poll(&mut held), Poll::Ready(Ok(false))));
    }

    /// The published status still names the leader. The round is what finds
    /// that it no longer answers.
    #[tokio::test]
    async fn a_leader_that_answers_no_round_has_not_held() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let follower = cluster.handles[1].clone();
        let seen = follower.term_leader();
        let held = tokio::spawn(async move { follower.leader_held_since(seen).await });
        let started = std::time::Instant::now();
        while !held.is_finished() {
            cluster
                .round(|message| message.from != 1 && message.to != 1)
                .await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(matches!(held.await.unwrap(), Ok(false)));
        assert!(started.elapsed() >= crate::raft::node::REPLICA_READ_BUDGET);
        assert_eq!(cluster.handles[1].term_leader(), seen);
    }

    #[tokio::test]
    async fn a_driver_whose_queue_is_full_has_not_confirmed_its_leader() {
        let (handle, _driver, _directory) = super::super::test_cluster::node(1, &[1]);
        let seen = handle.term_leader();
        let mut waiting = Vec::new();
        for _ in 0..super::super::DRIVER_CHANNEL_CAPACITY {
            let (tx, rx) = oneshot::channel();
            handle
                .msg_tx
                .try_send(RaftMsg::LeaderCommit { tx })
                .map_err(channel_try_send_err)
                .unwrap();
            waiting.push(rx);
        }
        assert!(matches!(
            handle.confirmed_term_leader().await,
            Err(RaftError::ChannelFull(_))
        ));
        assert!(matches!(handle.leader_held_since(seen).await, Ok(false)));
    }

    #[tokio::test]
    async fn a_stopped_driver_takes_no_round() {
        let (handle, driver, _directory) = super::super::test_cluster::node(1, &[1]);
        let seen = handle.term_leader();
        drop(driver);
        assert!(matches!(
            handle.leader_held_since(seen).await,
            Err(RaftError::ChannelClosed)
        ));
    }
}
