//! What one round of the driver cost and what it came to see.
use std::time::Duration;

/// What one [`super::ZoneConsensusDriver::advance`] spent in each of its
/// durable steps, the commits it asked of each store, and the leadership it
/// came to see.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    /// Writing entries, hard state and configuration state to the log store.
    pub log: Duration,
    /// Log-store transactions of the round's writes and of its compaction.
    pub log_commits: u64,
    /// Applying committed entries to the state machine.
    pub apply: Duration,
    /// State-machine transactions of the entries the round applied and of
    /// its compaction.
    pub state_commits: u64,
    /// Entries applied.
    pub applied: usize,
    /// Snapshotting the state machine and compacting the log.
    pub compaction: Duration,
    /// The whole round.
    pub total: Duration,
    /// Set by a round that changed this member's role or the leader it follows.
    pub leadership: Option<Leadership>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leadership {
    pub role: raft::StateRole,
    /// Zero while the member knows no leader.
    pub leader: u64,
    pub term: u64,
}

#[cfg(test)]
mod commits;
#[cfg(test)]
mod crash;

#[cfg(test)]
mod tests {
    use super::super::test_cluster::{node, poll};
    use super::*;
    use crate::raft::Command;

    #[tokio::test]
    async fn a_round_reports_its_steps_and_the_leadership_it_came_to_see() {
        let (handle, mut driver, _dir) = node(1, &[1]);
        assert_eq!(*driver.round(), Round::default());

        driver.advance().await.unwrap();
        let elected = *driver.round();
        assert_eq!(
            elected.leadership,
            Some(Leadership {
                role: raft::StateRole::Leader,
                leader: 1,
                term: handle.term(),
            })
        );

        let mut write = Box::pin(handle.propose(Command::SetMetadata {
            key: "key".into(),
            value: b"value".to_vec(),
        }));
        assert!(poll(&mut write).is_pending());
        driver.process_messages();
        driver.advance().await.unwrap();
        let written = *driver.round();
        assert_eq!(written.leadership, None);
        assert_eq!(written.applied, 1);
        assert_eq!((written.log_commits, written.state_commits), (2, 1));
        for step in [written.log, written.apply] {
            assert!(step > Duration::ZERO, "{written:?}");
        }
        assert!(
            written.total >= written.log + written.apply + written.compaction,
            "{written:?}"
        );

        // A round with nothing to do costs nothing and sees nothing.
        driver.advance().await.unwrap();
        assert_eq!(*driver.round(), Round::default());
    }
}
