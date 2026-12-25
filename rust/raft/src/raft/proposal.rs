//! Proposal deadlines and retries after a definite pre-submission refusal.

/// Commit budget shared by local proposals, forwarding and forwarded RPCs.
pub(crate) const PROPOSAL_TIMEOUT_SECS: u64 = 10;

/// How long a proposal waits for its zone to name a leader: the longest
/// election wait twice, and a second for the rounds of votes.
#[cfg(all(feature = "grpc", has_protos))]
pub(super) const LEADER_DISCOVERY_TIMEOUT: std::time::Duration = super::node::LONGEST_ELECTION_WAIT
    .saturating_mul(2)
    .saturating_add(std::time::Duration::from_secs(1));

/// A command the leader applied: its result, and the index the leader had
/// applied when it answered, when it says so. Every entry through that index
/// is committed, the command's own included, so a replica that has applied
/// through it observes the command. `None` is a leader that did not report
/// the index (one that predates the field), not index 0.
#[cfg(all(feature = "grpc", has_protos))]
#[derive(Debug)]
pub(crate) struct Committed {
    pub(crate) result: super::CommandResult,
    pub(crate) index: Option<u64>,
}

pub(super) async fn wait_for_commit(
    receiver: tokio::sync::oneshot::Receiver<super::Result<super::CommandResult>>,
    deadline: tokio::time::Instant,
) -> super::Result<super::CommandResult> {
    match tokio::time::timeout_at(deadline, receiver).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(super::RaftError::ProposalDropped),
        Err(_) => Err(super::RaftError::Timeout(PROPOSAL_TIMEOUT_SECS)),
    }
}

#[cfg(all(feature = "grpc", has_protos))]
pub(super) async fn retry_leader_refusals<T, F, Fut>(
    deadline: tokio::time::Instant,
    current_leader: impl Fn() -> Option<u64>,
    mut attempt: F,
) -> super::Result<T>
where
    F: FnMut(Option<u64>) -> Fut,
    Fut: std::future::Future<Output = super::Result<T>>,
{
    use super::RaftError;
    use std::time::Duration;
    use tokio::time::{sleep_until, timeout_at, Instant};

    let mut destination = current_leader();
    loop {
        let result = timeout_at(deadline, attempt(destination))
            .await
            .map_err(|_| RaftError::Timeout(PROPOSAL_TIMEOUT_SECS))?;
        let wait_for_new_leader = match &result {
            Err(RaftError::NotLeader { .. }) => false,
            Err(RaftError::NotSubmitted { .. }) => true,
            _ => return result,
        };
        // An explicit leader refusal can be retried on the same route. A failed
        // dial supplies no redirect. Wait for Raft to name a different leader.
        let (until, interval) = if wait_for_new_leader {
            (
                deadline.min(Instant::now() + LEADER_DISCOVERY_TIMEOUT),
                Duration::from_millis(100),
            )
        } else {
            (deadline, Duration::from_millis(20))
        };
        loop {
            sleep_until((Instant::now() + interval).min(until)).await;
            if Instant::now() >= until {
                return result;
            }
            let next = current_leader();
            if !wait_for_new_leader || (next.is_some() && next != destination) {
                destination = next;
                break;
            }
        }
    }
}

#[cfg(all(test, feature = "grpc", has_protos))]
mod tests {
    use super::retry_leader_refusals;
    use crate::raft::{Command, FullStateMachine, RaftError, StateMachine};
    use crate::storage::RedbStore;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::time::Instant;

    fn state(directory: &std::path::Path) -> Arc<Mutex<FullStateMachine>> {
        let store = RedbStore::open(directory.join("state.redb")).unwrap();
        Arc::new(Mutex::new(FullStateMachine::new(&store).unwrap()))
    }

    fn increment(state: &Mutex<FullStateMachine>) {
        let mut state = state.lock().unwrap();
        let index = state.last_applied_index() + 1;
        state
            .apply(
                index,
                &Command::AdjustCounter {
                    key: "/references".into(),
                    delta: 1,
                },
            )
            .unwrap();
    }

    fn count(state: &Mutex<FullStateMachine>) -> i64 {
        let bytes = state
            .lock()
            .unwrap()
            .get_metadata("/references")
            .unwrap()
            .unwrap();
        i64::from_be_bytes(bytes.try_into().unwrap())
    }

    #[tokio::test]
    async fn a_definite_refusal_can_retry_without_duplicating_a_counter() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(directory.path());
        let attempts = AtomicUsize::new(0);
        retry_leader_refusals(
            Instant::now() + Duration::from_secs(5),
            || Some(1),
            |_| async {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(RaftError::NotLeader { leader_hint: None });
                }
                increment(&state);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(count(&state), 1);
    }

    fn connection_refused() -> RaftError {
        RaftError::NotSubmitted {
            endpoint: "old-leader".into(),
            reason: "connection refused".into(),
        }
    }

    #[tokio::test]
    async fn an_unsent_counter_waits_for_a_new_leader_and_commits_once() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(directory.path());
        let mut attempts = Vec::new();
        let observations = AtomicUsize::new(0);
        let leader = || match observations.fetch_add(1, Ordering::SeqCst) {
            0 | 1 => Some(1),
            2 => None,
            _ => Some(2),
        };
        retry_leader_refusals(
            Instant::now() + Duration::from_secs(5),
            leader,
            |destination| {
                attempts.push(destination);
                let result = match destination {
                    Some(1) => Err(connection_refused()),
                    Some(2) => {
                        increment(&state);
                        Ok(())
                    }
                    _ => panic!("no elected destination"),
                };
                std::future::ready(result)
            },
        )
        .await
        .unwrap();
        assert_eq!(attempts, [Some(1), Some(2)]);
        assert_eq!(count(&state), 1);
    }

    #[tokio::test]
    async fn a_failed_dial_with_no_replacement_keeps_its_original_receipt() {
        let attempts = AtomicUsize::new(0);
        let result: super::super::Result<()> = retry_leader_refusals(
            Instant::now() + Duration::from_millis(40),
            || Some(1),
            |_| {
                attempts.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err(connection_refused()))
            },
        )
        .await;
        assert!(
            matches!(result, Err(RaftError::NotSubmitted { endpoint, reason })
            if endpoint == "old-leader" && reason == "connection refused")
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_lost_reply_after_applying_a_counter_never_replays_it() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(directory.path());
        let attempts = AtomicUsize::new(0);
        let result: super::super::Result<()> = retry_leader_refusals(
            Instant::now() + Duration::from_secs(5),
            || Some(1),
            |_| async {
                attempts.fetch_add(1, Ordering::SeqCst);
                increment(&state);
                Err(RaftError::Transport("reply lost after commit".into()))
            },
        )
        .await;
        assert!(result.unwrap_err().proposal_outcome_unknown());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(count(&state), 1);
    }

    #[tokio::test]
    async fn exhausted_refusals_keep_their_definite_outcome() {
        let result: super::super::Result<()> = retry_leader_refusals(
            Instant::now() + Duration::from_millis(1),
            || Some(1),
            |_| async { Err(RaftError::NotLeader { leader_hint: None }) },
        )
        .await;
        let error = result.unwrap_err();
        assert!(matches!(error, RaftError::NotLeader { .. }));
        assert!(!error.proposal_outcome_unknown());
    }

    #[tokio::test]
    async fn a_submitted_attempt_keeps_the_shared_deadline_without_replay() {
        let directory = tempfile::tempdir().unwrap();
        let state = state(directory.path());
        let attempts = AtomicUsize::new(0);
        let result: super::super::Result<()> = retry_leader_refusals(
            Instant::now() + Duration::from_millis(20),
            || Some(1),
            |_| async {
                attempts.fetch_add(1, Ordering::SeqCst);
                increment(&state);
                std::future::pending().await
            },
        )
        .await;
        assert!(matches!(result, Err(RaftError::Timeout(_))));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(count(&state), 1);
    }
}
