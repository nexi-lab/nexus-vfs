//! Reconcile a joined member's local namespace against the original group handles.

use super::{MountDecl, RaftError, Result, ZoneManager};
use crate::raft::{TermLeader, LONGEST_ELECTION_WAIT};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::time::Instant;

impl ZoneManager {
    /// Install a join declaration: ask until its parent and its target answer
    /// under a leader. The command bounds that wait. Daemon boot keeps
    /// readiness closed until the declaration settles.
    pub async fn install_joined_mount(
        self: &Arc<Self>,
        parent_zone: &str,
        path: &str,
        declaration: &MountDecl,
        quorum_wait: Option<Duration>,
    ) -> Result<()> {
        let manager = Arc::clone(self);
        let parent_id = parent_zone.to_owned();
        let target_zone = declaration.zone.clone();
        let (parent, target) =
            tokio::task::spawn_blocking(move || manager.mount_groups(&parent_id, &target_zone))
                .await
                .map_err(|e| RaftError::InvalidState(format!("open joined mount groups: {e}")))??;

        let zones = [parent.consensus_node(), target.consensus_node()];
        let slot = path.to_owned();
        let subtree = declaration.subtree.clone();
        let manager = Arc::clone(self);
        let attempt = Arc::new(move || manager.mount_on(&parent, &slot, &target, &subtree, true));
        let mut causes = Vec::new();
        ask_until_led(
            quorum_wait,
            || zones.each_ref().map(|zone| zone.term_leader()),
            || {
                let apply = Arc::clone(&attempt);
                async move {
                    tokio::task::spawn_blocking(move || apply())
                        .await
                        .map_err(|e| RaftError::InvalidState(format!("install joined mount: {e}")))
                }
            },
            |seen: [TermLeader; 2]| {
                let [parent, target] = &zones;
                async move {
                    let (parent, target) = tokio::join!(
                        parent.leader_held_since(seen[0]),
                        target.leader_held_since(seen[1])
                    );
                    Ok::<bool, RaftError>(parent? && target?)
                }
            },
            |error, leaders_held| {
                let cause = std::mem::discriminant(error);
                if !causes.contains(&cause) {
                    causes.push(cause);
                    tracing::warn!(
                        parent_zone,
                        path,
                        target_zone = %declaration.zone,
                        %error,
                        leaders_held,
                        "joined mount waits for its zones to answer under a leader"
                    );
                }
            },
        )
        .await
    }
}

/// Ask until the zones answer under a leader.
///
/// `observe` records each zone's leader before an ask. After a failed ask
/// `held` tells whether those leaders led throughout it, by a quorum round in
/// each zone. A failure that [`RaftError::met_no_leader`], and any failure the
/// leaders did not hold through, is asked again: the zones had no leader to
/// answer it. Every other failure is the zones' answer and ends the wait, as
/// does a zone whose driver takes no round.
///
/// The round also paces the wait: it returns when a leader answers each zone,
/// or after the replica read budget. An ask starts no sooner than the longest
/// election wait after the one before it, and none starts at or after the
/// deadline `quorum_wait` sets. The outer error of `ask` is an ask that did
/// not run; it is returned as it is.
async fn ask_until_led<Seen, Ask, Held>(
    quorum_wait: Option<Duration>,
    mut observe: impl FnMut() -> Seen,
    mut ask: impl FnMut() -> Ask,
    mut held: impl FnMut(Seen) -> Held,
    mut waits: impl FnMut(&RaftError, bool),
) -> Result<()>
where
    Ask: Future<Output = Result<Result<()>>>,
    Held: Future<Output = Result<bool>>,
{
    let deadline = quorum_wait.map(|wait| Instant::now() + wait);
    loop {
        let started = Instant::now();
        let seen = observe();
        let Err(error) = ask().await? else {
            return Ok(());
        };
        let leaders_held = match held(seen).await {
            Ok(leaders_held) => leaders_held,
            Err(round) => {
                tracing::warn!(%error, %round, "a zone of the joined mount takes no leader round");
                return Err(error);
            }
        };
        let next = (started + LONGEST_ELECTION_WAIT).max(Instant::now());
        if (leaders_held && !error.met_no_leader()) || deadline.is_some_and(|end| next >= end) {
            return Err(error);
        }
        waits(&error, leaders_held);
        tokio::time::sleep_until(next).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    /// One scripted wait: each ask takes the next answer and each round the
    /// next verdict. The times asks start and the waits reported are kept.
    struct Script {
        answers: RefCell<VecDeque<Result<Result<()>>>>,
        rounds: RefCell<VecDeque<Result<bool>>>,
        asked: RefCell<Vec<Instant>>,
        observed: Cell<usize>,
        waited: RefCell<Vec<(String, bool)>>,
    }

    impl Script {
        fn new(answers: Vec<Result<Result<()>>>, rounds: Vec<Result<bool>>) -> Self {
            Self {
                answers: RefCell::new(answers.into()),
                rounds: RefCell::new(rounds.into()),
                asked: RefCell::default(),
                observed: Cell::new(0),
                waited: RefCell::default(),
            }
        }

        async fn run(&self, quorum_wait: Option<Duration>) -> Result<()> {
            ask_until_led(
                quorum_wait,
                || {
                    self.observed.set(self.observed.get() + 1);
                    self.observed.get()
                },
                || {
                    self.asked.borrow_mut().push(Instant::now());
                    let answer = self
                        .answers
                        .borrow_mut()
                        .pop_front()
                        .expect("the script has an answer for every ask");
                    async move { answer }
                },
                |seen: usize| {
                    // A round confirms the observation taken before its ask.
                    assert_eq!(seen, self.asked.borrow().len());
                    let verdict = self
                        .rounds
                        .borrow_mut()
                        .pop_front()
                        .expect("the script has a verdict for every round");
                    async move { verdict }
                },
                |error, held| {
                    self.waited.borrow_mut().push((error.to_string(), held));
                },
            )
            .await
        }

        fn spent(&self) -> bool {
            self.answers.borrow().is_empty() && self.rounds.borrow().is_empty()
        }
    }

    fn failed(error: RaftError) -> Result<Result<()>> {
        Ok(Err(error))
    }

    fn mounted() -> Result<Result<()>> {
        Ok(Ok(()))
    }

    #[tokio::test]
    async fn a_failure_that_met_no_leader_is_asked_again_under_held_leaders() {
        let script = Script::new(
            vec![
                failed(RaftError::NotLeader { leader_hint: None }),
                failed(RaftError::ProposalSuperseded {
                    index: 31,
                    proposed_term: 12,
                    committed_term: 14,
                }),
                mounted(),
            ],
            vec![Ok(true), Ok(true)],
        );
        script.run(None).await.unwrap();
        assert!(script.spent());
        // Both failures returned at once, and each next ask kept its distance.
        let asked = script.asked.borrow();
        assert_eq!(asked.len(), 3);
        for pair in asked.windows(2) {
            assert!(pair[1] - pair[0] >= LONGEST_ELECTION_WAIT, "{asked:?}");
        }
        assert_eq!(
            *script.waited.borrow(),
            [
                ("not leader, leader hint: None".to_owned(), true),
                (
                    "proposal at index 31 in term 12 superseded by committed term 14".to_owned(),
                    true
                ),
            ]
        );
    }

    #[tokio::test]
    async fn a_failure_the_leaders_did_not_hold_through_is_asked_again() {
        let lost = RaftError::ProposalOutcomeUnknown("Proposal failed: lost".into());
        let script = Script::new(vec![failed(lost), mounted()], vec![Ok(false)]);
        script.run(Some(Duration::from_secs(30))).await.unwrap();
        assert!(script.spent());
        assert_eq!(script.waited.borrow().len(), 1);
    }

    #[tokio::test]
    async fn a_failure_under_held_leaders_is_the_zones_answer() {
        let occupied = "mount root:/reports could not publish library:/: Occupied";
        let script = Script::new(
            vec![failed(RaftError::InvalidState(occupied.into()))],
            vec![Ok(true)],
        );
        let answer = script.run(None).await;
        assert!(matches!(answer, Err(RaftError::InvalidState(reason)) if reason == occupied));
        assert!(script.spent());
        assert!(script.waited.borrow().is_empty());
    }

    #[tokio::test]
    async fn the_deadline_returns_the_last_failure() {
        let script = Script::new(vec![failed(RaftError::ReadBarrierTimeout)], vec![Ok(false)]);
        let started = Instant::now();
        let last = script.run(Some(Duration::from_millis(1))).await;
        assert!(matches!(last, Err(RaftError::ReadBarrierTimeout)));
        assert!(started.elapsed() < LONGEST_ELECTION_WAIT);
        assert!(script.spent());
        assert!(script.waited.borrow().is_empty());
    }

    #[tokio::test]
    async fn a_zone_that_takes_no_round_ends_the_wait_with_the_asks_failure() {
        let script = Script::new(
            vec![failed(RaftError::NotLeader { leader_hint: None })],
            vec![Err(RaftError::ChannelClosed)],
        );
        let answer = script.run(None).await;
        assert!(matches!(answer, Err(RaftError::NotLeader { .. })));
        assert!(script.spent());
    }

    #[tokio::test]
    async fn an_ask_that_did_not_run_is_returned_as_it_is() {
        let cancelled = RaftError::InvalidState("install joined mount: cancelled".into());
        let script = Script::new(vec![Err(cancelled)], vec![]);
        let answer = script.run(None).await;
        assert!(matches!(answer, Err(RaftError::InvalidState(_))));
        assert!(script.asked.borrow().len() == 1 && script.waited.borrow().is_empty());
    }
}
