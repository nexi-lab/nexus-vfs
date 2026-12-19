//! Hold requests on a leader's configuration while it applies the log it was elected with.
use super::member_admission::MembershipSubmission;
use super::{ConfState, Result, StateMachine, StorageActivationView, ZoneConsensusDriver};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// How long a request waits for this leader to apply the log it was elected
/// with. It ends inside the wait of each caller: a bounded read, a joiner's
/// call, a proposal.
const TERM_OPENING_WAIT: Duration = Duration::from_secs(2);

/// A request that reads or changes the leader's configuration.
pub(super) enum ConfigurationRequest {
    Membership(MembershipSubmission, oneshot::Sender<Result<ConfState>>),
    ActivationView(oneshot::Sender<Result<StorageActivationView>>),
}

/// A request waiting for the leader to apply the log it was elected with.
pub(super) struct HeldRequest {
    request: ConfigurationRequest,
    /// The driver answers the request once its latest tick has reached this instant.
    until: Instant,
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// Whether this leader is still applying the log it was elected with.
    ///
    /// Raft takes a configuration change from a leader once it has applied
    /// every entry it held at its election.
    pub(super) fn opening_term(&self) -> bool {
        let raft = &self.raw_node.raft;
        raft.has_pending_conf()
            && raft.pending_conf_index <= raft.raft_log.last_index()
            && raft
                .raft_log
                .term(raft.pending_conf_index)
                .is_ok_and(|term| term < raft.term)
    }

    /// Answer `request`, or hold it while this leader applies the log it was
    /// elected with.
    ///
    /// A held request is answered by the first [`Self::advance`] after that
    /// log is applied or this node stops leading, and by the first one whose
    /// tick is [`TERM_OPENING_WAIT`] after the request's arrival at the
    /// latest. A held membership change is bound to the membership it arrived
    /// under: its caller decided it against that one.
    pub(super) fn take_configuration_request(&mut self, mut request: ConfigurationRequest) {
        if self.config.membership_policy.require_managed().is_err() || !self.opening_term() {
            self.answer_configuration_request(request);
            return;
        }
        if let ConfigurationRequest::Membership(submission, _) = &mut request {
            submission.decide_at(self.membership_epoch);
        }
        tracing::debug!("raft.driver.configuration_request_held");
        self.held_for_term_opening.push(HeldRequest {
            request,
            until: Instant::now() + TERM_OPENING_WAIT,
        });
    }

    /// Answer every held request that is due at `now`, the driver's latest
    /// tick: all of them once this node has applied the log it was elected
    /// with or has stopped leading, and before that each one whose wait has
    /// run out.
    pub(super) fn settle_held_requests(&mut self, now: Instant) {
        let opening = self.opening_term();
        let (due, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held_for_term_opening)
            .into_iter()
            .partition(|held| !opening || held.until <= now);
        self.held_for_term_opening = waiting;
        for held in due {
            match held.request {
                // The caller stopped waiting for this change.
                ConfigurationRequest::Membership(_, reply) if reply.is_closed() => {}
                request => self.answer_configuration_request(request),
            }
        }
    }

    fn answer_configuration_request(&mut self, request: ConfigurationRequest) {
        match request {
            ConfigurationRequest::Membership(submission, reply) => {
                self.propose_membership(submission, reply);
            }
            ConfigurationRequest::ActivationView(reply) => {
                let _ = reply.send(self.storage_activation_view());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_cluster::{campaign, poll, Cluster, Driver};
    use super::super::{
        learner_ids_from_raw_node, voter_ids_from_raw_node, Command, ConfChangeType, RaftConfig,
        RaftError, RaftMsg, ZoneConsensus,
    };
    use super::*;
    use crate::raft::state_machine::FullStateMachine;
    use crate::raft::storage::RaftStorage;
    use crate::raft::MembershipPolicy;
    use crate::storage::RedbStore;
    use raft::eraftpb::{Message, MessageType};
    use std::task::Poll;
    use std::time::Duration;
    use tempfile::TempDir;

    /// A lone voter founded with a row beyond its founding membership, elected
    /// and yet to run its first Ready round.
    fn founder(policy: MembershipPolicy) -> (ZoneConsensus<FullStateMachine>, Driver, TempDir) {
        let directory = TempDir::new().unwrap();
        let storage = RaftStorage::open(directory.path()).unwrap();
        storage
            .bootstrap_empty_store(7, None, Some(("/".to_owned(), b"root".to_vec())))
            .unwrap();
        let store = RedbStore::open(directory.path().join("state")).unwrap();
        let (handle, mut driver) = ZoneConsensus::new(
            RaftConfig {
                id: 7,
                membership_policy: policy,
                // Each test drives the election and every Ready round itself.
                tick_interval: Duration::from_secs(3600),
                ..Default::default()
            },
            storage,
            FullStateMachine::new(&store).unwrap(),
            None,
        )
        .unwrap();
        campaign(&handle, &mut driver);
        assert!(
            driver.opening_term(),
            "the founding row is applied by the leader's first Ready round"
        );
        (handle, driver, directory)
    }

    fn is_vote(message: &Message) -> bool {
        matches!(
            message.get_msg_type(),
            MessageType::MsgRequestPreVote
                | MessageType::MsgRequestPreVoteResponse
                | MessageType::MsgRequestVote
                | MessageType::MsgRequestVoteResponse
        )
    }

    /// Elect the second member over an entry of the first member's term that
    /// only these two hold. Returns the messages of the new term that are
    /// still on their way, so the new leader has applied nothing of that
    /// entry yet.
    async fn elect_over_an_unapplied_entry(cluster: &mut Cluster) -> Vec<Message> {
        for _ in 0..3 {
            cluster.round(|message| message.to == 2).await;
        }
        campaign(&cluster.handles[1], &mut cluster.drivers[1]);
        let mut delayed = Vec::new();
        for _ in 0..8 {
            cluster
                .round(|message| {
                    if !is_vote(message) {
                        delayed.push(message.clone());
                    }
                    is_vote(message)
                })
                .await;
        }
        assert!(cluster.handles[1].is_leader());
        assert!(cluster.drivers[1].opening_term());
        delayed
    }

    /// Deliver `delayed` and then every message between the three members
    /// until the group is quiet.
    async fn deliver(cluster: &mut Cluster, delayed: Vec<Message>) {
        for msg in delayed {
            cluster.handles[msg.to as usize - 1]
                .msg_tx
                .try_send(RaftMsg::Step { msg })
                .unwrap();
        }
        for _ in 0..15 {
            cluster.round(|message| message.to <= 3).await;
        }
    }

    /// A group founded with a row beyond its founding membership elects its
    /// first leader while that row is unapplied. A view of the configuration
    /// and a membership change requested at once are answered when the leader
    /// has applied it.
    #[tokio::test]
    async fn a_new_leader_answers_configuration_requests_once_it_applied_its_inherited_log() {
        let (handle, mut driver, _directory) = founder(MembershipPolicy::Managed);
        let mut view = Box::pin(handle.storage_activation_view());
        let mut change =
            Box::pin(handle.propose_conf_change(ConfChangeType::AddLearnerNode, 8, Vec::new()));
        assert!(poll(&mut view).is_pending());
        assert!(poll(&mut change).is_pending());
        driver.process_messages();
        assert!(poll(&mut view).is_pending(), "the view is held");
        assert!(poll(&mut change).is_pending(), "the change is held");

        let mut viewed = false;
        for _ in 0..16 {
            driver.process_messages();
            driver.advance().await.unwrap();
            if !viewed {
                if let Poll::Ready(observed) = poll(&mut view) {
                    observed.expect("the view follows the leader's first Ready round");
                    viewed = true;
                }
            }
            if let Poll::Ready(outcome) = poll(&mut change) {
                assert_eq!(outcome.unwrap().learners, [8]);
                assert!(viewed && !driver.opening_term());
                return;
            }
        }
        panic!("the membership change did not complete");
    }

    #[tokio::test]
    async fn a_held_change_whose_caller_left_is_not_proposed() {
        let (handle, mut driver, _directory) = founder(MembershipPolicy::Managed);
        let mut change =
            Box::pin(handle.propose_conf_change(ConfChangeType::AddLearnerNode, 8, Vec::new()));
        assert!(poll(&mut change).is_pending());
        driver.process_messages();
        drop(change);
        for _ in 0..4 {
            driver.process_messages();
            driver.advance().await.unwrap();
        }
        assert!(!driver.opening_term());
        assert!(driver.held_for_term_opening.is_empty());
        assert!(!driver.raw_node.raft.has_pending_conf());
        assert!(learner_ids_from_raw_node(&driver.raw_node).is_empty());
    }

    /// A leader that cannot apply the log it was elected with answers a held
    /// request itself when the wait has run out, with the refusal that names
    /// what the request waits for.
    #[tokio::test]
    async fn a_request_held_for_its_whole_wait_gets_the_leaders_refusal() {
        let (handle, mut driver, _directory) = founder(MembershipPolicy::Managed);
        let mut view = Box::pin(handle.storage_activation_view());
        let mut change =
            Box::pin(handle.propose_conf_change(ConfChangeType::AddLearnerNode, 8, Vec::new()));
        assert!(poll(&mut view).is_pending());
        assert!(poll(&mut change).is_pending());
        driver.process_messages();

        driver.settle_held_requests(Instant::now());
        assert!(poll(&mut view).is_pending());
        assert!(poll(&mut change).is_pending());

        driver.settle_held_requests(Instant::now() + TERM_OPENING_WAIT);
        let Poll::Ready(Err(RaftError::Config(refusal))) = poll(&mut view) else {
            panic!("the view was not refused");
        };
        assert!(refusal.contains("pending configuration"), "{refusal}");
        let Poll::Ready(Err(refusal)) = poll(&mut change) else {
            panic!("the change was not refused");
        };
        assert!(
            matches!(refusal, RaftError::ProposalRejected(_))
                && !refusal.proposal_outcome_unknown(),
            "{refusal}"
        );
        assert!(driver.opening_term() && driver.held_for_term_opening.is_empty());
    }

    #[tokio::test]
    async fn a_leader_that_steps_down_answers_its_held_requests_as_a_follower() {
        let (handle, mut driver, _directory) = founder(MembershipPolicy::Managed);
        let mut view = Box::pin(handle.storage_activation_view());
        let mut change =
            Box::pin(handle.propose_conf_change(ConfChangeType::AddLearnerNode, 8, Vec::new()));
        assert!(poll(&mut view).is_pending());
        assert!(poll(&mut change).is_pending());
        driver.process_messages();

        let next_term = driver.raw_node.raft.term + 1;
        driver
            .raw_node
            .raft
            .become_follower(next_term, raft::INVALID_ID);
        driver.advance().await.unwrap();
        assert!(matches!(
            poll(&mut view),
            Poll::Ready(Err(RaftError::NotLeader { .. }))
        ));
        assert!(matches!(
            poll(&mut change),
            Poll::Ready(Err(RaftError::NotLeader { .. }))
        ));
    }

    /// An isolated root is founded with a row too. Its refusal does not
    /// depend on that row, so it is given at once.
    #[tokio::test]
    async fn a_fixed_root_refuses_a_view_without_holding_it() {
        let (handle, mut driver, _directory) = founder(MembershipPolicy::FixedLocal);
        let mut view = Box::pin(handle.storage_activation_view());
        assert!(poll(&mut view).is_pending());
        driver.process_messages();
        assert!(matches!(
            poll(&mut view),
            Poll::Ready(Err(RaftError::Config(_)))
        ));
        assert!(driver.opening_term() && driver.held_for_term_opening.is_empty());
    }

    /// A leader elected over an entry its predecessor left unacknowledged
    /// holds the requests for as long as its own members take to acknowledge
    /// the new term, and then admits the change: the entry was a write, so the
    /// membership is the one the change was decided against.
    #[tokio::test]
    async fn requests_wait_through_the_rounds_a_quorum_takes_to_acknowledge_the_new_term() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let _write = cluster.handles[0]
            .submit_to_channel(&Command::SetMetadata {
                key: "/inherited".into(),
                value: b"inherited".to_vec(),
            })
            .unwrap();
        let delayed = elect_over_an_unapplied_entry(&mut cluster).await;

        let leader = cluster.handles[1].clone();
        let mut view = Box::pin(leader.storage_activation_view());
        let mut change =
            Box::pin(leader.propose_conf_change(ConfChangeType::AddLearnerNode, 4, Vec::new()));
        assert!(poll(&mut view).is_pending());
        assert!(poll(&mut change).is_pending());
        for _ in 0..3 {
            cluster.round(|_| false).await;
            assert!(poll(&mut view).is_pending());
            assert!(poll(&mut change).is_pending());
        }

        deliver(&mut cluster, delayed).await;
        view.await.unwrap();
        assert_eq!(change.await.unwrap().learners, [4]);
    }

    /// The entry the leader was elected over removes a member. A change
    /// decided before that removal applied is refused, and its caller decides
    /// again against the membership now in effect.
    #[tokio::test]
    async fn a_held_change_is_refused_when_the_inherited_log_changed_the_membership() {
        let mut cluster = Cluster::new();
        cluster.elect(0).await;
        let previous = cluster.handles[0].clone();
        let mut removal =
            Box::pin(previous.propose_conf_change(ConfChangeType::RemoveNode, 3, Vec::new()));
        assert!(poll(&mut removal).is_pending());
        let delayed = elect_over_an_unapplied_entry(&mut cluster).await;

        let leader = cluster.handles[1].clone();
        let mut view = Box::pin(leader.storage_activation_view());
        let mut change =
            Box::pin(leader.propose_conf_change(ConfChangeType::AddLearnerNode, 4, Vec::new()));
        assert!(poll(&mut view).is_pending());
        assert!(poll(&mut change).is_pending());
        cluster.round(|_| false).await;
        assert!(poll(&mut change).is_pending(), "the change is held");

        deliver(&mut cluster, delayed).await;
        view.await.unwrap();
        let refusal = change.await.unwrap_err();
        let RaftError::ProposalRejected(reason) = &refusal else {
            panic!("{refusal}");
        };
        assert!(reason.contains("decide it again"), "{reason}");
        assert!(!refusal.proposal_outcome_unknown());
        let leader = &cluster.drivers[1].raw_node;
        assert_eq!(voter_ids_from_raw_node(leader), [1, 2]);
        assert!(learner_ids_from_raw_node(leader).is_empty());
    }
}
