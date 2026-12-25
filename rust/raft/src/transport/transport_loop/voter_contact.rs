//! A learner that hears no leader asks the zone's voters to open their
//! replicas: a voter that restarted holds the zone without having opened it,
//! and a learner cannot campaign for it. A learner's replica follows, so it
//! asks whether or not an operation waits on it: what its voters committed
//! while it was away reaches it only from a leader.
use super::{ClientConfig, SharedPeerMap, StateMachine, ZoneConsensusDriver};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The wait between the starts of two asks of a voter that has not answered.
/// It is short of the time an operation on the learner waits for a leader, in
/// which a voter that returned is asked and the voters elect.
const UNANSWERED_WAIT: Duration = Duration::from_secs(1);
/// The wait after an ask the voter answered: it has opened its replica or
/// holds none, and is asked again in case it restarted since.
const ANSWERED_WAIT: Duration = Duration::from_secs(8);

/// The ask of one voter last started in the current silence.
struct Ask {
    task: tokio::task::AbortHandle,
    started: Instant,
    /// Whether the voter answered, known once the ask has been collected.
    answered: bool,
}

impl Ask {
    fn next(&self) -> Instant {
        let wait = if self.answered {
            ANSWERED_WAIT
        } else {
            UNANSWERED_WAIT
        };
        self.started + wait
    }
}

/// The asks of one zone's voters. Each voter is asked on its own schedule, so
/// one that does not answer delays no other; at most one ask of a voter is
/// outstanding. The asks end with the silence, and with the loop that owns
/// them.
#[derive(Default)]
pub(super) struct VoterContact {
    asks: HashMap<u64, Ask>,
    requests: tokio::task::JoinSet<(u64, bool)>,
}

impl VoterContact {
    pub(super) fn poll<S: StateMachine + 'static>(
        &mut self,
        driver: &ZoneConsensusDriver<S>,
        peers: &SharedPeerMap,
        config: &ClientConfig,
        zone: &str,
    ) {
        while let Some(ended) = self.requests.try_join_next() {
            if let Ok((voter, answered)) = ended {
                if let Some(ask) = self.asks.get_mut(&voter) {
                    ask.answered = answered;
                }
            }
        }
        if !driver.learner_hears_no_leader() {
            if !self.asks.is_empty() {
                self.requests.abort_all();
                self.asks.clear();
            }
            return;
        }

        let now = Instant::now();
        let voters = driver.voter_ids();
        self.asks.retain(|id, _| voters.contains(id));
        let book = peers.read().unwrap();
        for address in voters.into_iter().filter_map(|id| book.member_address(id)) {
            if self
                .asks
                .get(&address.id)
                .is_some_and(|ask| !ask.task.is_finished() || now < ask.next())
            {
                continue;
            }
            let (config, zone) = (config.clone(), zone.to_owned());
            let task = self.requests.spawn(async move {
                let result =
                    crate::transport::open_replica_at(&config, &address.endpoint, &zone).await;
                tracing::debug!(
                    voter = address.id,
                    %zone,
                    ?result,
                    "asked a voter to open its replica for a learner that hears no leader"
                );
                (address.id, result.is_ok())
            });
            let ask = Ask {
                task,
                started: now,
                answered: false,
            };
            self.asks.insert(address.id, ask);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::membership_fixture;
    use super::*;
    use crate::transport::{NodeAddress, PeerMap};
    use raft::eraftpb::ConfState;
    use std::sync::{Arc, RwLock};
    use tokio::{net::TcpListener, time::timeout};

    #[tokio::test]
    async fn each_voter_is_asked_on_its_own_schedule_while_the_learner_hears_no_leader() {
        let (_dir, node, mut transport) = membership_fixture(ConfState {
            voters: vec![2, 3],
            learners: vec![1, 4],
            ..Default::default()
        });
        // Voter 2 and learner 4 accept a connection and never answer; voter 3
        // refuses its connection.
        let silent_voter = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let learner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refusing = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut book = PeerMap::new(1);
        for (id, listener) in [(2, &silent_voter), (3, &refusing), (4, &learner)] {
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            book.observe(id, NodeAddress::new(id, endpoint));
        }
        drop(refusing);
        let peers = Arc::new(RwLock::new(book));
        let config = ClientConfig::default();
        let mut contact = VoterContact::default();
        // How long an ask takes is the platform's, so the test sets how long
        // ago a voter's ask started, and reads whether a later one replaced it.
        let started = |contact: &mut VoterContact, voter: u64, ago: Duration| {
            let at = Instant::now().checked_sub(ago).unwrap();
            contact.asks.get_mut(&voter).unwrap().started = at;
            at
        };
        let ended = |contact: &VoterContact, voter: u64| contact.asks[&voter].task.is_finished();

        // The learner names no leader, and no operation waits on it. Each
        // voter is asked, and no learner is.
        contact.poll(&transport.driver, &peers, &config, "library");
        let mut asked: Vec<_> = contact.asks.keys().copied().collect();
        asked.sort_unstable();
        assert_eq!(asked, [2, 3]);
        let _held = timeout(Duration::from_secs(10), silent_voter.accept())
            .await
            .expect("the silent voter is asked")
            .unwrap();
        assert!(timeout(Duration::from_millis(100), learner.accept())
            .await
            .is_err());

        // The silent voter's ask is outstanding for as long as the voter
        // leaves it unanswered, and no other ask of it starts.
        contact.asks.get_mut(&2).unwrap().task = contact.requests.spawn(std::future::pending());
        let silent = started(&mut contact, 2, ANSWERED_WAIT);
        // The voter that refused did not answer. It is asked again when the
        // wait of an unanswered ask has passed.
        timeout(Duration::from_secs(10), async {
            while !ended(&contact, 3) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a refused ask ends");
        let early = started(&mut contact, 3, UNANSWERED_WAIT / 2);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(!contact.asks[&3].answered);
        assert_eq!(contact.asks[&3].started, early);
        let due = started(&mut contact, 3, UNANSWERED_WAIT);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.asks[&3].started > due);
        assert_eq!(contact.asks[&2].started, silent);
        assert!(!ended(&contact, 2));

        // A voter that answered is asked again when the longer wait has
        // passed.
        contact.asks[&3].task.abort();
        contact.asks.get_mut(&3).unwrap().task = contact.requests.spawn(async { (3, true) });
        timeout(Duration::from_secs(10), async {
            while !ended(&contact, 3) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the answer arrives");
        let early = started(&mut contact, 3, UNANSWERED_WAIT);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.asks[&3].answered);
        assert_eq!(contact.asks[&3].started, early);
        let due = started(&mut contact, 3, ANSWERED_WAIT);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.asks[&3].started > due);
        assert!(!contact.asks[&3].answered);

        // When the leader is heard, the asks end, and none starts.
        let mut heartbeat = raft::eraftpb::Message::default();
        heartbeat.set_msg_type(raft::eraftpb::MessageType::MsgHeartbeat);
        (heartbeat.from, heartbeat.to, heartbeat.term) = (2, 1, 1);
        node.step(heartbeat).await.unwrap();
        transport.driver.process_messages();
        transport.driver.advance().await.unwrap();
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.asks.is_empty());
        while let Some(ask) = contact.requests.join_next().await {
            assert!(ask.is_err_and(|error| error.is_cancelled()));
        }
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.asks.is_empty() && contact.requests.is_empty());
    }
}
