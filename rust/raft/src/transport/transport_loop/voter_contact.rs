//! A learner whose local operations wait for a leader asks the zone's voters
//! to open their replicas: a voter that restarted holds the zone without
//! having opened it, and a learner cannot campaign for it.
use super::{ClientConfig, SharedPeerMap, StateMachine, ZoneConsensusDriver};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The wait between the starts of two asks of one voter. It doubles with each
/// ask of a wait for a leader, up to the longest.
const FIRST_INTERVAL: Duration = Duration::from_secs(1);
const LONGEST_INTERVAL: Duration = Duration::from_secs(8);

fn interval(asks: u32) -> Duration {
    FIRST_INTERVAL
        .saturating_mul(1 << asks.saturating_sub(1).min(8))
        .min(LONGEST_INTERVAL)
}

/// One voter in the current wait for a leader.
#[derive(Default)]
struct Voter {
    /// The ask last started.
    ask: Option<tokio::task::AbortHandle>,
    /// Asks started in this wait.
    asks: u32,
    /// When the next ask may start.
    next: Option<Instant>,
}

impl Voter {
    fn is_being_asked(&self) -> bool {
        self.ask.as_ref().is_some_and(|ask| !ask.is_finished())
    }
}

/// The asks of one zone's voters. Each voter is asked on its own schedule, so
/// one that does not answer delays no other; at most one ask of a voter is
/// outstanding. The asks end with the loop that owns them.
#[derive(Default)]
pub(super) struct VoterContact {
    voters: HashMap<u64, Voter>,
    requests: tokio::task::JoinSet<()>,
}

impl VoterContact {
    pub(super) fn poll<S: StateMachine + 'static>(
        &mut self,
        driver: &ZoneConsensusDriver<S>,
        peers: &SharedPeerMap,
        config: &ClientConfig,
        zone: &str,
    ) {
        while self.requests.try_join_next().is_some() {}
        if !driver.learner_waits_for_a_leader() {
            // The next wait starts its schedule anew, behind any ask still outstanding.
            self.voters.retain(|_, voter| voter.is_being_asked());
            for voter in self.voters.values_mut() {
                (voter.asks, voter.next) = (0, None);
            }
            return;
        }

        let now = Instant::now();
        let voters = driver.voter_ids();
        self.voters.retain(|id, _| voters.contains(id));
        let book = peers.read().unwrap();
        for address in voters.into_iter().filter_map(|id| book.member_address(id)) {
            let voter = self.voters.entry(address.id).or_default();
            if voter.is_being_asked() || voter.next.is_some_and(|next| now < next) {
                continue;
            }
            voter.asks = voter.asks.saturating_add(1);
            voter.next = Some(now + interval(voter.asks));
            let (config, zone) = (config.clone(), zone.to_owned());
            voter.ask = Some(self.requests.spawn(async move {
                let result =
                    crate::transport::open_replica_at(&config, &address.endpoint, &zone).await;
                tracing::debug!(
                    voter = address.id,
                    %zone,
                    ?result,
                    "asked a voter to open its replica for a waiting local operation"
                );
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::membership_fixture;
    use super::*;
    use crate::transport::{NodeAddress, PeerMap};
    use raft::eraftpb::ConfState;
    use std::{
        future::{poll_fn, Future},
        sync::{Arc, RwLock},
        task::Poll,
    };
    use tokio::{net::TcpListener, time::timeout};

    #[test]
    fn the_wait_between_asks_doubles_to_its_longest() {
        let waits: Vec<_> = (1..=6).map(|asks| interval(asks).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 8, 8]);
        assert_eq!(interval(u32::MAX), LONGEST_INTERVAL);
    }

    #[tokio::test]
    async fn each_voter_is_asked_on_its_own_schedule_while_local_readers_wait() {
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
        let asks = |contact: &VoterContact, voter: u64| {
            contact.voters.get(&voter).map_or(0, |voter| voter.asks)
        };

        // Without a local operation that waits, no voter is asked.
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.voters.is_empty() && contact.requests.is_empty());

        let mut reads: Vec<_> = (0..32)
            .map(|_| Box::pin(node.leader_commit_index()))
            .collect();
        poll_fn(|cx| {
            for read in &mut reads {
                assert!(read.as_mut().poll(cx).is_pending());
            }
            Poll::Ready(())
        })
        .await;
        transport.driver.process_messages();
        transport.driver.advance().await.unwrap();

        // The readers share one ask of each voter, and no learner is asked.
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!((asks(&contact, 2), asks(&contact, 3)), (1, 1));
        assert_eq!(contact.voters.len(), 2);
        let _held = timeout(Duration::from_secs(10), silent_voter.accept())
            .await
            .expect("the silent voter is asked")
            .unwrap();
        assert!(timeout(Duration::from_millis(100), learner.accept())
            .await
            .is_err());

        // The voter that refused is asked again when its wait has passed,
        // while the silent voter's ask is outstanding for as long as the
        // voter leaves it unanswered.
        contact.voters.get_mut(&2).unwrap().ask =
            Some(contact.requests.spawn(std::future::pending()));
        timeout(Duration::from_secs(10), async {
            while contact.voters[&3].is_being_asked() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a refused ask ends");
        assert!(contact.voters[&2].is_being_asked());
        // How long a refusal takes is the platform's, so the test sets the
        // wait it observes.
        contact.voters.get_mut(&3).unwrap().next = Some(Instant::now() + LONGEST_INTERVAL);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!((asks(&contact, 2), asks(&contact, 3)), (1, 1));
        contact.voters.get_mut(&3).unwrap().next = Some(Instant::now());
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!((asks(&contact, 2), asks(&contact, 3)), (1, 2));
        assert!(contact.voters[&2].is_being_asked());

        // When no reader waits, no ask starts, and the next wait starts anew.
        drop(reads);
        transport.driver.advance().await.unwrap();
        contact.voters.get_mut(&3).unwrap().next = Some(Instant::now());
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!(asks(&contact, 2), 0);
        assert!(contact.voters[&2].is_being_asked());
        assert!(contact
            .voters
            .get(&3)
            .is_none_or(|voter| voter.asks == 0 && voter.next.is_none()));
        contact.requests.shutdown().await;
    }
}
