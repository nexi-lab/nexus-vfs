//! A learner that hears no leader asks the zone's voters to open their
//! replicas: a voter that restarted holds the zone without having opened it,
//! and a learner cannot campaign for it. The learner's replica follows, and
//! what its voters committed while it was away reaches it only from a leader,
//! so it asks for as long as it hears none.
use super::{
    protocol_client, NodeAddress, RaftClientPool, RaftMessageProtocol, SendFailure, SharedPeerMap,
    StateMachine, ZoneConsensusDriver,
};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The wait between two rounds of asks. It is short of the time an operation
/// on the learner waits for a leader, in which a voter that returned is asked
/// and the voters elect.
const ASK_INTERVAL: Duration = Duration::from_secs(1);

/// What one ask is given: a connection that has to be made, and the answer.
/// The voter opens its replica before it answers, so an ask that ends here
/// has still been heard by a voter that received it.
const ASK_BOUND: Duration = Duration::from_secs(2);

/// The asks of one zone's voters, a round each [`ASK_INTERVAL`]. A round
/// asks each voter the node has a route to. A voter whose ask is outstanding
/// is left out, so one that does not answer delays no other and has one ask
/// at a time. The asks end with the silence, and with the loop that owns
/// them.
#[derive(Default)]
pub(super) struct VoterContact {
    /// When the next round starts; `None` while a leader is heard.
    next: Option<Instant>,
    /// Each voter's ask of the current silence.
    asks: HashMap<u64, tokio::task::AbortHandle>,
    requests: tokio::task::JoinSet<()>,
}

impl VoterContact {
    pub(super) fn poll<S: StateMachine + 'static>(
        &mut self,
        driver: &ZoneConsensusDriver<S>,
        peers: &SharedPeerMap,
        pool: &RaftClientPool,
        zone: &str,
    ) {
        while self.requests.try_join_next().is_some() {}
        if !driver.learner_hears_no_leader() {
            if self.next.take().is_some() {
                self.requests.abort_all();
                self.asks.clear();
            }
            return;
        }
        let now = Instant::now();
        if self.next.is_some_and(|next| now < next) {
            return;
        }
        self.next = Some(now + ASK_INTERVAL);

        self.asks.retain(|_, ask| !ask.is_finished());
        let protocol = driver.raft_message_protocol();
        let book = peers.read().unwrap();
        for voter in driver.voter_ids() {
            if self.asks.contains_key(&voter) {
                continue;
            }
            let Some(address) = book.member_address(voter) else {
                tracing::debug!(voter, %zone, "a voter without a route is not asked");
                continue;
            };
            let (pool, zone) = (pool.clone(), zone.to_owned());
            let ask = self.requests.spawn(async move {
                let asked = tokio::time::timeout(ASK_BOUND, ask(&pool, &address, protocol, &zone));
                let result = asked.await;
                tracing::debug!(
                    voter = address.id,
                    %zone,
                    ?result,
                    "asked a voter to open its replica for a learner that hears no leader"
                );
            });
            self.asks.insert(voter, ask);
        }
    }

    /// End the asks and wait until each has ended. The loop does this before
    /// it returns, as it does for its sends.
    pub(super) async fn shutdown(&mut self) {
        self.asks.clear();
        self.requests.shutdown().await;
    }
}

/// Ask the member at `address` for its cluster information of `zone`. A node
/// answers from the zone's own Raft node, which it opens for the answer;
/// nothing of the answer is used, and leadership and read authority come
/// from this node's own Raft state alone. The ask goes over the connection
/// the loop's messages to that member use, and a connection that failed is
/// dialed anew, as it is for them.
async fn ask(
    pool: &RaftClientPool,
    address: &NodeAddress,
    protocol: RaftMessageProtocol,
    zone: &str,
) -> Result<(), SendFailure> {
    let member = protocol_client(pool, address, protocol).await?;
    let answer = async {
        member
            .into_zone_api(zone.to_owned())?
            .get_cluster_info()
            .await
    };
    let asked = answer.await.map(drop).map_err(SendFailure::of);
    if matches!(asked, Err(SendFailure::Connection(_))) {
        pool.remove(address.id).await;
    }
    asked
}

#[cfg(test)]
mod tests {
    use super::super::tests::membership_fixture;
    use super::*;
    use crate::transport::PeerMap;
    use raft::eraftpb::ConfState;
    use std::sync::{Arc, RwLock};
    use tokio::{net::TcpListener, sync::watch, time::timeout};

    #[tokio::test]
    async fn each_voter_is_asked_in_rounds_while_the_learner_hears_no_leader() {
        let (_dir, node, mut transport) = membership_fixture(ConfState {
            voters: vec![2, 3, 5],
            learners: vec![1, 4],
            ..Default::default()
        });
        // Voter 2 and learner 4 accept a connection and never answer; voter 3
        // refuses its connection; the node has no route to voter 5.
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
        let pool = RaftClientPool::new();
        let mut contact = VoterContact::default();

        // The learner names no leader. Each voter it has a route to is asked,
        // and no learner is.
        contact.poll(&transport.driver, &peers, &pool, "library");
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

        // The ask of the voter that refused ends, and so does the ask of the
        // voter that never answers, at its bound.
        timeout(ASK_BOUND + Duration::from_secs(10), async {
            while !contact.asks.values().all(|ask| ask.is_finished()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("every ask ends");

        // No round starts before its time. How long an ask takes is the
        // platform's, so the test sets the time of the next round.
        contact.next = Some(Instant::now() + ASK_INTERVAL);
        contact.poll(&transport.driver, &peers, &pool, "library");
        assert!(contact.requests.is_empty());

        // A round leaves out the voter whose ask is outstanding, and asks
        // the other again.
        let outstanding = contact.requests.spawn(std::future::pending());
        contact.asks.insert(2, outstanding);
        contact.next = Some(Instant::now());
        contact.poll(&transport.driver, &peers, &pool, "library");
        assert_eq!(contact.requests.len(), 2);
        assert!(contact.asks.values().all(|ask| !ask.is_finished()));

        // When the leader is heard, the asks end, and none starts.
        let mut heartbeat = raft::eraftpb::Message::default();
        heartbeat.set_msg_type(raft::eraftpb::MessageType::MsgHeartbeat);
        (heartbeat.from, heartbeat.to, heartbeat.term) = (2, 1, 1);
        node.step(heartbeat).await.unwrap();
        transport.driver.process_messages();
        transport.driver.advance().await.unwrap();
        contact.poll(&transport.driver, &peers, &pool, "library");
        assert!(contact.asks.is_empty() && contact.next.is_none());
        while let Some(ask) = contact.requests.join_next().await {
            assert!(ask.is_err_and(|error| error.is_cancelled()));
        }
        contact.poll(&transport.driver, &peers, &pool, "library");
        assert!(contact.asks.is_empty() && contact.requests.is_empty());
    }

    /// A loop that stopped leaves no ask behind. The voter accepts the
    /// connection and never answers, so its ask is in flight when the loop
    /// is told to stop, and has ended once `run` has returned.
    #[tokio::test]
    async fn the_asks_end_with_the_loop() {
        let (_dir, _node, mut transport) = membership_fixture(ConfState {
            voters: vec![2],
            learners: vec![1],
            ..Default::default()
        });
        let silent_voter = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", silent_voter.local_addr().unwrap());
        let mut book = PeerMap::new(1);
        book.observe(2, NodeAddress::new(2, endpoint));
        transport.peers = Arc::new(RwLock::new(book));

        transport.voter_contact.poll(
            &transport.driver,
            &transport.peers,
            &transport.client_pool,
            "library",
        );
        let _held = timeout(Duration::from_secs(10), silent_voter.accept())
            .await
            .expect("the silent voter is asked")
            .unwrap();
        let ask = transport.voter_contact.asks[&2].clone();

        let (stop, stopped) = watch::channel(false);
        stop.send(true).unwrap();
        timeout(Duration::from_secs(10), transport.run(stopped))
            .await
            .expect("the loop stops");

        assert!(ask.is_finished(), "an ask outlived its loop");
    }
}
