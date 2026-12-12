//! Open cold voters when a learner has local demand and lacks recent leader contact.
use super::{ClientConfig, SharedPeerMap, StateMachine, ZoneConsensusDriver};
use crate::raft::proposal::LEADER_DISCOVERY_TIMEOUT;
use crate::transport::RaftApiClient;
use std::time::{Duration, Instant};

const CONTACT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct VoterContact {
    last_round: Option<Instant>,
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
        if !self.requests.is_empty() {
            while self.requests.try_join_next().is_some() {}
        }
        if !driver.needs_voter_contact()
            || self
                .last_round
                .is_some_and(|at| at.elapsed() < CONTACT_INTERVAL)
        {
            return;
        }
        if !self.requests.is_empty() {
            return;
        }

        self.last_round = Some(Instant::now());
        let voters = driver.voter_ids();
        let book = peers.read().unwrap();
        for voter in voters.into_iter().filter_map(|id| book.member_address(id)) {
            let config = config.clone();
            let zone = zone.to_owned();
            self.requests.spawn(async move {
                let result = tokio::time::timeout(
                    LEADER_DISCOVERY_TIMEOUT, RaftApiClient::contact_voter(config, &voter, &zone),
                ).await;
                tracing::debug!(voter = voter.id, %zone, ?result, "voter contact for a waiting local operation");
            });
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

    #[tokio::test]
    async fn concurrent_readers_contact_each_voter_once_and_stop_when_demand_ends() {
        let (_dir, node, mut transport) = membership_fixture(ConfState {
            voters: vec![2, 3],
            learners: vec![1, 4],
            ..Default::default()
        });
        let mut book = PeerMap::new(1);
        let mut listeners = Vec::new();
        for id in [2, 3, 4] {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            book.observe(
                id,
                NodeAddress::new(id, format!("http://{}", tcp.local_addr().unwrap())),
            );
            listeners.push(tcp);
        }
        let peers = Arc::new(RwLock::new(book));
        let config = ClientConfig::default();
        let mut contact = VoterContact::default();
        contact.poll(&transport.driver, &peers, &config, "library");
        assert!(contact.last_round.is_none());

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
        contact.poll(&transport.driver, &peers, &config, "library");
        let first_round = contact.last_round.unwrap();
        assert_eq!(contact.requests.len(), 2);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!(contact.last_round, Some(first_round));

        // Keep both sockets open without replying. Both voters receive a
        // request even when the first cannot answer. A routed learner stays idle.
        let _first = timeout(Duration::from_secs(3), listeners[0].accept())
            .await
            .unwrap()
            .unwrap();
        let _second = timeout(Duration::from_secs(3), listeners[1].accept())
            .await
            .unwrap()
            .unwrap();
        assert!(timeout(Duration::from_millis(100), listeners[2].accept())
            .await
            .is_err());
        let expired = Instant::now() - CONTACT_INTERVAL;
        contact.last_round = Some(expired);
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!(contact.last_round, Some(expired));
        assert_eq!(contact.requests.len(), 2);

        drop(reads);
        transport.driver.advance().await.unwrap();
        contact.requests.shutdown().await;
        contact.poll(&transport.driver, &peers, &config, "library");
        assert_eq!(contact.last_round, Some(expired));
        assert!(contact.requests.is_empty());
    }
}
