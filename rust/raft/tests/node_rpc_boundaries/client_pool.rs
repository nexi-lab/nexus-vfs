//! Callers that would make the same dial share one, over real mTLS through a
//! link that holds a handshake open.

use super::reader_preparation::node_tls;
use super::replica_transport::RunningNode;
use super::*;
use crate::throttled_link::ThrottledLink;
use lib::transport_primitives::{SharedTlsConfig, TlsPolicy};
use nexus_raft::transport::{ClientConfig, NodeAddress, RaftClientPool};
use std::{future::Future, pin::Pin, task::Poll};

/// A call for the Node channel to a peer, and how it ended.
type Call = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// A call that has begun: it is polled until it waits, for its own dial or
/// for another call's.
async fn begun(pool: &RaftClientPool, address: &NodeAddress) -> Call {
    let (pool, address) = (pool.clone(), address.clone());
    let mut call: Call = Box::pin(async move {
        pool.get_node(&address)
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    });
    let waits = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx).is_pending())).await;
    assert!(waits, "no connection can have opened yet");
    call
}

/// Run every call to its end, together.
async fn ended(calls: Vec<Call>) -> Vec<Result<(), String>> {
    let running: Vec<_> = calls.into_iter().map(tokio::spawn).collect();
    let mut outcomes = Vec::new();
    for call in running {
        outcomes.push(call.await.unwrap());
    }
    outcomes
}

/// Node 2 behind a link that holds the first connection before the node
/// hears of it, and node 1's pool with the credentials it reads.
struct HeldPeer {
    node: RunningNode,
    link: ThrottledLink,
    held: tokio::sync::oneshot::Receiver<()>,
    resume: tokio::sync::oneshot::Sender<()>,
    credentials: SharedTlsConfig,
    pool: RaftClientPool,
    address: NodeAddress,
    ca: (Vec<u8>, Vec<u8>),
}

impl HeldPeer {
    async fn start() -> Self {
        let (ca, key) = generate_zone_ca("root").unwrap();
        let node = RunningNode::start(2, node_tls(&ca, &key, 2)).await;
        let (link, held, resume) = ThrottledLink::hold_first(&node.address, 0, 0).await;
        let credentials = SharedTlsConfig::new(Some(node_tls(&ca, &key, 1)));
        let pool = RaftClientPool::with_config(ClientConfig {
            tls: credentials.clone(),
            ..Default::default()
        });
        let address = NodeAddress::new(2, link.endpoint());
        Self {
            node,
            link,
            held,
            resume,
            credentials,
            pool,
            address,
            ca: (ca, key),
        }
    }

    async fn call(&self) -> Call {
        begun(&self.pool, &self.address).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_that_wait_for_one_connection_share_its_dial() {
    let peer = HeldPeer::start().await;
    let mut calls = Vec::new();
    for _ in 0..8 {
        calls.push(peer.call().await);
    }
    peer.held.await.unwrap();
    peer.resume.send(()).unwrap();
    for outcome in ended(calls).await {
        outcome.unwrap();
    }
    assert_eq!(peer.link.connections(), 1);
    assert_eq!(peer.pool.connection_count().await, 1);
    // The connection is the pool's from here on.
    peer.pool.get_node(&peer.address).await.unwrap();
    assert_eq!(peer.link.connections(), 1);
    peer.node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_dial_fails_each_call_that_waited_and_the_next_call_dials() {
    let peer = HeldPeer::start().await;
    let mut calls = Vec::new();
    for _ in 0..8 {
        calls.push(peer.call().await);
    }
    peer.held.await.unwrap();
    peer.link.drop_connections();
    let outcomes = ended(calls).await;
    let failure = outcomes[0].clone().unwrap_err();
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome == &Err(failure.clone())),
        "{outcomes:?}"
    );
    assert_eq!(peer.link.connections(), 1);
    assert_eq!(peer.pool.connection_count().await, 0);
    peer.pool.get_node(&peer.address).await.unwrap();
    assert_eq!(peer.link.connections(), 2);
    peer.node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_maker_leaves_one_dial_to_the_calls_that_wait_and_that_arrive() {
    let peer = HeldPeer::start().await;
    let mut calls = Vec::new();
    for _ in 0..4 {
        calls.push(peer.call().await);
    }
    peer.held.await.unwrap();
    let (held_again, resume) = peer.link.hold_next(0);
    drop(calls.remove(0));
    let waited = tokio::spawn(ended(calls));
    // One of the calls that waited is making the dial now.
    held_again.await.unwrap();
    let arrived = begun(&peer.pool, &peer.address).await;
    resume.send(()).unwrap();
    for outcome in waited.await.unwrap() {
        outcome.unwrap();
    }
    arrived.await.unwrap();
    assert_eq!(peer.link.connections(), 2);
    assert_eq!(peer.pool.connection_count().await, 1);
    peer.node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_for_another_endpoint_or_role_of_the_peer_makes_its_own_dial() {
    let peer = HeldPeer::start().await;
    let waiting = peer.call().await;
    peer.held.await.unwrap();
    let elsewhere = ThrottledLink::start(&peer.node.address, 0).await;
    let budget = Duration::from_secs(5);
    tokio::time::timeout(
        budget,
        peer.pool
            .get_node(&NodeAddress::new(2, elsewhere.endpoint())),
    )
    .await
    .expect("another endpoint's dial is its own")
    .unwrap();
    assert_eq!(elsewhere.connections(), 1);
    tokio::time::timeout(budget, peer.pool.get(&peer.address))
        .await
        .expect("another role's dial is its own")
        .unwrap();
    assert_eq!(peer.link.connections(), 2);
    peer.resume.send(()).unwrap();
    waiting.await.unwrap();
    assert_eq!(peer.link.connections(), 2);
    peer.node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_under_replaced_credentials_makes_its_own_dial() {
    let peer = HeldPeer::start().await;
    let waiting = peer.call().await;
    peer.held.await.unwrap();
    let (ca, key) = &peer.ca;
    peer.credentials
        .replace(TlsPolicy::Configured(node_tls(ca, key, 1)));
    tokio::time::timeout(Duration::from_secs(5), peer.pool.get_node(&peer.address))
        .await
        .expect("the dial under the credentials in force is its own")
        .unwrap();
    assert_eq!(peer.link.connections(), 2);
    peer.resume.send(()).unwrap();
    let failure = waiting.await.unwrap_err();
    assert!(
        failure.contains("TLS configuration changed while connecting"),
        "{failure}"
    );
    assert_eq!(peer.link.connections(), 2);
    assert_eq!(peer.pool.connection_count().await, 1);
    peer.node.stop().await;
}

/// The send loop of a leader whose connection to a learner is slow to open:
/// the heartbeats and the write it has for the learner meanwhile wait for
/// that connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_dials_a_learner_once_while_its_connection_opens() {
    let (ca, key) = generate_zone_ca("root").unwrap();
    let first = RunningNode::start(1, node_tls(&ca, &key, 1)).await;
    let second = RunningNode::start(2, node_tls(&ca, &key, 2)).await;
    let (link, held, resume) = ThrottledLink::hold_first(&second.address, 0, 0).await;
    let advertised = link.address().to_string();
    second.registry.set_self_address(advertised.clone());
    let zone = "slow-connection";
    let leader = first
        .registry
        .create_zone(zone, &tokio::runtime::Handle::current())
        .unwrap();
    leader.prepare_replica_control_reader().await.unwrap();
    leader
        .propose_conf_change(raft::eraftpb::ConfChangeType::AddLearnerNode, 2, Vec::new())
        .await
        .unwrap();
    assert!(first.registry.learn_peer_address(zone, 2, &advertised));
    tokio::time::timeout(Duration::from_secs(10), held)
        .await
        .expect("the leader dials its learner")
        .unwrap();
    let value = b"written while the connection opens".to_vec();
    leader
        .propose(Command::SetMetadata {
            key: "/slow-connection".into(),
            value: value.clone(),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(link.connections(), 1);
    resume.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(learner) = second.registry.get_node(zone) {
                let stored = learner
                    .with_state_machine(|state| state.get_metadata("/slow-connection"))
                    .await
                    .unwrap();
                if stored == Some(value.clone()) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the learner holds the write once its connection has opened");
    drop(leader);
    first.stop().await;
    second.stop().await;
}
