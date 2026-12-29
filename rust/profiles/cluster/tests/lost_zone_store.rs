//! A node that lost the store of one zone and kept its node id holds none of
//! what it acknowledged in that zone: not the entries and, if it voted there,
//! not its vote. The zone's leader still counts both. So the node begins no
//! replica of the zone until the leader has taken it out of the zone's
//! membership, which its next join of the zone asks for, and it founds no
//! second zone under the id.

mod common;
#[path = "common/voting.rs"]
mod voting;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use common::{await_replicated, free_port, Daemon, Vfs, LOG_FILTER};
use nexus_raft::raft::RaftConfig;
use nexus_raft::transport::{ClientConfig, RaftApiClient};
use voting::await_endpoints;

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";
const BUDGET: Duration = Duration::from_secs(90);
const READY: &str = "VFS data plane ready";
/// What a node logs when it begins a replica again after the loss of one: the
/// zone's leader has taken it out of the membership, and it joins anew.
const JOINS_ANEW: &str = "the leader took the node out of the zone's membership";
/// Why a node founds no zone under an id it lost the store of.
const STORE_LOST: &str = "holds no store of it; a zone is founded once";
/// What a node logs at a start that leaves out a zone whose store it lost.
const LEFT_OUT: &str = "lost its store of the zone and did not join it anew";

struct Member {
    data: String,
    identity: String,
    address: String,
    port: u16,
    role: Vec<(&'static str, String)>,
}

impl Member {
    fn new(root: &Path, name: &str, role: Vec<(&'static str, String)>) -> Self {
        let dir = |kind: &str| {
            root.join(format!("{name}-{kind}"))
                .to_string_lossy()
                .into_owned()
        };
        let port = free_port();
        Self {
            data: dir("data"),
            identity: dir("id"),
            address: format!("127.0.0.1:{port}"),
            port,
            role,
        }
    }

    fn founder(root: &Path) -> Self {
        let role = vec![
            ("NEXUS_CLUSTER_INIT", ZONE.to_owned()),
            ("NEXUS_CLUSTER_INIT_MOUNTS", format!("{MOUNT}={ZONE}")),
        ];
        Self::new(root, "founder", role)
    }

    /// A member that joins the zone `founder` publishes, as a learner.
    fn learner(root: &Path, name: &str, founder: &Member) -> Self {
        Self::new(root, name, vec![("NEXUS_PEERS", founder.address.clone())])
    }

    /// A member that joins the zone `founder` publishes, as a voter.
    fn voter(root: &Path, name: &str, founder: &Member) -> Self {
        let member = Self::learner(root, name, founder);
        common::declare_voter(Path::new(&member.identity), ZONE);
        member
    }

    fn spawn(&self) -> Daemon {
        let mut env = vec![
            ("NEXUS_DATA_DIR", self.data.as_str()),
            ("NEXUS_IDENTITY_DIR", self.identity.as_str()),
            ("NEXUS_ADVERTISE_ADDR", self.address.as_str()),
            ("NEXUS_NO_TLS", "true"),
            ("NEXUS_INSECURE_NO_AUTH", "true"),
            ("RUST_LOG", LOG_FILTER),
        ];
        env.extend(
            self.role
                .iter()
                .map(|(name, value)| (*name, value.as_str())),
        );
        Daemon::spawn(&["--bind-addr", &self.address], &env)
    }

    async fn start(&self) -> Daemon {
        let mut daemon = self.spawn();
        daemon
            .wait_tcp(self.port, BUDGET)
            .await
            .unwrap_or_else(|error| panic!("the member at {} serves: {error}", self.address));
        daemon
    }

    /// Start the member and wait until it serves its mounts.
    async fn serve(&self) -> Daemon {
        let mut daemon = self.start().await;
        daemon
            .wait_for_log(READY, BUDGET)
            .await
            .unwrap_or_else(|error| panic!("the member at {} is ready: {error}", self.address));
        daemon
    }

    /// Where this member keeps its replica of `ZONE`.
    fn store(&self) -> PathBuf {
        Path::new(&self.data).join(ZONE)
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.address)
    }

    /// Whether this member leads `ZONE`, and at which term, as it reports it.
    async fn leads(&self) -> Option<u64> {
        let mut client = RaftApiClient::connect(&self.endpoint(), ClientConfig::default())
            .await
            .ok()?
            .with_zone_id(ZONE.into());
        let info = client.get_cluster_info().await.ok()?;
        info.is_leader.then_some(info.term)
    }

    /// The addresses of the voters and of the learners of `ZONE` as this
    /// member's replica applied them.
    async fn roles(&self) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
        let mut client = RaftApiClient::connect(&self.endpoint(), ClientConfig::default())
            .await
            .ok()?
            .with_zone_id(ZONE.into());
        let config = client.get_cluster_info().await.ok()?.config?;
        let voters = config.voters.into_iter().map(|node| node.address);
        let learners = config.learners.into_iter().map(|node| node.address);
        Some((voters.collect(), learners.collect()))
    }
}

/// A founder that serves `ZONE` with one learner, and a file of the zone that
/// both hold.
async fn founder_and_learner(root: &Path) -> (Member, Daemon, Member, Daemon, String) {
    let founder = Member::founder(root);
    let mut f = founder.start().await;
    f.wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("the founder publishes the zone");
    f.wait_for_log(READY, BUDGET)
        .await
        .expect("the founder is ready");
    let learner = Member::learner(root, "learner", &founder);
    let l = learner.serve().await;
    let held = format!("{MOUNT}/held.txt");
    Vfs::dial_ready(founder.port, BUDGET)
        .await
        .write_file(&held, b"held", "")
        .await
        .expect("the founder writes the zone");
    let mut at_learner = Vfs::dial_ready(learner.port, BUDGET).await;
    await_replicated(&mut at_learner, &held, "", BUDGET).await;
    (founder, f, learner, l, held)
}

/// Three voters. An entry is committed by two of them while the third is
/// away. One of the two then loses the zone's store, and the other stops.
/// The member that lost the store and the one that lacks the entry are a
/// majority of the zone's voters by count, and must not be one by election:
/// a leader they elected would lack an entry its writer was answered for.
/// Once the zone has a leader again, the member that lost the store starts
/// anew: the two that hold the zone's log take it out of the voters, it joins
/// as a learner, and it votes again when it holds the log too.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_voter_that_lost_its_zone_store_elects_nobody_who_lacks_an_acknowledged_write() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let founder = Member::founder(tmp.path());
    let mut f = founder.start().await;
    f.wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("the founder publishes the zone");
    f.wait_for_log(READY, BUDGET)
        .await
        .expect("the founder is ready");
    let second = Member::voter(tmp.path(), "second", &founder);
    let third = Member::voter(tmp.path(), "third", &founder);
    let mut s = second.start().await;
    s.wait_for_log(READY, BUDGET)
        .await
        .expect("the second voter is ready");
    let mut t = third.start().await;
    t.wait_for_log(READY, BUDGET)
        .await
        .expect("the third voter is ready");
    let all: BTreeSet<String> = [&founder, &second, &third]
        .map(Member::endpoint)
        .into_iter()
        .collect();
    let formed = await_endpoints(
        ZONE,
        BUDGET,
        all.clone(),
        all.iter().cloned().collect(),
        ClientConfig::default(),
    )
    .await;

    // The third voter is away while the founder writes, so the write is
    // committed by the founder and the second voter alone.
    let before = format!("{MOUNT}/before.txt");
    let acknowledged = format!("{MOUNT}/acknowledged.txt");
    let mut at_founder = Vfs::dial_ready(founder.port, BUDGET).await;
    let mut at_second = Vfs::dial_ready(second.port, BUDGET).await;
    let mut at_third = Vfs::dial_ready(third.port, BUDGET).await;
    at_founder
        .write_file(&before, b"before", "")
        .await
        .expect("the founder writes with all three voters");
    await_replicated(&mut at_second, &before, "", BUDGET).await;
    await_replicated(&mut at_third, &before, "", BUDGET).await;
    drop(at_third);
    t.stop().await;
    at_founder
        .write_file(&acknowledged, b"acknowledged", "")
        .await
        .expect("the founder writes with two of three voters");
    await_replicated(&mut at_second, &acknowledged, "", BUDGET).await;

    // The second voter loses the zone's store and nothing else, and the
    // founder stops.
    drop(at_second);
    s.stop().await;
    let store = second.store();
    std::fs::remove_dir_all(&store).expect("remove the second voter's store of the zone");
    drop(at_founder);
    f.stop().await;

    // The two that remain are started. For several election timeouts neither
    // leads the zone: the member that holds the zone's log lacks a majority
    // of voters that hold theirs.
    let s = second.start().await;
    let t = third.start().await;
    let timing = RaftConfig::default();
    let away = timing.shortest_election_timeout() * 10;
    let deadline = tokio::time::Instant::now() + away;
    while tokio::time::Instant::now() < deadline {
        for member in [&second, &third] {
            let term = member.leads().await;
            assert_eq!(
                term,
                None,
                "the member at {} leads {ZONE} without the founder:\n{}\n{}",
                member.address,
                s.drain(),
                t.drain()
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        !store.exists(),
        "the second voter begins no store of {ZONE} under the id that lost one"
    );
    // It serves what it still holds.
    let own = "/own.txt";
    let mut at_second = Vfs::dial_ready(second.port, BUDGET).await;
    at_second
        .write_file(own, b"own", "")
        .await
        .expect("the second voter writes its root");
    assert_eq!(
        at_second.stat_zone(own, "").await.as_deref(),
        Some(contracts::ROOT_ZONE_ID),
        "the zone of {own} at the second voter"
    );
    // No seed answered this start, and it reports the zone all the same.
    assert!(s.log_contains(LEFT_OUT), "{}", s.drain());

    // The founder returns. It and the third voter hold the zone's log between
    // them, and the write the founder was answered for is read at both.
    let mut f = founder.start().await;
    f.wait_for_log(READY, BUDGET)
        .await
        .expect("the founder is ready again");
    let mut at_founder = Vfs::dial_ready(founder.port, BUDGET).await;
    let mut at_third = Vfs::dial_ready(third.port, BUDGET).await;
    await_replicated(&mut at_third, &acknowledged, "", BUDGET).await;
    for reader in [&mut at_founder, &mut at_third] {
        assert_eq!(
            reader.read_file(&acknowledged, "").await.as_deref(),
            Ok(b"acknowledged".as_slice()),
            "the write the founder was answered for"
        );
    }
    let after = format!("{MOUNT}/after.txt");
    at_founder
        .write_file(&after, b"after", "")
        .await
        .expect("two voters that hold the zone's log commit a write");
    await_replicated(&mut at_third, &after, "", BUDGET).await;

    // The zone's voters are the three it had, and one of the two that hold
    // its log leads it, at a later term.
    let holding = vec![founder.endpoint(), third.endpoint()];
    let led = await_endpoints(ZONE, BUDGET, all.clone(), holding, ClientConfig::default()).await;
    assert_eq!(led.members, formed.members);
    assert!(
        led.term > formed.term,
        "the term of {ZONE} went from {} to {}",
        formed.term,
        led.term
    );
    assert_ne!(
        led.leader,
        formed.members[&second.endpoint()],
        "the voter that lost its store leads {ZONE}"
    );

    // The second voter starts anew while the zone has a leader, and comes
    // back as the voter it was, holding what the zone committed without it.
    drop(at_second);
    s.stop().await;
    let s = second.serve().await;
    assert!(s.log_contains(JOINS_ANEW), "{}", s.drain());
    assert!(store.exists(), "the second voter holds a store of {ZONE}");
    let mut at_second = Vfs::dial_ready(second.port, BUDGET).await;
    await_replicated(&mut at_second, &after, "", BUDGET).await;
    assert_eq!(
        at_second.read_file(&acknowledged, "").await.as_deref(),
        Ok(b"acknowledged".as_slice()),
        "the write the founder was answered for, at the voter that lost its store"
    );
    let online = all.iter().cloned().collect();
    let healed = await_endpoints(ZONE, BUDGET, all, online, ClientConfig::default()).await;
    assert_eq!(healed.members, formed.members);
    drop((s, t, f));
}

/// A learner casts no vote, and the zone's leader still counts what the
/// learner's replica acknowledged: by that it judges the learner caught up.
/// A learner that lost the zone's store has the leader take it out of the
/// zone before it begins another replica, and holds the zone again, in the
/// role it had, after its next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_learner_that_lost_its_zone_store_takes_the_zone_again_at_its_next_start() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, f, learner, l, held) = founder_and_learner(tmp.path()).await;
    l.stop().await;
    let store = learner.store();
    std::fs::remove_dir_all(&store).expect("remove the learner's store of the zone");

    let l = learner.serve().await;
    assert!(l.log_contains(JOINS_ANEW), "{}", l.drain());
    assert!(store.exists(), "the learner holds a store of {ZONE}");
    let mut at_learner = Vfs::dial_ready(learner.port, BUDGET).await;
    await_replicated(&mut at_learner, &held, "", BUDGET).await;
    assert_eq!(
        at_learner.read_file(&held, "").await.as_deref(),
        Ok(b"held".as_slice()),
        "what the zone held before the learner lost its store"
    );
    let expected = (
        BTreeSet::from([founder.endpoint()]),
        BTreeSet::from([learner.endpoint()]),
    );
    let deadline = tokio::time::Instant::now() + BUDGET;
    for member in [&founder, &learner] {
        loop {
            let roles = member.roles().await;
            if roles.as_ref() == Some(&expected) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the voters and the learners of {ZONE} at {}: {roles:?}",
                member.address
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    drop((f, l));
}

/// Two voters, and one loses the zone's store. Taking it out of the zone's
/// membership needs its own acknowledgement, so the zone waits for an
/// operator, and the node that lost the store is no part of it meanwhile: it
/// begins no replica. It starts all the same, reports the loss, and serves
/// what it still holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn one_of_two_voters_that_lost_its_zone_store_starts_and_serves_its_other_zones() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let founder = Member::founder(tmp.path());
    let mut f = founder.start().await;
    f.wait_for_log("Static topology applied", BUDGET)
        .await
        .expect("the founder publishes the zone");
    f.wait_for_log(READY, BUDGET)
        .await
        .expect("the founder is ready");
    let second = Member::voter(tmp.path(), "second", &founder);
    let s = second.serve().await;
    let both: BTreeSet<String> = [&founder, &second].map(Member::endpoint).into();
    let online = both.iter().cloned().collect();
    await_endpoints(ZONE, BUDGET, both, online, ClientConfig::default()).await;
    let held = format!("{MOUNT}/held.txt");
    let mut at_founder = Vfs::dial_ready(founder.port, BUDGET).await;
    at_founder
        .write_file(&held, b"held", "")
        .await
        .expect("the founder writes with both voters");
    let mut at_second = Vfs::dial_ready(second.port, BUDGET).await;
    await_replicated(&mut at_second, &held, "", BUDGET).await;
    drop(at_second);
    s.stop().await;
    let store = second.store();
    std::fs::remove_dir_all(&store).expect("remove the second voter's store of the zone");

    // The start spends its join rounds on the zone before it goes on.
    let mut s = second.start().await;
    s.wait_for_log(READY, BUDGET * 2)
        .await
        .expect("the voter that lost its store is ready");
    assert!(s.log_contains(LEFT_OUT), "{}", s.drain());
    assert!(
        !store.exists(),
        "the second voter begins no store of {ZONE} under the id that lost one"
    );
    let own = "/own.txt";
    let mut at_second = Vfs::dial_ready(second.port, BUDGET).await;
    at_second
        .write_file(own, b"own", "")
        .await
        .expect("the second voter writes its root");
    assert_eq!(
        at_second.stat_zone(own, "").await.as_deref(),
        Some(contracts::ROOT_ZONE_ID),
        "the zone of {own} at the second voter"
    );
    // The path its root mounts the zone at stays the zone's: a write there is
    // refused, and does not land in the root.
    let astray = format!("{MOUNT}/astray.txt");
    let refused = at_second.write_file(&astray, b"astray", "").await;
    assert!(
        refused.is_err(),
        "a write to {astray} at the voter that holds no store of {ZONE}"
    );
    assert!(
        !at_second.stat_found(&astray, "").await,
        "{astray} at the voter that holds no store of {ZONE}"
    );
    assert_eq!(
        at_founder.read_file(&held, "").await.as_deref(),
        Ok(b"held".as_slice()),
        "what the zone held, at the voter that holds its log"
    );
    drop((f, s));
}

/// The learners of a zone hold replicas of the history its only voter
/// founded. A founder that lost the zone's store founds no second zone under
/// the id, which would stand before those learners as the zone they follow:
/// its start ends with the refusal, it lays down no store, and the learner
/// keeps what the zone held.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn the_only_voter_that_lost_its_zone_store_founds_no_second_zone_under_the_id() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, f, learner, l, held) = founder_and_learner(tmp.path()).await;
    f.stop().await;
    let store = founder.store();
    std::fs::remove_dir_all(&store).expect("remove the founder's store of the zone");

    let log = founder
        .spawn()
        .wait_exit(BUDGET)
        .await
        .expect("the founder's start ends");
    assert!(log.contains(STORE_LOST), "{log}");
    assert!(
        !store.exists(),
        "no zone is founded again under the id of {ZONE}"
    );
    let mut at_learner = Vfs::dial_ready(learner.port, BUDGET).await;
    assert!(
        at_learner.stat_found(&held, "").await,
        "the learner holds {held}"
    );
    drop(l);
}
