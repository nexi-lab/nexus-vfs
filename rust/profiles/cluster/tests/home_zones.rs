//! Home zones: every node of a cluster owns one zone, which it leads alone,
//! and holds a learner replica of every other member's, mounted at the owner's
//! path.
//!
//! Real daemons over mTLS, because the rule is about what a node does by
//! itself: found its zone before it is ready, follow a member that enrolled
//! after it started, ask an owner again after a join that stopped half way,
//! stay ready while another owner is away, keep writing its zone while the
//! link to every other member is down, come back from a lost data directory
//! as another node with another zone, leave the id of a zone whose store
//! alone was lost as it is, whoever asks for it, and take another member's
//! zone again after losing its replica of it, and take what an agent writes
//! only from that agent at the node its name is bound to, and shut out a member
//! that was taken out of the cluster. Four journeys run the
//! released daemon: one moves a cluster to this build one node at a time, one
//! opens a root whose mounts wait for their operator, and two meet what a node
//! that went back to it brings forward, home zones it remembers and a second
//! voter it granted.

mod common;
#[path = "../../../raft/tests/common/throttled_link.rs"]
mod throttled_link;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{
    agent_credential, await_replicated, cli_with_binary, free_port, free_port_pair, Daemon, Vfs,
    ZoneRuntime, LOG_FILTER,
};
use lib::transport_primitives::{SharedTlsConfig, TlsConfig};
use nexus_raft::transport::{
    call_discover_zones_rpc, call_join_zone_rpc, ClientConfig, ClusterInfoResult, RaftApiClient,
};
use throttled_link::ThrottledLink;

const ZONE: &str = "sharedzone";
const MOUNT: &str = "/agents";
const BUDGET: Duration = Duration::from_secs(120);
/// How long a node may take to answer an append to its own home zone while
/// it reaches no other member. No election and no other node is involved.
const CUT_OFF_ANSWER: Duration = Duration::from_secs(10);
const READY: &str = "VFS data plane ready";
/// What a node logs at every boot once its own home zone is held and mounted.
const OWN_SETTLED: &str = "home zone of this node held and mounted";
/// What it logs instead, and goes on to serve, when that zone does not settle.
const OWN_UNSETTLED: &str = "home zone of this node not settled, it is tried again";
/// Why, when the root holds mounts of the released daemon that its operator
/// has yet to enroll.
const ROOT_AWAITS_ENROLLMENT: &str = "requires parent enrollment";
/// Why, when the node founded its home zone and holds no store of it.
const STORE_LOST: &str = "holds no store of it; a zone is founded once";
/// What a node logs when it begins a replica again after the loss of one: the
/// zone's leader has taken it out of the membership, and it joins anew.
const JOINS_ANEW: &str = "the leader took the node out of the zone's membership";
/// What a node logs the first time another member's home zone does not settle.
const OTHER_UNSETTLED: &str = "home zone not settled, it is tried again";
/// What a member is answered when it addresses a home zone's owner that holds
/// no replica of the zone.
const OWN_NOT_JOINED: &str = "home zone, which it founds and does not join";
/// What a node is answered when it asks for a vote in a home zone.
const ONE_VOTER: &str = "in which its owner alone votes";
/// Why an owner's home zone does not settle while another member votes in it.
const ANOTHER_VOTER: &str = "in a home zone its owner alone votes";

/// What a node logs when it begins to hold and mount the home zone of `owner`.
fn follows(owner: u64) -> String {
    format!(
        "home zone held and mounted zone={} ",
        contracts::home_zone_id(owner)
    )
}

/// The two shapes of an installation. They found and mount a zone
/// differently: a node home records each mount as a grant in its target.
const DATA_DIR: &str = "--data-dir";
const NODE_HOME: &str = "--node-home";

struct Node {
    /// [`DATA_DIR`] or [`NODE_HOME`], the flag that names `data`.
    storage: &'static str,
    data: String,
    identity: String,
    /// Where the node listens.
    address: String,
    /// Where it tells the other members to reach it.
    advertised: String,
    port: u16,
    role: Vec<(&'static str, String)>,
    /// How long a start may take to be ready.
    ready_within: Duration,
}

impl Node {
    fn new(
        root: &Path,
        name: &str,
        port: u16,
        storage: &'static str,
        role: Vec<(&'static str, String)>,
    ) -> Self {
        let dir = |kind: &str| {
            root.join(format!("{name}-{kind}"))
                .to_string_lossy()
                .into_owned()
        };
        Self {
            storage,
            data: dir("data"),
            identity: dir("id"),
            address: format!("127.0.0.1:{port}"),
            advertised: format!("127.0.0.1:{port}"),
            port,
            role,
            ready_within: BUDGET,
        }
    }

    /// A node that enrolls with `founder` when it has no certificate.
    fn joiner(root: &Path, name: &str, founder: &Node, token: &str) -> Self {
        let port = loop {
            let port = free_port();
            // The founder's enrollment listener takes the port after its own.
            if port != founder.port && port != founder.port + 1 {
                break port;
            }
        };
        let role = vec![
            ("NEXUS_PEERS", founder.address.clone()),
            ("NEXUS_JOIN_TOKEN", token.to_owned()),
        ];
        Self::new(root, name, port, founder.storage, role)
    }

    /// Have the other members reach this node through `link`, which a test
    /// can cut. The seed a joiner is given stays the founder's own address:
    /// enrollment asks the port next to it, and a node asks its seed only to
    /// enroll and for membership, both of which are done by then.
    fn behind(mut self, link: &ThrottledLink) -> Self {
        self.advertised = link.address().to_string();
        self
    }

    fn env(&self) -> Vec<(&str, &str)> {
        let mut env = vec![
            ("NEXUS_IDENTITY_DIR", self.identity.as_str()),
            ("NEXUS_ADVERTISE_ADDR", self.advertised.as_str()),
            ("RUST_LOG", LOG_FILTER),
        ];
        env.extend(
            self.role
                .iter()
                .map(|(name, value)| (*name, value.as_str())),
        );
        env
    }

    async fn start(&self) -> Daemon {
        self.start_binary(common::bin()).await
    }

    /// Start the node with the daemon at `binary`, this build's or a released one.
    async fn start_binary(&self, binary: &str) -> Daemon {
        let args = [self.storage, &self.data, "--bind-addr", &self.address];
        let mut daemon = Daemon::spawn_binary(binary, &args, &self.env());
        daemon
            .wait_for_log(READY, self.ready_within)
            .await
            .unwrap_or_else(|error| panic!("the node at {} serves: {error}", self.address));
        daemon
    }

    /// Start the node and check what every boot owes: its home zone first.
    async fn serve(&self) -> Daemon {
        let daemon = self.start().await;
        assert!(
            daemon
                .logged_between(OWN_SETTLED, READY)
                .is_some_and(|after| after >= 0.0),
            "the node at {} holds and mounts its home zone before it is ready",
            self.address
        );
        daemon
    }

    fn id(&self) -> u64 {
        nexus_raft::distributed_coordinator::read_node_id(Path::new(&self.data))
            .expect("read the node id")
            .expect("a node that started persisted its id")
    }

    fn home(&self) -> String {
        contracts::home_zone_id(self.id())
    }

    fn tls(&self) -> TlsConfig {
        let host = nexus_raft::node_storage::host_directory(Path::new(&self.data))
            .expect("the directory of the node's credentials");
        let pem = |name: &str| {
            std::fs::read(host.join("tls").join(name))
                .unwrap_or_else(|error| panic!("read tls/{name} of {}: {error}", self.address))
        };
        TlsConfig {
            ca_pem: pem("ca.pem"),
            cert_pem: pem("node.pem"),
            key_pem: pem("node-key.pem"),
        }
    }

    async fn vfs(&self) -> Vfs {
        let tls = self.tls();
        Vfs::connect_mtls(self.port, &tls.ca_pem, &tls.cert_pem, &tls.key_pem, BUDGET).await
    }

    /// What this node's replica of `zone` reports of itself; `None` while the
    /// node does not answer for the zone.
    async fn replica(&self, zone: &str) -> Option<ClusterInfoResult> {
        let config = ClientConfig {
            tls: SharedTlsConfig::new(Some(self.tls())),
            ..Default::default()
        };
        let mut client = RaftApiClient::connect(&format!("https://{}", self.address), config)
            .await
            .ok()?
            .with_zone_id(zone.into());
        client.get_cluster_info().await.ok()
    }

    /// The voters and the learners of `zone` as this node's replica applied
    /// them, each sorted; `None` while the node does not answer for the zone.
    async fn members(&self, zone: &str) -> Option<(Vec<u64>, Vec<u64>)> {
        let members = self.replica(zone).await?.config?;
        let mut voters: Vec<u64> = members.voters.iter().map(|node| node.id).collect();
        let mut learners: Vec<u64> = members.learners.iter().map(|node| node.id).collect();
        voters.sort_unstable();
        learners.sort_unstable();
        Some((voters, learners))
    }
}

/// The node that founds a cluster, serves [`ZONE`] and accepts enrollments,
/// before its first start, and the join token the daemon at `binary` mints.
fn new_founder(root: &Path, binary: &str, storage: &'static str) -> (Node, String) {
    let role = vec![
        ("NEXUS_ACCEPT_ENROLLMENTS", "true".to_owned()),
        ("NEXUS_CLUSTER_INIT", ZONE.to_owned()),
        ("NEXUS_CLUSTER_INIT_MOUNTS", format!("{MOUNT}={ZONE}")),
    ];
    let founder = Node::new(root, "founder", free_port_pair(), storage, role);
    let mint = [founder.storage, &founder.data, "enroll-token"];
    let (ok, token, error) = cli_with_binary(binary, &founder.env(), &mint);
    assert!(ok, "enroll-token: {error}");
    (founder, token.trim().to_owned())
}

/// A started founder of this build in a data directory, and its join token.
async fn found(root: &Path) -> (Node, Daemon, String) {
    found_in(root, DATA_DIR).await
}

/// As [`found`], in the installation shape `storage` names.
async fn found_in(root: &Path, storage: &'static str) -> (Node, Daemon, String) {
    let (founder, token) = new_founder(root, common::bin(), storage);
    let daemon = founder.serve().await;
    (founder, daemon, token)
}

/// Every node of `cluster` holds and mounts the home zone of every other.
async fn all_follow_each_other(cluster: &mut [(&Node, &mut Daemon)]) {
    let owners: Vec<(u64, String)> = cluster
        .iter()
        .map(|(node, _)| (node.id(), node.address.clone()))
        .collect();
    for (node, daemon) in cluster.iter_mut() {
        for (owner, address) in owners.iter().filter(|(owner, _)| *owner != node.id()) {
            daemon
                .wait_for_log(&follows(*owner), BUDGET)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "the node at {} follows the home zone of the node at {address}: {error}",
                        node.address
                    )
                });
        }
    }
}

/// The identity file of `node` names no home zone to rejoin.
fn remembers_no_home_zone(node: &Node) {
    let remembered = nexus_raft::identity::load(Path::new(&node.identity))
        .expect("the node's identity file")
        .zones;
    assert!(
        remembered
            .iter()
            .all(|zone| contracts::home_zone_owner(&zone.zone_id).is_none()),
        "the node at {} remembers no home zone: {remembered:?}",
        node.address
    );
}

/// Poll until `asked`'s replica of `zone` has `owner` as its only voter and
/// exactly `learners`.
async fn await_members(asked: &Node, zone: &str, owner: u64, learners: &[u64]) {
    let mut learners = learners.to_vec();
    learners.sort_unstable();
    let expected = (vec![owner], learners);
    let deadline = Instant::now() + BUDGET;
    loop {
        let seen = asked.members(zone).await;
        if seen.as_ref() == Some(&expected) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{zone} at the node at {}: expected voters and learners {expected:?}, last saw {seen:?}",
            asked.address
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// Ask again while the zone of `request` elects, as a zone does after a start.
async fn when_led<T>(what: &str, mut request: impl AsyncFnMut() -> Result<T, String>) -> T {
    let deadline = Instant::now() + BUDGET;
    loop {
        match request().await {
            Ok(answer) => return answer,
            Err(error) => assert!(Instant::now() < deadline, "{what}: {error}"),
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// Write `body` at `path` through `owner`, once its zone is led.
async fn write_when_led(owner: &Node, path: &str, body: &[u8]) {
    let mut client = owner.vfs().await;
    let what = format!("write {path} at the node at {}", owner.address);
    when_led(&what, async || client.write_file(path, body, "").await).await;
}

/// Run `auth` with `args` at `node` while its daemon serves.
fn auth(node: &Node, args: &[&str]) -> String {
    let mut all = vec![node.storage, node.data.as_str(), "auth"];
    all.extend(args);
    let (ok, out, err) = cli_with_binary(common::bin(), &node.env(), &all);
    assert!(ok, "auth {args:?} at the node at {}: {err}", node.address);
    out.trim().to_owned()
}

/// Issue `agent` a credential at `node`, and dial each of `nodes` with it.
async fn agent_at<const N: usize>(node: &Node, agent: &str, nodes: [&Node; N]) -> [Vfs; N] {
    let mint = ["mint", "--subject-type", "agent", "--subject-id", agent];
    let bundle = auth(node, &[&mint[..], &["--allow-existing"]].concat());
    let credential = agent_credential(Path::new(&bundle));
    let mut clients = Vec::new();
    for node in nodes {
        clients.push(Vfs::connect_as_agent(node.port, &credential, BUDGET).await);
    }
    clients.try_into().ok().expect("one client for each node")
}

/// The refusal of a write at `path`, which has to say `why`.
async fn refused(client: &mut Vfs, path: &str, why: &str) {
    let error = client
        .stream_write(path, b"{}", "")
        .await
        .expect_err("the write is refused");
    assert!(error.contains(why), "{path}: {error}");
}

/// Poll until a read of `path` is refused, which has to say `why`.
async fn not_read(reader: &mut Vfs, path: &str, why: &str) {
    let deadline = Instant::now() + BUDGET;
    loop {
        let answer = frames(reader, path).await;
        if matches!(&answer, Err(error) if error.contains(why)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{path}: expected '{why}', got {answer:?}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// The refusal to create a stream at `path`, which has to say `why`.
async fn not_created(client: &mut Vfs, path: &str, why: &str) {
    let error = client
        .create_stream(path, "")
        .await
        .expect_err("the stream is refused");
    assert!(error.contains(why), "{path}: {error}");
}

/// The frames of the stream at `path` as the node of `reader` holds them.
async fn frames(reader: &mut Vfs, path: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut frames = Vec::new();
    let mut offset = 0;
    loop {
        let read = reader.stream_read_at(path, offset, "").await?;
        if read.is_error {
            return Err(read.error_payload);
        }
        if read.data.is_empty() {
            return Ok(frames);
        }
        frames.push(read.data);
        offset = read.next_offset;
    }
}

/// Poll until the node of `reader` holds exactly `expected` at `path`.
async fn await_frames(reader: &mut Vfs, path: &str, expected: &[&[u8]]) {
    let deadline = Instant::now() + BUDGET;
    loop {
        let held = frames(reader, path).await;
        let reached = held
            .as_ref()
            .is_ok_and(|held| held.iter().map(Vec::as_slice).eq(expected.iter().copied()));
        if reached {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{path}: expected {} frames, last read {held:?}",
            expected.len()
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_node_leads_its_home_zone_and_follows_each_member() {
    each_leads_its_own_and_follows_the_others(DATA_DIR).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_node_with_a_node_home_leads_its_home_zone_and_follows_each_member() {
    each_leads_its_own_and_follows_the_others(NODE_HOME).await;
}

async fn each_leads_its_own_and_follows_the_others(storage: &'static str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found_in(tmp.path(), storage).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;

    // A member that enrolls while the other two run is followed by both, and
    // neither is restarted for it.
    let third = Node::joiner(tmp.path(), "third", &founder, &token);
    let mut t = third.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s), (&third, &mut t)]).await;

    let nodes = [&founder, &second, &third];
    for owner in nodes {
        let learners: Vec<u64> = nodes
            .iter()
            .map(|node| node.id())
            .filter(|id| *id != owner.id())
            .collect();
        for asked in nodes {
            await_members(asked, &owner.home(), owner.id(), &learners).await;
        }
    }

    // What an owner writes in its home zone is read at the same path on the
    // other members, and that path is the owner's zone there too.
    let notes = format!("{}/notes.txt", contracts::home_path(second.id()));
    write_when_led(&second, &notes, b"from the second node").await;
    for reader in [&founder, &third] {
        let mut client = reader.vfs().await;
        await_replicated(&mut client, &notes, "", BUDGET).await;
        assert_eq!(
            client.stat_zone(&notes, "").await,
            Some(second.home()),
            "the zone of {notes} at the node at {}",
            reader.address
        );
        assert_eq!(
            client.read_file(&notes, "").await.expect("read the notes"),
            b"from the second node"
        );
    }

    // A home zone is mounted and not offered to a joiner, and no node
    // remembers one to rejoin.
    let offered: Vec<(String, String)> = call_discover_zones_rpc(
        &format!("https://{}", founder.address),
        Some(founder.tls()),
        5,
    )
    .await
    .expect("DiscoverZones at the founder")
    .into_iter()
    .map(|zone| (zone.mount_path, zone.zone_id))
    .collect();
    assert!(
        offered.contains(&(MOUNT.to_owned(), ZONE.to_owned())),
        "the founder offers its declared zone: {offered:?}"
    );
    assert!(
        offered
            .iter()
            .all(|(_, zone)| contracts::home_zone_owner(zone).is_none()),
        "the founder offers no home zone: {offered:?}"
    );
    // The id of a home zone is derived and never chosen. An operator's
    // request for a zone under one is refused: under a member's id, which the
    // founder holds a replica of, and under a number no member has.
    let tls = founder.tls();
    let mut operator = ZoneRuntime::dial_tls(
        founder.port,
        &tls.ca_pem,
        &tls.cert_pem,
        &tls.key_pem,
        BUDGET,
    )
    .await;
    for (id, operation) in [
        (third.home(), "create-the-home-zone-of-a-member"),
        ("home-7".to_owned(), "create-a-zone-of-the-home-form"),
    ] {
        let refused = operator
            .zone_create(&id, operation, "")
            .await
            .expect_err("an id of the home form is not chosen");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused}");
        assert!(
            refused.message().contains("followed by a number"),
            "{refused}"
        );
    }
    // A home zone has one voter. A member that asks the owner for a vote in
    // it is refused, and stays the learner it was.
    let asked = call_join_zone_rpc(
        &format!("https://{}", second.address),
        &second.home(),
        founder.id(),
        &founder.advertised,
        false,
        Some(founder.tls()),
        5,
    )
    .await
    .expect("the owner answers a request for a vote");
    assert!(
        !asked.success
            && asked
                .error
                .as_deref()
                .is_some_and(|why| why.contains(ONE_VOTER)),
        "{asked:?}"
    );
    for asked in nodes {
        let learners = [founder.id(), third.id()];
        await_members(asked, &second.home(), second.id(), &learners).await;
    }
    for node in nodes {
        remembers_no_home_zone(node);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_restarted_while_an_owner_is_away_is_ready_and_hears_the_owner_when_it_returns() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    let third = Node::joiner(tmp.path(), "third", &founder, &token);
    let mut t = third.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s), (&third, &mut t)]).await;

    // The second node keeps a stream in its home zone, as a mailbox is kept.
    let log = format!("{}/log", contracts::home_path(second.id()));
    let (early, late): (&[u8], &[u8]) = (b"before the owner left", b"after the owner returned");
    let mut owner = second.vfs().await;
    when_led("create the stream", async || {
        owner.create_stream(&log, "").await
    })
    .await;
    when_led("append to the stream", async || {
        owner.stream_write(&log, early, "").await
    })
    .await;
    await_frames(&mut third.vfs().await, &log, &[early]).await;

    // The owner of a home zone goes away and another member restarts. Its
    // readiness waits for no zone it only learns, and its replica still
    // holds the frames the owner had replicated.
    drop(owner);
    drop(s);
    drop(t);
    let _t = third.serve().await;
    let mut reader = third.vfs().await;
    await_frames(&mut reader, &log, &[early]).await;

    // The owner returns. Nothing asks it for its home zone but the members
    // that learn it, and what it appends then reaches the node that restarted.
    let _s = second.serve().await;
    let mut owner = second.vfs().await;
    when_led("append to the stream", async || {
        owner.stream_write(&log, late, "").await
    })
    .await;
    await_frames(&mut reader, &log, &[early, late]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_lost_its_data_directory_returns_as_another_node_with_another_home_zone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;

    let lost = second.id();
    let lost_home = second.home();
    let kept = format!("{}/kept.txt", contracts::home_path(lost));
    write_when_led(&second, &kept, b"kept").await;
    let mut at_founder = founder.vfs().await;
    await_replicated(&mut at_founder, &kept, "", BUDGET).await;

    // The data directory is gone: the node id, the certificate and every
    // store with it. The identity directory, which names the seed and the
    // zones to rejoin, is kept.
    drop(s);
    std::fs::remove_dir_all(&second.data).expect("remove the data directory");
    let mut s = second.serve().await;
    let returned = second.id();
    assert_ne!(
        returned, lost,
        "a node id is minted with the data directory"
    );

    // It founded the home zone of its new id, and the founder follows that
    // one. The lost node's zone has no voter left; the founder keeps its
    // replica and still answers for what was replicated.
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    await_members(&founder, &second.home(), returned, &[founder.id()]).await;
    await_members(&second, &second.home(), returned, &[founder.id()]).await;
    assert_ne!(second.home(), lost_home);
    assert!(
        at_founder.stat_found(&kept, "").await,
        "the founder answers for {kept} from its replica of the lost node's home zone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_home_zone_whose_store_is_lost_is_reported_and_not_founded_again() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;

    let owner = second.id();
    let home = second.home();
    let kept = format!("{}/kept.txt", contracts::home_path(owner));
    write_when_led(&second, &kept, b"kept").await;
    let mut at_founder = founder.vfs().await;
    await_replicated(&mut at_founder, &kept, "", BUDGET).await;

    // The store of the home zone is gone. The rest of the data directory is
    // kept: the node id, and the root zone, which mounts the home zone.
    drop(s);
    let store = Path::new(&second.data).join(&home);
    std::fs::remove_dir_all(&store).expect("remove the store of the home zone");
    let s = second.start().await;
    assert_eq!(
        second.id(),
        owner,
        "the node id stays with the data directory"
    );
    assert!(
        s.logged_between(OWN_UNSETTLED, READY)
            .is_some_and(|after| after >= 0.0)
            && s.log_contains(STORE_LOST),
        "the node reports its home zone before it is ready"
    );

    // One founding per zone id: the founder holds a replica of the history
    // this id was founded with, so the node does not found it again. The
    // founder's replica still addresses the zone's voter, and the node begins
    // no replica from that either. The founder's replica keeps its members
    // and answers for what it holds.
    f.wait_for_log(OWN_NOT_JOINED, BUDGET)
        .await
        .expect("the founder's message for the lost zone is refused");
    assert!(
        !store.exists(),
        "no replica of the home zone is begun under its id"
    );
    assert_eq!(
        founder.members(&home).await,
        Some((vec![owner], vec![founder.id()])),
        "the members of {home} at the founder"
    );
    assert!(
        at_founder.stat_found(&kept, "").await,
        "the founder answers for {kept} from its replica"
    );

    // The path is still the home zone's. The node writes its root as before,
    // and a write under the home path is refused: nothing lies there after.
    let mut client = second.vfs().await;
    let beside = "/beside-the-home-path.txt";
    write_when_led(&second, beside, b"in the root").await;
    assert_eq!(
        client.stat_zone(beside, "").await.as_deref(),
        Some(contracts::ROOT_ZONE_ID),
        "the zone of {beside}"
    );
    let stray = format!("{}/stray.txt", contracts::home_path(owner));
    let written = tokio::time::timeout(BUDGET, client.write_file(&stray, b"stray", ""))
        .await
        .expect("the write to the lost home zone is answered");
    assert!(
        written.is_err(),
        "the write of {stray} is refused: {written:?}"
    );
    assert!(
        !client.stat_found(&stray, "").await,
        "nothing lies at {stray}"
    );
}

/// One founding per home zone id holds for an operator's declaration as it
/// does for the node's own pass: a node that lost the store and is started
/// with its home id among the zones it founds ends that start with the
/// refusal, and lays down no store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_home_zone_is_not_founded_again_by_declaring_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (mut founder, f, _token) = found(tmp.path()).await;
    let home = founder.home();
    drop(f);
    let store = Path::new(&founder.data).join(&home);
    std::fs::remove_dir_all(&store).expect("remove the store of the home zone");

    let declared = founder
        .role
        .iter_mut()
        .find(|(name, _)| *name == "NEXUS_CLUSTER_INIT")
        .expect("the zones the founder declares");
    declared.1 = format!("{ZONE},{home}");
    let args = [
        founder.storage,
        &founder.data,
        "--bind-addr",
        &founder.address,
    ];
    let log = Daemon::spawn(&args, &founder.env())
        .wait_exit(BUDGET)
        .await
        .expect("the start ends");
    assert!(log.contains(STORE_LOST), "{log}");
    assert!(
        !store.exists(),
        "no home zone is founded again under the id"
    );
}

/// A member that lost its replica of another node's home zone, and kept its
/// node id, holds the zone again without an operator: its pass has the owner
/// take the member out of the zone and joins anew, so what the zone held
/// reaches the member though its owner writes nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_lost_its_replica_of_a_home_zone_takes_it_again_from_its_owner() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    let home = founder.home();
    let notes = format!("{}/notes.txt", contracts::home_path(founder.id()));
    write_when_led(&founder, &notes, b"from the founder").await;
    let mut at_second = second.vfs().await;
    await_replicated(&mut at_second, &notes, "", BUDGET).await;
    drop(at_second);
    s.stop().await;
    let store = Path::new(&second.data).join(&home);
    std::fs::remove_dir_all(&store).expect("remove the replica of the founder's home zone");

    let mut s = second.serve().await;
    s.wait_for_log(JOINS_ANEW, BUDGET)
        .await
        .expect("the member joins the owner's zone anew");
    await_members(&second, &home, founder.id(), &[second.id()]).await;
    await_members(&founder, &home, founder.id(), &[second.id()]).await;
    let mut at_second = second.vfs().await;
    await_replicated(&mut at_second, &notes, "", BUDGET).await;
    assert_eq!(
        at_second.stat_zone(&notes, "").await,
        Some(home),
        "the zone of {notes} at the member that lost its replica"
    );
    assert!(store.exists(), "the member holds a replica again");
    drop((f, s));
}

/// A join that stopped before the owner answered leaves a replica that names
/// no member. The node asks the owner again when it next runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_that_stopped_before_the_owner_answered_is_asked_again() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;

    // A member enrolls while the second node is stopped, so the second node
    // holds nothing of that member's home zone.
    drop(s);
    let third = Node::joiner(tmp.path(), "third", &founder, &token);
    let mut t = third.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&third, &mut t)]).await;

    // The second node begins to join that zone and stops before an owner
    // answered: the join command, pointed at an address nobody listens on,
    // is ended once its replica is registered. A daemon that stops in the
    // middle of its pass leaves the same replica.
    let followed = third.home();
    let nobody = format!("127.0.0.1:{}", free_port());
    let path = contracts::home_path(third.id());
    let join = [
        second.storage,
        &second.data,
        "join",
        &nobody,
        &followed,
        &path,
        "--as",
        "learner",
    ];
    let mut asking = Daemon::spawn(&join, &second.env());
    asking
        .wait_for_log(&format!("Zone '{followed}' registered"), BUDGET)
        .await
        .expect("the join registers its replica");
    drop(asking);
    assert!(
        Path::new(&second.data).join(&followed).exists(),
        "the replica the join began lies in the data directory"
    );

    // The node holds a replica it is no member of. It asks the owner, and
    // then follows the zone like every other member.
    let mut s = second.serve().await;
    s.wait_for_log(&follows(third.id()), BUDGET)
        .await
        .expect("the node follows the home zone it had begun to join");
    for asked in [&founder, &second, &third] {
        let learners = [founder.id(), second.id()];
        await_members(asked, &followed, third.id(), &learners).await;
    }
}

/// A first start is where an operator chooses the ids of the zones a node
/// founds. An id of the home form is refused there, before anything is laid
/// down under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_start_refuses_a_declared_zone_id_of_the_home_form() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chosen = "home-7";
    let role = vec![("NEXUS_CLUSTER_INIT", chosen.to_owned())];
    let node = Node::new(tmp.path(), "founder", free_port_pair(), DATA_DIR, role);
    let args = [node.storage, &node.data, "--bind-addr", &node.address];
    let log = Daemon::spawn(&args, &node.env())
        .wait_exit(BUDGET)
        .await
        .expect("the start ends");
    assert!(log.contains("followed by a number"), "{log}");
    assert!(
        !Path::new(&node.data).join(chosen).exists(),
        "no zone is founded under {chosen}"
    );
}

/// A node that chose no zone takes the ones its seed publishes, at every
/// start. The home zones it holds by rule are no choice of its own, so a
/// node that holds only those still takes a zone its seed publishes later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_chose_no_zone_takes_the_one_its_seed_publishes_later() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (mut founder, token) = new_founder(tmp.path(), common::bin(), DATA_DIR);
    // The founder accepts enrollments and declares no zone yet.
    let declared: Vec<_> = founder.role.drain(1..).collect();
    let mut f = founder.serve().await;
    // A first start asks its seed for a minute before it serves without a
    // published zone.
    let mut second = Node::joiner(tmp.path(), "second", &founder, &token);
    second.ready_within += Duration::from_secs(60);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    assert_eq!(
        second.members(ZONE).await,
        None,
        "the node holds no {ZONE} yet"
    );

    // The founder founds the zone, mounts it and so publishes it.
    drop(f);
    founder.role.extend(declared);
    let _f = founder.serve().await;
    let later = format!("{MOUNT}/published-later.txt");
    write_when_led(&founder, &later, b"published later").await;

    // The node restarts holding its own home zone and the founder's, and
    // takes the published zone as it would have at its first start.
    drop(s);
    let _s = second.serve().await;
    await_members(&second, ZONE, founder.id(), &[second.id()]).await;
    let mut at_second = second.vfs().await;
    await_replicated(&mut at_second, &later, "", BUDGET).await;
    assert_eq!(
        at_second.stat_zone(&later, "").await.as_deref(),
        Some(ZONE),
        "the zone of {later} at the node"
    );
    remembers_no_home_zone(&second);
}

/// A cluster moves to this release one node at a time, so for a while a node
/// with a home zone has members that know of none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_rolling_upgrade_ends_with_every_home_zone_followed_and_a_node_can_go_back() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, token) = new_founder(tmp.path(), &released, DATA_DIR);
    let f = founder.start_binary(&released).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let s = second.start_binary(&released).await;

    // The member moves first. It is ready with a home zone of its own, which
    // it writes, while the founder's daemon answers that it holds no zone of
    // the id the member asks it for.
    drop(s);
    let mut s = second.serve().await;
    s.wait_for_log(OTHER_UNSETTLED, BUDGET)
        .await
        .expect("the member reports the founder it cannot follow yet");
    let early = format!("{}/early.txt", contracts::home_path(second.id()));
    write_when_led(&second, &early, b"before the founder moved").await;

    // The founder moves. Each follows the other without being told to: the
    // founder in its first pass, the member when it asks again.
    drop(f);
    let mut f = founder.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    for (owner, learner) in [(&founder, &second), (&second, &founder)] {
        for asked in [&founder, &second] {
            await_members(asked, &owner.home(), owner.id(), &[learner.id()]).await;
        }
    }
    let mut at_founder = founder.vfs().await;
    await_replicated(&mut at_founder, &early, "", BUDGET).await;

    // The way back: the released daemon opens the data directory this
    // release wrote, leads the zone it finds there, and the founder's replica
    // still follows it.
    drop(s);
    let _s = second.start_binary(&released).await;
    let mut at_second = second.vfs().await;
    assert_eq!(
        at_second
            .read_file(&early, "")
            .await
            .expect("read what the member wrote before the founder moved"),
        b"before the founder moved"
    );
    let late = format!("{}/late.txt", contracts::home_path(second.id()));
    write_when_led(&second, &late, b"after the member went back").await;
    await_replicated(&mut at_founder, &late, "", BUDGET).await;

    // A node that enrolls now is offered the home mounts as well: the
    // released daemon publishes every mount of its root. It takes none of
    // them from the publication. It remembers no home zone, and it follows
    // the founder's as a learner, like the member before it.
    let mut third = Node::joiner(tmp.path(), "third", &founder, &token);
    let seeds = third
        .role
        .iter_mut()
        .find(|(name, _)| *name == "NEXUS_PEERS")
        .expect("the seeds of a joiner");
    seeds.1 = format!("{},{}", founder.address, second.address);
    let mut t = third.serve().await;
    t.wait_for_log(&follows(founder.id()), BUDGET)
        .await
        .expect("the node follows the founder's home zone");
    let learners = [second.id(), third.id()];
    await_members(&founder, &founder.home(), founder.id(), &learners).await;
    remembers_no_home_zone(&third);
}

/// A root that holds mounts the released daemon made takes no other mount
/// once its operator has allowed the storage upgrade, until the operator has
/// enrolled them. The node serves meanwhile, and its home zone is founded
/// once: what tells a founded zone from a lost one is recorded beside the
/// node id, since no mount records it here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_root_that_takes_no_mount_yet_is_served_and_its_home_zone_is_founded_once() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (mut founder, _token) = new_founder(tmp.path(), &released, DATA_DIR);
    drop(founder.start_binary(&released).await);
    founder
        .role
        .push((common::STORAGE_UPGRADE, "true".to_owned()));

    // The node is ready on this build and reports why its home path is not
    // its home zone. The zone is founded, with the node its only member. A
    // restart finds that zone and founds none. The path stays the root's
    // meanwhile, as `stat` tells whoever asks.
    let home = founder.home();
    let path = format!("{}/notes.txt", contracts::home_path(founder.id()));
    let mut terms = Vec::new();
    for _boot in 0..2 {
        let f = founder.start().await;
        assert!(
            f.logged_between(OWN_UNSETTLED, READY)
                .is_some_and(|after| after >= 0.0)
                && f.log_contains(ROOT_AWAITS_ENROLLMENT),
            "the node reports its home zone before it is ready"
        );
        await_members(&founder, &home, founder.id(), &[]).await;
        let replica = founder.replica(&home).await;
        terms.push(replica.expect("the home zone answers").term);
        write_when_led(&founder, &path, b"in the root").await;
        assert_eq!(
            founder.vfs().await.stat_zone(&path, "").await.as_deref(),
            Some(contracts::ROOT_ZONE_ID),
            "the zone of {path} while the root does not mount the home zone"
        );
    }

    // The second boot opened the history the first founded, and its only
    // voter began another term of it. A zone founded again would begin at
    // the first term.
    assert!(terms[1] > terms[0], "the terms of {home}: {terms:?}");

    // The store is lost while no mount names the zone. The node still knows
    // it founded one, and founds no other under the id.
    let store = Path::new(&founder.data).join(&home);
    std::fs::remove_dir_all(&store).expect("remove the store of the home zone");
    let f = founder.start().await;
    assert!(
        f.logged_between(OWN_UNSETTLED, READY)
            .is_some_and(|after| after >= 0.0)
            && f.log_contains(STORE_LOST),
        "the node reports the lost store before it is ready"
    );
    assert!(
        !store.exists(),
        "no home zone is founded again under the id"
    );
}

/// The released daemon remembers every zone it opens, the home zones this
/// build left in its data directory among them. A node that went back to it
/// and then lost its data directory still returns on this build as another
/// node: a remembered home zone selects no join, least of all the zone of the
/// lost id, which nobody leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_node_that_went_back_and_lost_its_data_directory_returns_as_another_node() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    remembers_no_home_zone(&second);

    // The node goes back and writes its home zone there, so the released
    // daemon has opened that zone, and remembers it.
    drop(s);
    let s = second.start_binary(&released).await;
    let lost = second.id();
    let kept = format!("{}/kept.txt", contracts::home_path(lost));
    write_when_led(&second, &kept, b"kept").await;
    await_replicated(&mut founder.vfs().await, &kept, "", BUDGET).await;
    drop(s);
    let remembered = nexus_raft::identity::load(Path::new(&second.identity))
        .expect("the node's identity file")
        .zones;
    assert!(
        remembered
            .iter()
            .any(|zone| zone.zone_id == contracts::home_zone_id(lost)),
        "the released daemon remembers the home zone it opened: {remembered:?}"
    );

    // The data directory is gone and the identity directory is kept. The
    // node moves to this build and is ready as another node, which the
    // founder follows.
    std::fs::remove_dir_all(&second.data).expect("remove the data directory");
    let mut s = second.serve().await;
    let returned = second.id();
    assert_ne!(
        returned, lost,
        "a node id is minted with the data directory"
    );
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    await_members(&founder, &second.home(), returned, &[founder.id()]).await;
}

/// A home zone has one voter, and this build grants no other. The released
/// daemon grants a vote to a member that asks, so a home zone whose owner
/// went back to it can come forward with two voters, and its owner's writes
/// then wait for the other one. The owner reports that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn a_vote_the_released_daemon_granted_in_a_home_zone_is_reported_by_its_owner() {
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    let home = second.home();

    // The owner goes back, and a member asks it for a vote in its home zone
    // until the zone has both as voters.
    drop(s);
    let s = second.start_binary(&released).await;
    let mut both = vec![founder.id(), second.id()];
    both.sort_unstable();
    let deadline = Instant::now() + BUDGET;
    loop {
        let asked = call_join_zone_rpc(
            &format!("https://{}", second.address),
            &home,
            founder.id(),
            &founder.advertised,
            false,
            Some(founder.tls()),
            5,
        )
        .await;
        let seen = second.members(&home).await;
        if seen == Some((both.clone(), Vec::new())) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the released daemon grants the vote: asked {asked:?}, members {seen:?}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // The owner moves to this build again. It serves, and reports the voter
    // its home zone has beside it before it is ready.
    drop(s);
    let s = second.start().await;
    assert!(
        s.logged_between(OWN_UNSETTLED, READY)
            .is_some_and(|after| after >= 0.0)
            && s.log_contains(ANOTHER_VOTER),
        "the owner reports the second voter of {home} before it is ready"
    );
}

/// The end the topology is for: two running nodes that cannot reach each
/// other. Each still writes the zone it owns, and holds what the other had
/// replicated; when the link returns, each receives the other's log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_cut_off_from_each_other_write_their_home_zones_and_exchange_them_when_rejoined() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, token) = new_founder(tmp.path(), common::bin(), DATA_DIR);
    let to_founder = ThrottledLink::start(&founder.address, 0).await;
    let founder = founder.behind(&to_founder);
    let mut f = founder.serve().await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let to_second = ThrottledLink::start(&second.address, 0).await;
    let second = second.behind(&to_second);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;

    // Each node keeps a stream in its home zone, and holds the other's.
    let logs = [&founder, &second].map(|node| format!("{}/log", contracts::home_path(node.id())));
    let mut clients = [founder.vfs().await, second.vfs().await];
    for (client, log) in clients.iter_mut().zip(&logs) {
        when_led("create the stream", async || {
            client.create_stream(log, "").await
        })
        .await;
        when_led("append to the stream", async || {
            client.stream_write(log, b"connected", "").await
        })
        .await;
    }
    await_frames(&mut clients[0], &logs[1], &[b"connected"]).await;
    await_frames(&mut clients[1], &logs[0], &[b"connected"]).await;
    assert!(
        to_founder.connections() > 0 && to_second.connections() > 0,
        "the two nodes reach each other through the links"
    );

    // The link goes down in both directions. Each node leads its own zone
    // alone, so its append is answered at once.
    to_founder.set_down(true);
    to_second.set_down(true);
    for (client, log) in clients.iter_mut().zip(&logs) {
        tokio::time::timeout(CUT_OFF_ANSWER, client.stream_write(log, b"cut off", ""))
            .await
            .expect("a node cut off from the others answers an append to its home zone")
            .expect("the append to the node's own home zone");
        await_frames(client, log, &[b"connected", b"cut off"]).await;
    }
    // Neither append crosses the cut, and each node still answers for the
    // other's zone with what its replica held.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (reader, other) in [(0, 1), (1, 0)] {
        assert_eq!(
            frames(&mut clients[reader], &logs[other]).await,
            Ok(vec![b"connected".to_vec()]),
            "the replica of the other node's home zone while the link is down"
        );
    }

    // The link returns. Each owner's log reaches the other by the ordinary
    // append flow: every zone had one writer throughout, so nothing is merged.
    to_founder.set_down(false);
    to_second.set_down(false);
    for (reader, other) in [(0, 1), (1, 0)] {
        await_frames(
            &mut clients[reader],
            &logs[other],
            &[b"connected", b"cut off"],
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_writes_its_part_of_a_home_zone_only_at_the_node_its_name_is_bound_to() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s)]).await;
    let log = |node: &Node, generation| a2a::sent_log_path(node.id(), "bob", generation, "alice");
    let own = log(&second, 1);

    // Bob is issued at the second node. It starts its log there without
    // creating any directory, and a listing finds it at both nodes.
    let [mut bob, mut bob_elsewhere] = agent_at(&second, "bob", [&second, &founder]).await;
    when_led("bob creates its log", async || {
        bob.create_stream(&own, "").await
    })
    .await;
    bob.stream_write(&own, br#"{"to":"alice","body":"one"}"#, "")
        .await
        .expect("bob writes its log");
    let first: &[u8] = br#"{"body":"one","from":"bob","to":"alice"}"#;
    let mut reader = founder.vfs().await;
    await_frames(&mut reader, &own, &[first]).await;
    let sent = own.strip_suffix("/alice/transcript").unwrap();
    for client in [&mut reader, &mut bob] {
        let listed = client.readdir_names(sent, "").await.expect("list");
        assert!(
            listed.iter().any(|name| name.ends_with("alice")),
            "{sent}: {listed:?}"
        );
    }
    // `a2a::received_logs` walks down to it, and each level lists the next.
    let home = second.id().to_string();
    let agents = format!("{}/agents", contracts::home_path(second.id()));
    let of_bob = format!("{agents}/bob");
    for client in [&mut reader, &mut bob] {
        for (directory, child) in [
            (contracts::HOME_BASE, home.as_str()),
            (&agents, "bob"),
            (&of_bob, "generation-1"),
        ] {
            let listed = client.readdir_names(directory, "").await.expect("list");
            let found = listed
                .iter()
                .any(|name| name.rsplit('/').next() == Some(child));
            assert!(found, "{directory} lists {child}: {listed:?}");
        }
    }

    // Nobody else writes, creates or deletes there, and bob does so nowhere
    // else: not through another node, not in another agent's directory, not
    // in a generation its name has not reached.
    let [mut alice] = agent_at(&second, "alice", [&second]).await;
    refused(&mut alice, &own, "only the agent bob writes here").await;
    for path in [own.as_str(), &contracts::home_path(second.id())] {
        let error = alice
            .delete(path, true, "")
            .await
            .expect_err("alice deletes nothing of bob's");
        assert!(error.contains("write"), "{path}: {error}");
    }
    refused(&mut bob_elsewhere, &own, "takes writes to its home zone").await;
    let unmoved = log(&founder, 1);
    not_created(&mut bob_elsewhere, &unmoved, "writes through node").await;
    let ahead = log(&second, 2);
    not_created(&mut bob, &ahead, "/agents/bob/generation-1").await;
    let stray = format!("{}/agents/stray", contracts::home_path(second.id()));
    not_created(&mut bob, &stray, "only in its own directory").await;
    // The rest of a home zone is not the agents' and stays as it was.
    let notes = format!("{}/notes", contracts::home_path(second.id()));
    alice
        .create_stream(&notes, "")
        .await
        .expect("a stream beside the agents");

    // Alice reads what bob sent, at either node. The second node can store a
    // log of bob's under another generation, and nobody reads it as bob's.
    let [mut alice_there] = agent_at(&second, "alice", [&founder]).await;
    for client in [&mut alice, &mut alice_there] {
        await_frames(client, &own, &[first]).await;
    }
    let forged = log(&second, 2);
    let mut operator = second.vfs().await;
    when_led("store a log ahead of its binding", async || {
        operator.create_stream(&forged, "").await
    })
    .await;
    not_read(&mut alice, &forged, "not heard yet").await;

    // The name moves to the founder. The second node takes no more of its
    // writes once it has heard, and what it took stays readable.
    auth(&founder, &["bind-agent", "--subject-id", "bob"]);
    let moved = log(&founder, 2);
    let [mut bob_moved, mut bob_left] = agent_at(&founder, "bob", [&founder, &second]).await;
    when_led("bob creates its log at the founder", async || {
        bob_moved.create_stream(&moved, "").await
    })
    .await;
    bob_moved
        .stream_write(&moved, br#"{"to":"alice","body":"two"}"#, "")
        .await
        .expect("bob writes its log at the founder");
    let deadline = Instant::now() + BUDGET;
    while bob_left.stream_write(&own, b"late", "").await.is_ok() {
        assert!(
            Instant::now() < deadline,
            "the second node hears of the move"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    refused(&mut bob_left, &own, "/agents/bob/generation-2").await;
    let kept = frames(&mut reader, &own).await.expect("the log bob left");
    assert_eq!(kept.first().map(Vec::as_slice), Some(first));
    let second_log: &[u8] = br#"{"body":"two","from":"bob","to":"alice"}"#;
    await_frames(&mut alice, &moved, &[second_log]).await;
    let kept = frames(&mut alice, &own).await.expect("the log bob left");
    assert_eq!(kept.first().map(Vec::as_slice), Some(first));
    not_read(&mut alice, &forged, "was bound to node").await;

    // It moves back and starts anew, not in the directory it left.
    auth(&second, &["bind-agent", "--subject-id", "bob"]);
    let [mut bob_back] = agent_at(&second, "bob", [&second]).await;
    when_led("bob creates its third log", async || {
        bob_back.create_stream(&log(&second, 3), "").await
    })
    .await;
    refused(&mut bob_back, &own, "/agents/bob/generation-3").await;
}

/// Whether `caller`, on a connection of its own, gets an answer from `asked`.
async fn is_answered(caller: &Node, asked: &Node) -> bool {
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(caller.tls())),
        ..Default::default()
    };
    match RaftApiClient::connect(&format!("https://{}", asked.address), config).await {
        Ok(client) => client
            .with_zone_id(contracts::CONTROL_ZONE_ID.into())
            .get_cluster_info()
            .await
            .is_ok(),
        Err(_) => false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_node_is_shut_out_by_every_member_and_hears_nothing_more() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (founder, mut f, token) = found(tmp.path()).await;
    let second = Node::joiner(tmp.path(), "second", &founder, &token);
    let mut s = second.serve().await;
    let stolen = Node::joiner(tmp.path(), "stolen", &founder, &token);
    let mut t = stolen.serve().await;
    all_follow_each_other(&mut [(&founder, &mut f), (&second, &mut s), (&stolen, &mut t)]).await;

    // The machine holds open connections to both members, as an administrator.
    let log = format!("{}/log", contracts::home_path(second.id()));
    let mut owner = second.vfs().await;
    when_led("create the stream", async || {
        owner.create_stream(&log, "").await
    })
    .await;
    let before: &[u8] = b"before the removal";
    when_led("append", async || {
        owner.stream_write(&log, before, "").await
    })
    .await;
    await_frames(&mut stolen.vfs().await, &log, &[before]).await;
    // An agent there has sent something to one at a member.
    let sent = a2a::sent_log_path(stolen.id(), "carol", 1, "alice");
    let [mut carol] = agent_at(&stolen, "carol", [&stolen]).await;
    when_led("carol creates its log", async || {
        carol.create_stream(&sent, "").await
    })
    .await;
    carol
        .stream_write(&sent, br#"{"to":"alice","body":"unread"}"#, "")
        .await
        .expect("carol writes its log");
    let [mut alice] = agent_at(&second, "alice", [&second]).await;
    let unread: &[u8] = br#"{"body":"unread","from":"carol","to":"alice"}"#;
    await_frames(&mut alice, &sent, &[unread]).await;
    let tls = stolen.tls();
    let mut held = Vec::new();
    for member in [&founder, &second] {
        assert!(is_answered(&stolen, member).await);
        let (ca, cert, key) = (&tls.ca_pem, &tls.cert_pem, &tls.key_pem);
        let mut client = Vfs::connect_mtls(member.port, ca, cert, key, BUDGET).await;
        assert!(client.stat_found(&log, "").await, "a member is served");
        held.push((member, client));
    }

    // No node takes itself out, and a learner can take out another.
    let remove = |at: &Node, target: u64| {
        let id = target.to_string();
        let args = [at.storage, &at.data, "remove-node", "--node-id", &id];
        cli_with_binary(common::bin(), &at.env(), &args)
    };
    let (ok, _, error) = remove(&second, second.id());
    assert!(!ok && error.contains("does not remove itself"), "{error}");
    let (ok, out, error) = remove(&second, stolen.id());
    assert!(ok && out.contains("is removed"), "{out}{error}");
    assert!(!error.contains("no member"), "{error}");

    // Both members refuse it, on the connections it holds and on new ones.
    let deadline = Instant::now() + BUDGET;
    for (member, client) in &mut held {
        while client.stat_found(&log, "").await || is_answered(&stolen, member).await {
            assert!(
                Instant::now() < deadline,
                "the node at {} still serves the removed one",
                member.address
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let answer = client.stat(&log, "").await.expect("the connection holds");
        let refusal = String::from_utf8_lossy(&answer.error_payload);
        assert!(answer.is_error && refusal.contains("removed"), "{refusal}");
    }

    // What it sent is delivered no more; an operator still finds it.
    not_read(&mut alice, &sent, "was removed from the cluster").await;
    await_frames(&mut owner, &sent, &[unread]).await;

    // It leaves the zones they lead, and what is written next does not reach it.
    await_members(&second, &second.home(), second.id(), &[founder.id()]).await;
    await_members(&founder, &founder.home(), founder.id(), &[second.id()]).await;
    let control = contracts::CONTROL_ZONE_ID;
    await_members(&founder, control, founder.id(), &[second.id()]).await;
    let after: &[u8] = b"after the removal";
    owner
        .stream_write(&log, after, "")
        .await
        .expect("the members go on");
    await_frames(&mut founder.vfs().await, &log, &[before, after]).await;
    await_frames(&mut stolen.vfs().await, &log, &[before]).await;

    // A member that restarts has not forgotten.
    drop(f);
    let _f = founder.serve().await;
    assert!(is_answered(&second, &founder).await);
    assert!(!is_answered(&stolen, &founder).await);
}
