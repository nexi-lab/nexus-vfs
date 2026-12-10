//! Replace a lost, lease-prepared learner through the live quorum before zone activation.
mod common;

use common::{await_replicated, bin, cli, free_port, Daemon, Vfs, LOG_FILTER};
use nexus_raft::raft::RaftStorage;
use nexus_raft::transport::{call_remove_voter_rpc, ClientConfig, RaftApiClient};
use std::{path::Path, time::Duration};

const ZONE: &str = "sharedzone";
const SEAT: &str = "/agents/worker/receiver";
const BUDGET: Duration = Duration::from_secs(60);

struct Member {
    data: String,
    identity: String,
    port: u16,
    address: String,
}

impl Member {
    fn new(root: &Path, name: &str) -> Self {
        let port = free_port();
        let home = root.join(name);
        Self {
            data: home.join("data").to_str().unwrap().into(),
            identity: home.join("identity").to_str().unwrap().into(),
            port,
            address: format!("127.0.0.1:{port}"),
        }
    }

    fn env(&self) -> Vec<(&str, &str)> {
        vec![
            ("NEXUS_DATA_DIR", &self.data),
            ("NEXUS_IDENTITY_DIR", &self.identity),
            ("NEXUS_ADVERTISE_ADDR", &self.address),
            ("NEXUS_NO_TLS", "true"),
            ("NEXUS_INSECURE_NO_AUTH", "true"),
            ("NEXUS_SC_SNAPSHOT_THRESHOLD", "4"),
            ("RUST_LOG", LOG_FILTER),
        ]
    }

    fn disk(&self) -> RaftStorage {
        RaftStorage::open(Path::new(&self.data).join(ZONE).join("raft")).unwrap()
    }

    async fn join(&self, leader: &Member, binary: &str) -> (Daemon, Vfs) {
        let env = self.env();
        let (ok, _, err) = cli(
            &env,
            &["join", &leader.address, ZONE, "/shared", "--as", "learner"],
        );
        assert!(ok, "join: {err}");
        let mut daemon = Daemon::spawn_binary(binary, &["--bind-addr", &self.address], &env);
        daemon.wait_ready(BUDGET).await.unwrap();
        (daemon, Vfs::dial_ready(self.port, BUDGET).await)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacement_learner_serves_commits_since_the_only_prepared_disk_went_offline() {
    let temp = tempfile::tempdir().unwrap();
    let founder = Member::new(temp.path(), "founder");
    let original = Member::new(temp.path(), "original");
    let replacement = Member::new(temp.path(), "replacement");
    let mut env = founder.env();
    env.extend([
        ("NEXUS_CLUSTER_INIT", ZONE),
        ("NEXUS_CLUSTER_INIT_MOUNTS", "/agents=sharedzone"),
    ]);
    let mut leader = Daemon::spawn(&["--bind-addr", &founder.address], &env);
    leader.wait_ready(BUDGET).await.unwrap();
    let mut primary = Vfs::dial_ready(founder.port, BUDGET).await;
    let (first, mut first_client) = original.join(&founder, bin()).await;
    let holder = primary.try_lock(SEAT, "", 300_000).await.unwrap().unwrap();
    assert_eq!(
        first_client
            .try_lock(SEAT, &holder, 300_000)
            .await
            .unwrap()
            .as_ref(),
        Some(&holder)
    );
    let endpoint = format!("http://{}", founder.address);
    let mut api = RaftApiClient::connect(&endpoint, ClientConfig::default())
        .await
        .unwrap()
        .with_zone_id(ZONE.into());
    let info = api.get_cluster_info().await.unwrap();
    let config = info.config.unwrap();
    assert_eq!(config.learners.len(), 1);
    assert_eq!(config.voters.len(), 1);
    assert_eq!(config.voters[0].id, info.node_id);
    let lost = config.learners[0].id;
    drop((first_client, first));
    original.disk().prepare_advisory_lease_reader().unwrap();

    let removed = call_remove_voter_rpc(&endpoint, ZONE, lost, None, 10)
        .await
        .unwrap();
    assert!(removed.success, "remove learner: {:?}", removed.error);
    assert!(api
        .get_cluster_info()
        .await
        .unwrap()
        .config
        .unwrap()
        .learners
        .is_empty());
    assert_eq!(
        primary
            .try_lock(SEAT, &holder, 300_000)
            .await
            .unwrap()
            .as_ref(),
        Some(&holder)
    );
    for index in 0..12 {
        primary
            .write_file(&format!("/agents/after-{index}"), b"committed", "")
            .await
            .unwrap();
    }

    let binary =
        std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap_or_else(|_| bin().to_owned());
    let (next, mut next_client) = replacement.join(&founder, &binary).await;
    await_replicated(&mut next_client, "/agents/after-11", "", BUDGET).await;
    assert_eq!(
        next_client.read_file("/agents/after-11", "").await.unwrap(),
        b"committed"
    );
    let config = api.get_cluster_info().await.unwrap().config.unwrap();
    assert_eq!(config.voters.len(), 1);
    assert_eq!(config.voters[0].id, info.node_id);
    assert_eq!(config.learners.len(), 1);
    assert_ne!(config.learners[0].id, lost);
    assert_eq!(next_client.try_lock(SEAT, "", 300_000).await.unwrap(), None);
    assert!(next_client.unlock(SEAT, &holder).await.unwrap());
    let successor = primary.try_lock(SEAT, "", 300_000).await.unwrap().unwrap();
    assert_ne!(successor, holder);
    drop((next_client, next));
    let disk = replacement.disk();
    assert!(
        disk.first_index_impl().unwrap() > 1,
        "replacement retains a compacted Raft history"
    );
    assert!(!disk.advisory_lease_reader_required().unwrap());
    assert!(original.disk().advisory_lease_reader_required().unwrap());
}
