//! Black-box E2E (#843): a node stopped while it creates a zone starts again.
//!
//! A creation completes a zone's history in `<zone>/.raft-staged` and installs
//! that directory as `<zone>/raft`. A node stopped before the installation
//! leaves the zone's directory without a history: empty, or holding the staged
//! one. The next start founds the zone in that directory: a first start or a
//! later one, forced or not. The zone it founds is a filesystem, and the start
//! after it serves what was written there.

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{free_port_pair, Daemon, Vfs, ZoneRuntime, LOG_FILTER};
use kernel::kernel::vfs_proto::zone_status_response::Presence;

const BOOKS: &str = "books";
const FILMS: &str = "films";
const BUDGET: Duration = Duration::from_secs(240);

/// One node's directories and address.
struct Node {
    _home: tempfile::TempDir,
    data: PathBuf,
    identity: PathBuf,
    port: u16,
}

impl Node {
    fn new() -> Self {
        let home = tempfile::tempdir().expect("tempdir");
        Self {
            data: home.path().join("data"),
            identity: home.path().join("identity"),
            port: free_port_pair(),
            _home: home,
        }
    }

    /// Leave `zone`'s directory as a creation stopped before its installation
    /// does: empty, or holding the staged history.
    fn leave_stopped_creation(&self, zone: &str, staged: bool) {
        let directory = self.data.join(zone);
        std::fs::create_dir_all(&directory).expect("zone directory");
        if staged {
            let staging = directory.join(".raft-staged");
            std::fs::create_dir(&staging).expect("staging directory");
            std::fs::write(staging.join("raft.redb"), b"stopped").expect("staged history");
        }
    }

    /// Start the node as the founder of `zones` and wait until it serves.
    async fn start(&self, zones: &str, arguments: &[&str]) -> Daemon {
        let address = format!("127.0.0.1:{}", self.port);
        let env = [
            ("NEXUS_DATA_DIR", self.data.to_str().expect("data path")),
            (
                "NEXUS_IDENTITY_DIR",
                self.identity.to_str().expect("identity path"),
            ),
            ("NEXUS_ADVERTISE_ADDR", address.as_str()),
            ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
            ("NEXUS_CLUSTER_INIT", zones),
            ("RUST_LOG", LOG_FILTER),
        ];
        let mut command = vec!["--bind-addr", address.as_str()];
        command.extend_from_slice(arguments);
        let mut node = Daemon::spawn(&command, &env);
        node.wait_for_log("VFS data plane ready", BUDGET)
            .await
            .expect("the node starts");
        node
    }

    fn assert_founded(&self, zones: &[&str]) {
        for zone in zones {
            let directory = self.data.join(zone);
            assert!(
                directory.join("raft").join("raft.redb").is_file(),
                "{zone} has no history"
            );
            assert!(
                !directory.join(".raft-staged").exists(),
                "{zone} keeps a staged history"
            );
        }
    }

    /// The node's own credential, as its clients present it.
    fn credential(&self) -> [Vec<u8>; 3] {
        let tls = self.data.join("tls");
        ["ca.pem", "node.pem", "node-key.pem"]
            .map(|name| std::fs::read(tls.join(name)).expect("node credential"))
    }

    /// Mount each of `zones` in the node's root and write a file through the
    /// mount, which the zone's group has to commit.
    async fn write_through(&self, zones: &[&str]) {
        let [ca, certificate, key] = self.credential();
        let mut runtime = ZoneRuntime::dial_tls(self.port, &ca, &certificate, &key, BUDGET).await;
        let mut files = Vfs::connect_mtls(self.port, &ca, &certificate, &key, BUDGET).await;
        for zone in zones {
            let mounted = runtime
                .zone_mount(
                    contracts::ROOT_ZONE_ID,
                    &format!("/{zone}"),
                    zone,
                    &format!("op-mount-{zone}"),
                    "",
                )
                .await
                .expect("the founded zone is mounted");
            assert_eq!(mounted.outcome, "MOUNTED", "{zone}");
            files
                .write_file(&written_in(zone), zone.as_bytes(), "")
                .await
                .expect("a write through the founded zone");
        }
        self.assert_serves(zones).await;
    }

    /// Each of `zones` answers with the file written through it, from a group
    /// that is resident. A start indexes the zones it holds and opens one at
    /// its first use, so the read comes first.
    async fn assert_serves(&self, zones: &[&str]) {
        let [ca, certificate, key] = self.credential();
        let mut runtime = ZoneRuntime::dial_tls(self.port, &ca, &certificate, &key, BUDGET).await;
        let mut files = Vfs::connect_mtls(self.port, &ca, &certificate, &key, BUDGET).await;
        for zone in zones {
            let read = files.read_file(&written_in(zone), "").await;
            assert_eq!(read.as_deref(), Ok(zone.as_bytes()), "{zone}");
            let status = runtime.zone_status(zone, "").await.expect("zone status");
            assert_eq!(status.presence, i32::from(Presence::Resident), "{zone}");
        }
    }

    /// A node stopped during its first start: the local root, a declared zone
    /// and the control zone are each as a stopped creation leaves them.
    fn stopped_at_its_first_start() -> Self {
        let node = Self::new();
        node.leave_stopped_creation(contracts::ROOT_ZONE_ID, false);
        node.leave_stopped_creation(BOOKS, true);
        node.leave_stopped_creation(contracts::CONTROL_ZONE_ID, true);
        node
    }
}

const FIRST_ZONES: [&str; 3] = [contracts::ROOT_ZONE_ID, BOOKS, contracts::CONTROL_ZONE_ID];

/// The file a test writes through `zone`'s mount in the node's root.
fn written_in(zone: &str) -> String {
    format!("/{zone}/written")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_stopped_while_creating_its_zones_founds_them_at_the_next_start() {
    let node = Node::stopped_at_its_first_start();
    let first = node.start(BOOKS, &[]).await;
    node.assert_founded(&FIRST_ZONES);
    node.write_through(&[BOOKS]).await;
    first.stop().await;

    // The node has its identity, its credentials and its first zones. It was
    // then started as the founder of one more zone and stopped while creating it.
    node.leave_stopped_creation(FILMS, true);
    let later = node.start(&format!("{BOOKS},{FILMS}"), &[]).await;
    node.assert_founded(&[FILMS]);
    node.assert_serves(&[BOOKS]).await;
    node.write_through(&[FILMS]).await;
    later.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_start_founds_a_stopped_creation_and_the_next_start_resumes_it() {
    let node = Node::stopped_at_its_first_start();
    let forced = node.start(BOOKS, &["--force"]).await;
    assert!(forced.log_contains("--force: re-founding registry-deleted zones is ENABLED"));
    node.assert_founded(&FIRST_ZONES);
    node.write_through(&[BOOKS]).await;
    forced.stop().await;

    let resumed = node.start(BOOKS, &[]).await;
    node.assert_founded(&FIRST_ZONES);
    node.assert_serves(&[BOOKS]).await;
    resumed.stop().await;
}
