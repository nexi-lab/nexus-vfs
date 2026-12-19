//! A disposable full daemon that joins a test zone over authenticated Node transport.

#![allow(dead_code)] // Each integration target uses a subset of the shared member fixture.

use crate::common::{
    free_port, suite_upgrades_storage, write_tls_bundle, Daemon, LOG_FILTER, STORAGE_UPGRADE,
};
use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{join_zone_round, ClientConfig, JoinRound, RaftClient, TlsConfig};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub struct Member {
    pub id: u64,
    pub data: PathBuf,
    pub identity: PathBuf,
    address: String,
    pub env: Vec<(&'static str, String)>,
    pub tls: TlsConfig,
}

// These tests pre-provision the Node certificates instead of running enrollment.
// Give both isolated members the authentication posture a joiner inherits at enrollment.
pub fn provision_agent_auth<const N: usize>(members: [&Member; N]) {
    let secret = uuid::Uuid::new_v4().to_string();
    for member in members {
        lib::transport_primitives::write_secret(
            &nexus_raft::node_storage::host_directory(&member.data)
                .unwrap()
                .join("tls/api-key-secret"),
            secret.as_bytes(),
        )
        .unwrap();
    }
}

impl Member {
    /// Let this member take its stores out of the format the previous release
    /// reads, in a suite that does not allow it for every process.
    pub fn allow_storage_upgrade(&mut self) {
        if !self.upgrades_storage() {
            self.env.push((STORAGE_UPGRADE, "true".into()));
        }
    }

    fn upgrades_storage(&self) -> bool {
        suite_upgrades_storage()
            || self
                .env
                .iter()
                .any(|(key, value)| *key == STORAGE_UPGRADE && value == "true")
    }

    pub fn new(root: &Path, id: u64, ca: &[u8], ca_key: &[u8]) -> Self {
        Self::with_data(root, root.join(format!("member-{id}")), id, ca, ca_key)
    }

    pub fn with_data(root: &Path, data: PathBuf, id: u64, ca: &[u8], ca_key: &[u8]) -> Self {
        let host = nexus_raft::node_storage::host_directory(&data).unwrap();
        write_tls_bundle(&host, id, ca, ca_key, "");
        let tls = host.join("tls");
        Self {
            id,
            data,
            identity: root.join(format!("identity-{id}")),
            env: Vec::new(),
            address: format!("127.0.0.1:{}", free_port()),
            tls: TlsConfig {
                cert_pem: std::fs::read(tls.join("node.pem")).unwrap(),
                key_pem: std::fs::read(tls.join("node-key.pem")).unwrap(),
                ca_pem: ca.to_vec(),
            },
        }
    }

    pub fn endpoint(&self) -> String {
        format!("https://{}", self.address)
    }

    pub fn port(&self) -> u16 {
        self.address.parse::<std::net::SocketAddr>().unwrap().port()
    }

    /// Dial another member as this member's Node.
    pub fn client_config(&self) -> ClientConfig {
        ClientConfig {
            tls: SharedTlsConfig::new(Some(self.tls.clone())),
            ..Default::default()
        }
    }

    /// Ask `leader` to hand its term in `zone` to this member.
    pub async fn ask_for_lead(&self, zone: &str, leader: &Self) {
        use protobuf::Message as _;
        use raft_proto::eraftpb::{Message, MessageType};

        let mut transfer = Message::default();
        transfer.set_msg_type(MessageType::MsgTransferLeader);
        transfer.from = self.id;
        transfer.to = leader.id;
        RaftClient::connect(&leader.endpoint(), self.client_config())
            .await
            .unwrap()
            .step_storage_v1(
                transfer.write_to_bytes().unwrap(),
                zone.into(),
                self.endpoint(),
            )
            .await
            .unwrap();
    }

    pub async fn files(&self, budget: Duration) -> crate::common::Vfs {
        crate::common::Vfs::connect_mtls(
            self.port(),
            &self.tls.ca_pem,
            &self.tls.cert_pem,
            &self.tls.key_pem,
            budget,
        )
        .await
    }

    pub async fn operator(&self, budget: Duration) -> crate::common::ZoneRuntime {
        crate::common::ZoneRuntime::dial_tls(
            self.port(),
            &self.tls.ca_pem,
            &self.tls.cert_pem,
            &self.tls.key_pem,
            budget,
        )
        .await
    }

    pub fn confirm_publication(
        &self,
        binary: &str,
        zone: &str,
        expected: uuid::Uuid,
    ) -> std::process::Output {
        self.inspect_zone(binary, "file-publication", zone, Some(expected))
    }

    pub fn inspect_zone(
        &self,
        binary: &str,
        command: &str,
        zone: &str,
        expected: Option<uuid::Uuid>,
    ) -> std::process::Output {
        let mut cmd = std::process::Command::new(binary);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("NEXUS_") {
                cmd.env_remove(key);
            }
        }
        cmd.arg("--data-dir")
            .arg(&self.data)
            .arg("--identity-dir")
            .arg(&self.identity)
            .args(["--bind-addr", &self.address]);
        if self.upgrades_storage() {
            cmd.arg("--allow-storage-upgrade");
        }
        cmd.args([command, zone]);
        if let Some(id) = expected {
            cmd.args(["--expect", &id.to_string()]);
        }
        cmd.output().unwrap()
    }

    /// Open this member's Raft service with its original disk, Node identity and listener.
    pub fn open_manager(&self) -> std::sync::Arc<nexus_raft::ZoneManager> {
        let tls = nexus_raft::node_storage::host_directory(&self.data)
            .unwrap()
            .join("tls");
        nexus_raft::ZoneManager::with_node_id_opts(
            "test-member",
            self.id,
            self.data.to_str().unwrap(),
            vec![],
            &self.address,
            Some(nexus_raft::TlsFiles {
                cert_path: tls.join("node.pem"),
                key_path: tls.join("node-key.pem"),
                ca_path: tls.join("ca.pem"),
                ca_key_path: None,
                join_token_hash: None,
            }),
            Some(self.endpoint()),
            None,
            nexus_raft::ZoneLoadPolicy::OnDemand,
            self.upgrades_storage(),
        )
        .unwrap()
    }

    pub async fn start(&self, binary: &str, zone: &str, budget: Duration) -> Daemon {
        self.boot(binary, ("NEXUS_CLUSTER_INIT", zone), budget)
            .await
    }

    pub async fn discover(&self, binary: &str, founder: &Self, budget: Duration) -> Daemon {
        self.boot(binary, ("NEXUS_PEERS", &founder.address), budget)
            .await
    }

    pub fn mint_agent(&self, name: &str) -> lib::transport_primitives::LoadedCredential {
        crate::common::agent_credential(&crate::common::mint_agent_cert(
            &[
                ("NEXUS_DATA_DIR", self.data.to_str().unwrap()),
                ("NEXUS_IDENTITY_DIR", self.identity.to_str().unwrap()),
            ],
            name,
        ))
    }

    pub async fn connect_agent(
        &self,
        agent: &lib::transport_primitives::LoadedCredential,
        budget: Duration,
    ) -> crate::common::Vfs {
        crate::common::Vfs::connect_as_agent(self.port(), agent, budget).await
    }

    async fn boot(&self, binary: &str, topology: (&str, &str), budget: Duration) -> Daemon {
        let mut daemon = self.spawn(binary, topology);
        daemon
            .wait_for_log("VFS data plane ready", budget)
            .await
            .unwrap();
        daemon
    }

    /// Start a joiner before its namespace is ready, so a test can interrupt boot.
    pub fn spawn_discovering(&self, binary: &str, seeds: &[&Self]) -> Daemon {
        let peers = seeds
            .iter()
            .map(|member| member.address.as_str())
            .collect::<Vec<_>>()
            .join(",");
        self.spawn(binary, ("NEXUS_PEERS", &peers))
    }

    pub fn spawn(&self, binary: &str, topology: (&str, &str)) -> Daemon {
        let host = nexus_raft::node_storage::host_directory(&self.data).unwrap();
        let flag = if host == self.data {
            "--data-dir"
        } else {
            "--node-home"
        };
        let mut env = vec![
            ("NEXUS_IDENTITY_DIR", self.identity.to_str().unwrap()),
            ("NEXUS_ADVERTISE_ADDR", &self.address),
            topology,
            ("RUST_LOG", LOG_FILTER),
        ];
        env.extend(self.env.iter().map(|(key, value)| (*key, value.as_str())));
        Daemon::spawn_binary(
            binary,
            &[
                flag,
                self.data.to_str().unwrap(),
                "--bind-addr",
                &self.address,
            ],
            &env,
        )
    }

    pub async fn join(&self, seed: &str, zone: &str, learner: bool, budget: Duration) {
        let credentials = SharedTlsConfig::new(Some(self.tls.clone()));
        tokio::time::timeout(budget, async {
            loop {
                match join_zone_round(
                    [seed.to_owned()],
                    zone,
                    self.id,
                    &self.address,
                    learner,
                    &credentials,
                    8,
                )
                .await
                {
                    JoinRound::Admitted { .. } => return,
                    JoinRound::Refused {
                        catching_up: Some(_),
                        ..
                    } if !learner => {}
                    JoinRound::Refused { last_error, .. } => panic!("join {zone}: {last_error}"),
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("member joins the active configuration");
    }
}
