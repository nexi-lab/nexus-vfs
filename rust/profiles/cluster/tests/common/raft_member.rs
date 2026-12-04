//! A disposable full daemon that joins a test zone over authenticated Node transport.

use crate::common::{free_port, write_tls_bundle, Daemon, LOG_FILTER};
use nexus_raft::transport::{call_join_zone_rpc, TlsConfig};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub struct Member {
    pub id: u64,
    pub data: PathBuf,
    identity: PathBuf,
    address: String,
    pub tls: TlsConfig,
}

impl Member {
    pub fn new(root: &Path, id: u64, ca: &[u8], ca_key: &[u8]) -> Self {
        let data = root.join(format!("member-{id}"));
        write_tls_bundle(&data, id, ca, ca_key, "");
        let tls = data.join("tls");
        Self {
            id,
            data,
            identity: root.join(format!("identity-{id}")),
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

    pub async fn start(&self, binary: &str, zone: &str, budget: Duration) -> Daemon {
        let mut daemon = Daemon::spawn_binary(
            binary,
            &["--bind-addr", &self.address],
            &[
                ("NEXUS_DATA_DIR", self.data.to_str().unwrap()),
                ("NEXUS_IDENTITY_DIR", self.identity.to_str().unwrap()),
                ("NEXUS_ADVERTISE_ADDR", &self.address),
                ("NEXUS_CLUSTER_INIT", zone),
                ("RUST_LOG", LOG_FILTER),
            ],
        );
        daemon
            .wait_for_log("VFS data plane ready", budget)
            .await
            .unwrap();
        daemon
    }

    pub async fn join(&self, leader_url: &str, zone: &str, learner: bool, budget: Duration) {
        tokio::time::timeout(budget, async {
            loop {
                let reply = call_join_zone_rpc(
                    leader_url,
                    zone,
                    self.id,
                    &self.address,
                    learner,
                    Some(self.tls.clone()),
                    8,
                )
                .await
                .unwrap();
                if reply.success {
                    return;
                }
                assert!(reply.catching_up && !learner, "{reply:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("member joins the active configuration");
    }
}
