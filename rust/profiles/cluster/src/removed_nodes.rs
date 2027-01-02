//! Keeps the nodes taken out of the cluster out of it.
//!
//! The control zone holds the record. Every node repeats the same pass: what
//! its replica records goes to the verifier that admits each connection and
//! request, and the zones it leads drop the removed members, so nothing is
//! replicated to them. A pass reads the record itself, so a node that was away,
//! restarted or took a snapshot comes to the same answer.

use nexus_raft::removed_node_store::RemovedNodeStore;
use nexus_raft::ZoneManager;
use std::sync::Arc;
use std::time::Duration;

const PASS_INTERVAL: Duration = Duration::from_secs(5);
/// How long one zone may take to drop a member before the next one's turn.
const DROP_WAIT: Duration = Duration::from_secs(5);

pub(super) struct RemovedNodes {
    zm: Arc<ZoneManager>,
    store: Arc<RemovedNodeStore>,
}

impl RemovedNodes {
    pub(super) fn new(zm: Arc<ZoneManager>, store: RemovedNodeStore) -> Self {
        Self {
            zm,
            store: Arc::new(store),
        }
    }

    pub(super) async fn run(self) {
        loop {
            self.pass().await;
            tokio::time::sleep(PASS_INTERVAL).await;
        }
    }

    pub(super) async fn pass(&self) {
        let store = Arc::clone(&self.store);
        let mut removed = match tokio::task::spawn_blocking(move || store.list()).await {
            Ok(Ok(removed)) => removed,
            Ok(Err(error)) => {
                tracing::error!(%error, "removed nodes not read; the last known set stays in force");
                return;
            }
            Err(error) => {
                tracing::error!(%error, "removed nodes not read; the last known set stays in force");
                return;
            }
        };
        // A removed node still serves its own machine; it is the others that
        // refuse it.
        removed.remove(&self.zm.node_id());
        if removed.is_empty() {
            return;
        }
        if let Some(verifier) = self.zm.foreign_ca_verifier() {
            verifier.set_removed_nodes(removed.clone());
        }
        for zone in self.zm.registry().resident_zones() {
            let Some(node) = self.zm.registry().get_node(&zone) else {
                continue;
            };
            if !node.is_leader() {
                continue;
            }
            for &member in removed.iter().filter(|id| node.is_replication_member(**id)) {
                match tokio::time::timeout(DROP_WAIT, node.remove_member(member)).await {
                    Ok(Ok(_)) => tracing::info!(%zone, member, "dropped a removed node"),
                    Ok(Err(error)) => {
                        tracing::warn!(%zone, member, %error, "removed node not dropped yet");
                    }
                    Err(_) => tracing::warn!(%zone, member, "removed node not dropped yet"),
                }
            }
        }
    }
}
