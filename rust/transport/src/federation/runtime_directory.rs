//! What a zone's Agents are doing: a read-only fan-out over the existing
//! authenticated peer pool. Every member of the zone may read it, as it may
//! list the zone's Agents; it carries a name and one word for each.

use super::FederationClient;
use contracts::runtime_status::{
    resolve_runtime_zone, ListRuntimesRequest, PresenceRequest, RuntimeInventory, ZonePresence,
};
use contracts::{AgentContextError, OperationContext, RustCallError, RustService};
use futures::future::join_all;
use kernel::kernel::vfs_proto::{nexus_vfs_service_client::NexusVfsServiceClient, CallRequest};
use kernel::kernel::Kernel;
use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

const NAME: &str = "runtime_directory";
const METHOD: &str = "presence_v2";

/// What all peers together are given. A first call to a peer dials it, and
/// TCP, TLS and the call take about four round trips: 1.5 s over the 370 ms
/// seen between two home networks. A peer that answers sooner is not waited
/// for longer.
const DEADLINE: Duration = Duration::from_secs(3);

/// Reuses the coordinator's client; no new connection manager or runtime.
pub fn install(
    kernel: &Arc<Kernel>,
    client: Arc<FederationClient>,
    namespace: &str,
) -> Result<(), String> {
    let service = Arc::new(DirectoryService {
        kernel: Arc::downgrade(kernel),
        client,
        namespace: namespace.to_owned(),
    });
    kernel.register_rust_service(NAME, service.clone(), service.exports())
}

/// The other nodes that hold Agents of a zone.
#[derive(PartialEq, Eq)]
struct Peers {
    endpoints: Vec<String>,
    /// Whether these are all of them.
    complete: bool,
}

struct DirectoryService {
    kernel: Weak<Kernel>,
    client: Arc<FederationClient>,
    namespace: String,
}

impl DirectoryService {
    fn peers(&self, kernel: &Kernel, zone: &str) -> Result<Peers, RustCallError> {
        // Metadata authorization and host namespace routing are separate.
        // A pure agent uses node-local root; its mailbox can live in a shared
        // zone. The mount table and coordinator remain the routing SSOT.
        let peer_zone = kernel
            .vfs_router_arc()
            .try_route(&self.namespace, zone)
            .map_err(|error| {
                RustCallError::Internal(format!("runtime namespace route selection: {error}"))
            })?
            .ok_or_else(|| RustCallError::Internal("runtime namespace is unroutable".into()))?
            .zone_id;
        let coordinator = kernel.distributed_coordinator();
        let (mut endpoints, mut complete) =
            match coordinator.complete_zone_peers(kernel, &peer_zone) {
                Ok(endpoints) => (endpoints, true),
                Err(reason) => {
                    tracing::info!(zone = %peer_zone, %reason, "runtime directory misses members");
                    (coordinator.zone_peers(kernel, &peer_zone), false)
                }
            };
        let routed = endpoints.len();
        endpoints.retain(|endpoint| !endpoint.trim().is_empty());
        endpoints.sort();
        endpoints.dedup();
        // Two members behind one address, or behind none, cannot both answer.
        complete &= endpoints.len() == routed;
        Ok(Peers {
            endpoints,
            complete,
        })
    }
}

impl FederationClient {
    /// One peer's inventory of `zone` for every owner, or why there is none.
    async fn runtime_inventory(
        &self,
        endpoint: &str,
        zone: &str,
    ) -> Result<RuntimeInventory, String> {
        // A trusted node already has peer-plane authority; never forward a
        // client token or delegation.
        if !self.channels.uses_tls() {
            return Err("this node has no identity to ask with".into());
        }
        let channel = self
            .channels
            .channel_for(endpoint)
            .await
            .map_err(|error| error.to_string())?;
        let payload = serde_json::to_vec(&ListRuntimesRequest {
            owner_id: None,
            zone_id: Some(zone.into()),
        })
        .map_err(|error| error.to_string())?;
        let response = NexusVfsServiceClient::new(channel)
            .call(tonic::Request::new(CallRequest {
                method: "agent_runtime_list_v1".into(),
                payload,
                auth_token: String::new(),
            }))
            .await
            .map_err(|status| status.to_string())?
            .into_inner();
        if response.is_error {
            return Err(String::from_utf8_lossy(&response.payload).into_owned());
        }
        let envelope: serde_json::Value =
            serde_json::from_slice(&response.payload).map_err(|error| error.to_string())?;
        let inventory: RuntimeInventory = serde_json::from_value(envelope["result"].clone())
            .map_err(|error| error.to_string())?;
        if inventory.version == 1
            && inventory.scope.complete
            && inventory.scope.owner_id.is_none()
            && inventory.scope.zone_id == zone
            && !inventory.scope.registry_id.is_empty()
            && inventory
                .instances
                .iter()
                .all(|item| item.instance.registry_id == inventory.scope.registry_id)
        {
            Ok(inventory)
        } else {
            Err("its inventory is not the whole zone's".into())
        }
    }
}

impl RustService for DirectoryService {
    fn name(&self) -> &str {
        NAME
    }
    fn exports(&self) -> Vec<String> {
        vec![METHOD.into()]
    }

    fn dispatch(
        &self,
        method: &str,
        payload: &[u8],
        ctx: &OperationContext,
    ) -> Result<Vec<u8>, RustCallError> {
        if method != METHOD {
            return Err(RustCallError::NotFound);
        }
        let request: PresenceRequest = serde_json::from_slice(payload)
            .map_err(|error| RustCallError::InvalidArgument(error.to_string()))?;
        let zone =
            resolve_runtime_zone(ctx, request.zone_id.as_deref()).map_err(|error| match error {
                AgentContextError::InvalidArgument(message) => {
                    RustCallError::InvalidArgument(message)
                }
                AgentContextError::PermissionDenied(message) => {
                    RustCallError::PermissionDenied(message)
                }
            })?;
        let kernel = self
            .kernel
            .upgrade()
            .ok_or_else(|| RustCallError::Internal("runtime host retired".into()))?;
        let peers = self.peers(&kernel, &zone)?;
        let mut inventories = vec![kernel.agent_registry().runtime_inventory(None, &zone)];
        let answers = self.client.block_on_safely(async {
            let deadline = tokio::time::Instant::now() + DEADLINE;
            join_all(peers.endpoints.iter().map(|endpoint| {
                let ask = self.client.runtime_inventory(endpoint, &zone);
                async move {
                    tokio::time::timeout_at(deadline, ask)
                        .await
                        .unwrap_or_else(|_| Err(format!("no answer within {DEADLINE:?}")))
                        .map_err(|reason| (endpoint, reason))
                }
            }))
            .await
        });
        for answer in answers {
            match answer {
                Ok(inventory) => inventories.push(inventory),
                Err((endpoint, reason)) => {
                    tracing::info!(%zone, %endpoint, %reason, "runtime directory misses a peer");
                }
            }
        }
        let registries: BTreeSet<_> = inventories
            .iter()
            .map(|inventory| &inventory.scope.registry_id)
            .collect();
        // One registry per member, and the same members as when they were
        // asked: one that joined meanwhile was not heard.
        let complete = peers.complete
            && registries.len() == peers.endpoints.len() + 1
            && self.peers(&kernel, &zone).is_ok_and(|now| now == peers);
        serde_json::to_vec(&ZonePresence::merge(zone, complete, &inventories))
            .map_err(|error| RustCallError::Internal(error.to_string()))
    }
}
