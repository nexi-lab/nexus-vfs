//! AgentNodeAdmin — trait abstracting which node an agent name belongs to, so
//! the Raft gRPC server can serve `BindAgentNode` without depending on the
//! `auth` crate, which owns the record, or on `transport` for the node gate.
//!
//! Separate from [`crate::ca_issuer::CaIssuer`]: issuing a credential needs the
//! cluster CA, while the binding is a control-zone record that any auth-on node
//! can change through the control-zone leader.

#![cfg(all(feature = "grpc", has_protos))]

use std::sync::Arc;

/// Where a name is bound after the call.
pub struct BoundAgent {
    pub node_id: u64,
    pub generation: u64,
}

/// `caller_cert_der` is the requester's verified mTLS client leaf cert (DER).
/// The raft transport applies no auth logic itself: gate and store live in the
/// impl.
#[tonic::async_trait]
pub trait AgentNodeAdmin: Send + Sync {
    /// Bind `agent_name` to the calling node. Binding a name again to the node
    /// it is on changes nothing.
    async fn bind(
        &self,
        caller_cert_der: Option<Vec<u8>>,
        agent_name: &str,
    ) -> Result<BoundAgent, String>;
}

/// Late-bindable slot. Installed on every auth-on node's daemon; left empty
/// under `--no-tls`, where no certificate names a node.
pub type AgentNodeAdminSlot = Arc<parking_lot::RwLock<Option<Arc<dyn AgentNodeAdmin>>>>;

pub fn new_agent_node_admin_slot() -> AgentNodeAdminSlot {
    Arc::new(parking_lot::RwLock::new(None))
}
