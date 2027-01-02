//! Who writes an agent's part of a home zone: that agent, through the node its
//! name is bound to, in the directory of the current binding.
//!
//! The answer comes from this node's own replica of the control zone, so an
//! agent keeps writing while its node is cut off. A node that has not heard of
//! a move yet still takes the old writes; they stay in the old generation's
//! directory, where a reader tells them from the new ones.

use a2a::AgentHome;
use kernel::hal::auth_key_store::AuthKeyStore;
use kernel::kernel::{KernelError, OperationContext};
use kernel::vfs_router::RouteResult;
use kernel::Permission;
use std::sync::Arc;

pub(super) struct AgentHomeWrites {
    pub(super) node_id: u64,
    pub(super) bindings: Arc<dyn AuthKeyStore>,
}

impl AgentHomeWrites {
    pub(super) fn check(
        &self,
        path: &str,
        route: Option<&RouteResult>,
        permission: Permission,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        if !matches!(permission, Permission::Write) {
            return Ok(());
        }
        let Some((route, owner)) =
            route.and_then(|route| Some((route, contracts::home_zone_owner(&route.zone_id)?)))
        else {
            return Ok(());
        };
        let stored = route.logical_path(path);
        let Some(home) = a2a::agent_home_of(&stored) else {
            return Ok(());
        };
        let refused = |why: String| Err(KernelError::PermissionDenied(format!("{path}: {why}")));
        let AgentHome::Of {
            agent_name,
            generation,
        } = home
        else {
            return refused("an agent writes only in its own directory of a home zone".into());
        };
        if ctx.agent_id.as_deref() != Some(agent_name.as_str()) {
            return refused(format!("only the agent {agent_name} writes here"));
        }
        if owner != self.node_id {
            return refused(format!("only node {owner} takes writes to its home zone"));
        }
        let bound = auth::agent_node(&self.bindings, &agent_name).map_err(|error| {
            KernelError::IOError(format!("read the node of agent {agent_name}: {error}"))
        })?;
        match bound {
            Some(bound) if bound.node_id == self.node_id && bound.generation == generation => {
                Ok(())
            }
            Some(bound) => refused(format!(
                "the agent {agent_name} writes through node {} under {}",
                bound.node_id,
                a2a::agent_home_path(bound.node_id, &agent_name, bound.generation)
            )),
            None => refused(format!(
                "the agent {agent_name} is bound to no node; run `auth bind-agent \
                 --subject-id {agent_name}` on the node it runs on"
            )),
        }
    }
}
