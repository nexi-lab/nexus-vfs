//! Who writes and who is read in the agents' part of a home zone.
//!
//! An agent writes there itself, through the node its name is bound to, in the
//! directory of the current binding. What a directory holds is read as that
//! agent's only if the name was bound to the zone's node in that generation:
//! a home zone has one voter, so its node can store anything in it. A node that
//! was taken out of the cluster is read no more.
//!
//! The answers come from this node's own replica of the control zone, so agents
//! keep working while their node is cut off. A node that has not heard of a
//! move yet still takes the old writes; they stay in the old generation's
//! directory, where a reader tells them from the new ones.

use a2a::AgentHome;
use kernel::hal::auth_key_store::{AuthKeyStore, AuthKeyStoreError};
use kernel::kernel::{KernelError, OperationContext};
use kernel::vfs_router::RouteResult;
use kernel::Permission;
use lib::transport_primitives::FederatedClientCertVerifier;
use std::sync::Arc;

pub(super) struct AgentHomes {
    pub(super) node_id: u64,
    pub(super) bindings: Arc<dyn AuthKeyStore>,
    /// Knows the removed nodes. Absent without TLS, where no home zone is.
    pub(super) verifier: Option<Arc<FederatedClientCertVerifier>>,
}

impl AgentHomes {
    pub(super) fn check(
        &self,
        path: &str,
        route: Option<&RouteResult>,
        permission: Permission,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let Some((route, owner)) =
            route.and_then(|route| Some((route, contracts::home_zone_owner(&route.zone_id)?)))
        else {
            return Ok(());
        };
        let Some(home) = a2a::agent_home_of(&route.logical_path(path)) else {
            return Ok(());
        };
        match permission {
            Permission::Write => self.check_write(path, owner, home, ctx),
            Permission::Read | Permission::Traverse => self.check_read(path, owner, home, ctx),
        }
    }

    /// A read that the member holding the zone answers. This node has only the
    /// visible path and serves agents from replicas of its own, so it admits no
    /// other spelling of a place in a home zone.
    pub(super) fn check_published_read(
        &self,
        path: &str,
        owner_zone: &str,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let Some(owner) = contracts::home_zone_owner(owner_zone) else {
            return Ok(());
        };
        let stored = path
            .strip_prefix(&contracts::home_path(owner))
            .filter(|rest| rest.is_empty() || rest.starts_with('/'));
        match stored {
            Some(stored) => match a2a::agent_home_of(stored) {
                Some(home) => self.check_read(path, owner, home, ctx),
                None => Ok(()),
            },
            None if ctx.is_admin => Ok(()),
            None => Err(refusal(path, "a home zone is read below its own path")),
        }
    }

    fn check_read(
        &self,
        path: &str,
        owner: u64,
        home: AgentHome,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let AgentHome::Of {
            agent_name,
            generation,
        } = home
        else {
            return Ok(());
        };
        // An administrator looks at what is stored, whoever stored it.
        if ctx.is_admin {
            return Ok(());
        }
        let removed = |verifier: &Arc<FederatedClientCertVerifier>| verifier.is_removed_node(owner);
        if self.verifier.as_ref().is_some_and(removed) {
            return Err(refusal(
                path,
                &format!("node {owner} was removed from the cluster"),
            ));
        }
        match auth::agent_node_at(&self.bindings, &agent_name, generation)
            .map_err(|error| unread(&agent_name, &error))?
        {
            Some(bound) if bound.node_id == owner => Ok(()),
            Some(bound) => Err(refusal(
                path,
                &format!(
                    "the agent {agent_name} was bound to node {} in generation {generation}",
                    bound.node_id
                ),
            )),
            None => Err(KernelError::WouldBlock(format!(
                "{path}: this node has not heard yet where the agent {agent_name} was bound in \
                 generation {generation}; try again"
            ))),
        }
    }

    fn check_write(
        &self,
        path: &str,
        owner: u64,
        home: AgentHome,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let refused = |why: &str| Err(refusal(path, why));
        let AgentHome::Of {
            agent_name,
            generation,
        } = home
        else {
            return refused("an agent writes only in its own directory of a home zone");
        };
        if ctx.agent_id.as_deref() != Some(agent_name.as_str()) {
            return refused(&format!("only the agent {agent_name} writes here"));
        }
        if owner != self.node_id {
            return refused(&format!("only node {owner} takes writes to its home zone"));
        }
        let bound = auth::agent_node(&self.bindings, &agent_name)
            .map_err(|error| unread(&agent_name, &error))?;
        match bound {
            Some(bound) if bound.node_id == self.node_id && bound.generation == generation => {
                Ok(())
            }
            Some(bound) => refused(&format!(
                "the agent {agent_name} writes through node {} under {}",
                bound.node_id,
                a2a::agent_home_path(bound.node_id, &agent_name, bound.generation)
            )),
            None => refused(&format!(
                "the agent {agent_name} is bound to no node; run `auth bind-agent \
                 --subject-id {agent_name}` on the node it runs on"
            )),
        }
    }
}

fn refusal(path: &str, why: &str) -> KernelError {
    KernelError::PermissionDenied(format!("{path}: {why}"))
}

fn unread(agent_name: &str, error: &AuthKeyStoreError) -> KernelError {
    KernelError::IOError(format!("read the node of agent {agent_name}: {error}"))
}
