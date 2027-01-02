//! Which node an agent name belongs to.
//!
//! One immutable row per generation: generation 1 is written when the name is
//! first issued, and moving the name adds the next one. The highest generation
//! is the binding. Each row is created by the store's atomic put-if-absent, so
//! two nodes claiming or moving one name cannot both succeed.
//!
//! The node comes from the caller's verified certificate, never from a request.

use crate::{agent_issuance, agent_store_key};
use kernel::hal::auth_key_store::{AuthKeyStore, AuthKeyStoreError};
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc};

/// Inside the reserved lifecycle namespace: token revocation never deletes it.
pub const AGENT_NODE_KEY_PREFIX: &str = "credential-node:";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentNode {
    pub node_id: u64,
    pub generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    version: u8,
    node_id: u64,
}

#[derive(Debug)]
pub enum AgentNodeError {
    /// The name belongs to another node and stays there until it is moved.
    OtherNode(AgentNode),
    /// The name was issued without a record of its node.
    Unbound,
    NotIssued,
    Store(AuthKeyStoreError),
}

impl fmt::Display for AgentNodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherNode(bound) => write!(
                f,
                "this agent name belongs to node {} (generation {})",
                bound.node_id, bound.generation
            ),
            Self::Unbound => f.write_str("this agent name is issued but bound to no node"),
            Self::NotIssued => f.write_str("no agent of this name is issued"),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AgentNodeError {}

impl From<AuthKeyStoreError> for AgentNodeError {
    fn from(error: AuthKeyStoreError) -> Self {
        Self::Store(error)
    }
}

fn key(name: &str, generation: u64) -> String {
    format!("{AGENT_NODE_KEY_PREFIX}{name}:{generation}")
}

type Read<'a> = &'a dyn Fn(&str) -> Result<Option<Vec<u8>>, AuthKeyStoreError>;

fn bound_at(
    read: Read<'_>,
    name: &str,
    generation: u64,
) -> Result<Option<AgentNode>, AuthKeyStoreError> {
    let Some(bytes) = read(&key(name, generation))? else {
        return Ok(None);
    };
    let row = serde_json::from_slice::<Row>(&bytes)
        .ok()
        .filter(|row| row.version == 1)
        .ok_or_else(|| {
            AuthKeyStoreError::Backend(format!("unreadable node record of agent {name}"))
        })?;
    Ok(Some(AgentNode {
        node_id: row.node_id,
        generation,
    }))
}

fn latest(read: Read<'_>, name: &str) -> Result<Option<AgentNode>, AuthKeyStoreError> {
    let mut found = None;
    // Generations are contiguous, and a name moves rarely.
    for generation in 1.. {
        let Some(bound) = bound_at(read, name, generation)? else {
            break;
        };
        found = Some(bound);
    }
    Ok(found)
}

/// The binding as this node's replica holds it: a local read, also while the
/// node is cut off.
pub fn agent_node(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
) -> Result<Option<AgentNode>, AuthKeyStoreError> {
    latest(&|key| store.get(key), name)
}

/// The node `name` was bound to in `generation`, as this node's replica holds
/// it. `None` says that this replica has not heard of that binding.
pub fn agent_node_at(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
    generation: u64,
) -> Result<Option<AgentNode>, AuthKeyStoreError> {
    bound_at(&|key| store.get(key), name, generation)
}

/// Create one generation, or learn who created it first.
fn insert(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
    bound: AgentNode,
) -> Result<AgentNode, AgentNodeError> {
    let row = serde_json::to_vec(&Row {
        version: 1,
        node_id: bound.node_id,
    })
    .map_err(|error| AuthKeyStoreError::Backend(format!("encode agent node: {error}")))?;
    store.put_if_absent_atomic(&key(name, bound.generation), &row)?;
    match latest(&|key| store.get_linearizable(key), name)? {
        Some(found) if found.node_id == bound.node_id => Ok(found),
        Some(found) => Err(AgentNodeError::OtherNode(found)),
        None => Err(
            AuthKeyStoreError::Backend("agent node not observed after its insert".into()).into(),
        ),
    }
}

/// The binding at a consensus read, and whether the name is issued at all.
/// A managed claim without a row yet is bound to the node it was issued to.
fn resolve(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
) -> Result<(Option<AgentNode>, bool), AgentNodeError> {
    if let Some(bound) = latest(&|key| store.get_linearizable(key), name)? {
        return Ok((Some(bound), true));
    }
    let Some(claim) = store.get_linearizable(&agent_store_key(name))? else {
        return Ok((None, false));
    };
    let bound = agent_issuance::issuing_node(&claim).map(|node_id| AgentNode {
        node_id,
        generation: 1,
    });
    Ok((bound, true))
}

/// Bind a new `name` to `node_id`. The bound node may claim again; every other
/// node is refused.
pub fn claim_agent_node(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
    node_id: u64,
) -> Result<AgentNode, AgentNodeError> {
    match resolve(store, name)? {
        (Some(bound), _) if bound.node_id != node_id => Err(AgentNodeError::OtherNode(bound)),
        (Some(bound), _) => insert(store, name, bound),
        (None, true) => Err(AgentNodeError::Unbound),
        (None, false) => insert(
            store,
            name,
            AgentNode {
                node_id,
                generation: 1,
            },
        ),
    }
}

/// Bind an issued `name` to `node_id`, whichever node had it before.
pub fn bind_agent_node(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
    node_id: u64,
) -> Result<AgentNode, AgentNodeError> {
    let (bound, issued) = resolve(store, name)?;
    if !issued {
        return Err(AgentNodeError::NotIssued);
    }
    let generation = match bound {
        Some(bound) if bound.node_id == node_id => return insert(store, name, bound),
        Some(bound) => insert(store, name, bound)?.generation + 1,
        None => 1,
    };
    insert(
        store,
        name,
        AgentNode {
            node_id,
            generation,
        },
    )
}

#[cfg(test)]
mod tests;
