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

fn latest(read: Read<'_>, name: &str) -> Result<Option<AgentNode>, AuthKeyStoreError> {
    let mut found = None;
    // Generations are contiguous, and a name moves rarely.
    for generation in 1.. {
        let Some(bytes) = read(&key(name, generation))? else {
            break;
        };
        let row = serde_json::from_slice::<Row>(&bytes)
            .ok()
            .filter(|row| row.version == 1)
            .ok_or_else(|| {
                AuthKeyStoreError::Backend(format!("unreadable node record of agent {name}"))
            })?;
        found = Some(AgentNode {
            node_id: row.node_id,
            generation,
        });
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

/// Bind `name` to `node_id` unless it is bound already. The bound node may
/// claim again; every other node is refused.
pub fn claim_agent_node(
    store: &Arc<dyn AuthKeyStore>,
    name: &str,
    node_id: u64,
) -> Result<AgentNode, AgentNodeError> {
    let read = |key: &str| store.get_linearizable(key);
    let accept = |bound: AgentNode| {
        if bound.node_id == node_id {
            Ok(bound)
        } else {
            Err(AgentNodeError::OtherNode(bound))
        }
    };
    if let Some(bound) = latest(&read, name)? {
        return accept(bound);
    }
    if let Some(issued) = read(&agent_store_key(name))? {
        match agent_issuance::issuing_node(&issued) {
            Some(issuer) if issuer == node_id => {}
            Some(issuer) => {
                return Err(AgentNodeError::OtherNode(AgentNode {
                    node_id: issuer,
                    generation: 1,
                }))
            }
            None => return Err(AgentNodeError::Unbound),
        }
    }
    let row = serde_json::to_vec(&Row {
        version: 1,
        node_id,
    })
    .map_err(|error| AuthKeyStoreError::Backend(format!("encode agent node: {error}")))?;
    store.put_if_absent_atomic(&key(name, 1), &row)?;
    // Whoever won the insert, the stored row decides.
    latest(&read, name)?
        .ok_or_else(|| AuthKeyStoreError::Backend("agent node not observed after claim".into()))
        .map_err(AgentNodeError::from)
        .and_then(accept)
}

#[cfg(test)]
mod tests;
