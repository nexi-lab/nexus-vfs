//! Which nodes were taken out of the cluster.
//!
//! A typed view over [`crate::control_state_store::ControlStateStore`]. An entry
//! is a bare fact and is never withdrawn: a machine that returns enrolls as a
//! new node, whose id was never in here.

use crate::control_state_store::ControlStateStore;
use crate::prelude::{FullStateMachine, ZoneConsensus};
use std::collections::HashSet;

pub struct RemovedNodeStore {
    inner: ControlStateStore,
}

impl RemovedNodeStore {
    /// Over the control zone's consensus.
    pub fn new(control: ZoneConsensus<FullStateMachine>, runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: ControlStateStore::new(
                control,
                runtime,
                contracts::constants::CONTROL_NS_REMOVED_NODE,
            ),
        }
    }

    /// Take `node_id` out. Doing it again changes nothing.
    pub fn remove(&self, node_id: u64) -> Result<(), String> {
        self.inner.put(&node_id.to_string(), &[])
    }

    /// Every removed node, as this node's replica holds them.
    pub fn list(&self) -> Result<HashSet<u64>, String> {
        self.inner
            .list()?
            .into_iter()
            .map(|(key, _)| {
                key.parse()
                    .map_err(|_| format!("'{key}' in the removed nodes is no node id"))
            })
            .collect()
    }
}
