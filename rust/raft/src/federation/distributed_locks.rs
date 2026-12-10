//! A mount proposes mutations to its owning Raft zone and reads that replica’s
//! applied holder table through a stable view.

use contracts::lock_state::{LockInfo, Locks};

use crate::raft::ZoneLockView;
use crate::raft::{Command, CommandResult, FullStateMachine, ZoneConsensus};

fn now_secs() -> u64 {
    FullStateMachine::now()
}

pub struct DistributedLocks {
    node: ZoneConsensus<FullStateMachine>,
    runtime: tokio::runtime::Handle,
    view: ZoneLockView,
}

impl DistributedLocks {
    /// Bind to the zone's existing apply-owned state. This is a handle, not
    /// another lock table, so reads observe that same local replica.
    pub fn new(node: ZoneConsensus<FullStateMachine>, runtime: tokio::runtime::Handle) -> Self {
        // This accessor clones the apply-owned handle cached by ZoneConsensus;
        // it neither reenters the runtime nor waits on the state machine.
        // Snapshot restore replaces the contents under this same shared Arc.
        let view = node.advisory_view();
        Self {
            node,
            runtime,
            view,
        }
    }
}

impl Locks for DistributedLocks {
    fn acquire(
        &self,
        path: &str,
        lock_id: &str,
        max_holders: u32,
        ttl_secs: u32,
        holder_info: &str,
    ) -> Result<bool, String> {
        let cmd = Command::AcquireLock {
            path: path.to_string(),
            lock_id: lock_id.to_string(),
            max_holders,
            ttl_secs,
            holder_info: holder_info.to_string(),
            now_secs: now_secs(),
        };
        let result = self
            .runtime
            .block_on(self.node.propose(cmd))
            .map_err(|e| format!("DistributedLocks.acquire({path}): {e}"))?;
        // `propose` answers once this replica has applied the acquire, so the
        // holder is in `shared_state` for the next local read. An acquire
        // that committed but is not applied here yet is an error the caller
        // may retry: re-acquiring under the same lock_id is idempotent.
        match result {
            CommandResult::LockResult(state) => Ok(state.acquired),
            CommandResult::Error(e) => {
                Err(format!("DistributedLocks.acquire({path}) rejected: {e}"))
            }
            _ => Err("DistributedLocks.acquire: unexpected result type".into()),
        }
    }

    fn release(&self, path: &str, lock_id: &str) -> Result<bool, String> {
        let cmd = Command::ReleaseLock {
            path: path.to_string(),
            lock_id: lock_id.to_string(),
        };
        let result = self
            .runtime
            .block_on(self.node.propose(cmd))
            .map_err(|e| format!("DistributedLocks.release({path}): {e}"))?;
        Ok(matches!(result, CommandResult::Success))
    }

    fn force_release(&self, path: &str) -> Result<bool, String> {
        let cmd = Command::ForceReleaseLock {
            path: path.to_string(),
        };
        let result = self
            .runtime
            .block_on(self.node.propose(cmd))
            .map_err(|e| format!("DistributedLocks.force_release({path}): {e}"))?;
        Ok(matches!(result, CommandResult::Success))
    }

    fn extend(&self, path: &str, lock_id: &str, ttl_secs: u32) -> Result<bool, String> {
        let cmd = Command::ExtendLock {
            path: path.to_string(),
            lock_id: lock_id.to_string(),
            new_ttl_secs: ttl_secs,
            now_secs: now_secs(),
        };
        let result = self
            .runtime
            .block_on(self.node.propose(cmd))
            .map_err(|e| format!("DistributedLocks.extend({path}): {e}"))?;
        Ok(matches!(result, CommandResult::Success))
    }

    fn get_lock(&self, path: &str) -> Option<LockInfo> {
        self.view.get_lock(path)
    }

    fn list_locks(&self, prefix: &str, limit: usize) -> Vec<LockInfo> {
        self.view.list_locks(prefix, limit)
    }
}
