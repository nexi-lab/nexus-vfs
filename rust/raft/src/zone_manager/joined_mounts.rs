//! Reconcile a joined member's local namespace against the original group handles.

use super::{MountDecl, RaftError, Result, ZoneManager};
use std::{sync::Arc, time::Duration};

impl ZoneManager {
    /// Install a join declaration. The command may bound how long it waits for a
    /// quorum read. Daemon boot keeps readiness closed until the declaration settles.
    pub async fn install_joined_mount(
        self: &Arc<Self>,
        parent_zone: &str,
        path: &str,
        declaration: &MountDecl,
        read_wait: Option<Duration>,
    ) -> Result<()> {
        let manager = Arc::clone(self);
        let parent_id = parent_zone.to_owned();
        let target_zone = declaration.zone.clone();
        let (parent, target) =
            tokio::task::spawn_blocking(move || manager.mount_groups(&parent_id, &target_zone))
                .await
                .map_err(|e| RaftError::InvalidState(format!("open joined mount groups: {e}")))??;

        let slot = path.to_owned();
        let subtree = declaration.subtree.clone();
        let manager = Arc::clone(self);
        let attempt = Arc::new(move || manager.mount_on(&parent, &slot, &target, &subtree, true));
        let deadline = read_wait.map(|wait| tokio::time::Instant::now() + wait);
        let mut waiting = false;
        loop {
            let apply = Arc::clone(&attempt);
            let result = tokio::task::spawn_blocking(move || apply())
                .await
                .map_err(|e| RaftError::InvalidState(format!("install joined mount: {e}")))?;
            match result {
                Err(RaftError::ReadBarrierTimeout)
                    if deadline.is_none_or(|end| tokio::time::Instant::now() < end) =>
                {
                    if !waiting {
                        tracing::warn!(parent_zone, path, target_zone = %declaration.zone, "waiting for quorum to confirm joined mount");
                        waiting = true;
                    }
                }
                result => return result,
            }
        }
    }
}
