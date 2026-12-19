//! Select the authorized physical generation at ingress before routing its release.
use super::{bridge_block_on, Result, ZoneHandle, ZoneManager};
use crate::raft::mount_parent::Disposition;

impl ZoneManager {
    pub(crate) fn withdraw_mount(
        &self,
        parent: &ZoneHandle,
        path: &str,
        expected_target: Option<&str>,
        disposition: Disposition,
    ) -> Result<Option<String>> {
        let node = parent.consensus_node();
        bridge_block_on(self.rt().handle(), async {
            let Some(selected) = node
                .confirmed_unless_released(|sm| {
                    sm.select_withdrawal(parent.zone_id(), path, expected_target)
                })
                .await?
            else {
                return Ok(None);
            };
            if let Some(leader) = node.leader_id().filter(|id| *id != node.id()) {
                parent
                    .forward_withdrawal(&self.registry, leader, path, &selected, disposition)
                    .await?;
            } else {
                parent
                    .finish_withdrawal(&self.registry, path, &selected, disposition, None, None)
                    .await?;
            }
            Ok(Some(selected.target.zone))
        })
    }
}
