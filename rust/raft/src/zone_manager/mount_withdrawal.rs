//! Release a physical mount generation and observe its target receipt.
use super::{bridge_block_on, RaftError, Result, ZoneHandle, ZoneManager};
use crate::raft::mount_parent::{Operation, Status};

impl ZoneManager {
    pub(crate) fn withdraw_mount(
        &self,
        parent: &ZoneHandle,
        path: &str,
        expected_target: Option<&str>,
    ) -> Result<Option<String>> {
        let node = parent.consensus_node();
        bridge_block_on(self.rt().handle(), async {
            let Some(selected) = node
                .confirmed_read(|sm| sm.select_withdrawal(parent.zone_id(), path, expected_target))
                .await?
            else {
                return Ok(None);
            };
            let owner = selected.parent;
            let generation = selected.generation;
            let target_zone = selected.target.zone;
            let target = self.try_get_zone(&target_zone)?.ok_or_else(|| {
                RaftError::InvalidState(format!("mount target {target_zone} unavailable"))
            })?;
            let settled = || node.confirmed_read(|sm| sm.mount_release_settled(owner, generation));
            if !selected.pending {
                if !selected.enabled {
                    let activation = node
                        .commit_parent_mount(Operation::EnableWithdrawals { parent: owner })
                        .await?;
                    if activation.status != Status::Founded {
                        return Err(RaftError::InvalidState(format!(
                            "cannot enable mount withdrawal: {:?}",
                            activation.status
                        )));
                    }
                }
                let accepted = node
                    .commit_parent_mount(Operation::Withdraw {
                        parent: owner,
                        path: path.into(),
                        generation,
                    })
                    .await;
                match accepted {
                    Ok(out) if out.status == Status::Pending => {}
                    _ if settled().await? => return Ok(Some(target_zone)),
                    Ok(out) => {
                        return Err(RaftError::ProposalRejected(format!(
                            "mount withdrawal: {:?}",
                            out.status
                        )))
                    }
                    Err(error) => return Err(error),
                }
            }
            loop {
                let result = parent
                    .settle_next_mount(selected.target.target, &target)
                    .await;
                if settled().await? {
                    return Ok(Some(target_zone));
                }
                match result? {
                    Some(out) if out.status.settled_transfer() => {}
                    other => {
                        return Err(RaftError::InvalidState(format!(
                            "unsettled mount withdrawal: {other:?}"
                        )))
                    }
                }
            }
        })
    }
}
