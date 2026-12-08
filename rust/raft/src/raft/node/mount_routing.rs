//! A target follower routes a queued transfer to the elected voter and reads its committed result.
use super::{RaftError, Result, ZoneConsensus};
use crate::raft::mount_references::{Operation, Receipt};
use crate::raft::{FullStateMachine, StateMachine};
use crate::transport::{proto::QueuedMountTransfer, RaftClient};

impl ZoneConsensus<FullStateMachine> {
    pub(crate) async fn mount_peer(&self, peer: u64) -> Result<RaftClient> {
        let ctx = self
            .forward_ctx
            .as_ref()
            .ok_or_else(|| RaftError::Transport("target member has no peer transport".into()))?;
        let address = ctx
            .peers
            .read()
            .map_err(|_| RaftError::InvalidState("target routes unavailable".into()))?
            .route(peer)
            .cloned()
            .ok_or_else(|| RaftError::Transport(format!("target member {peer} has no route")))?;
        ctx.client_pool
            .get_node(&address)
            .await
            .map_err(|error| RaftError::Transport(error.to_string()))
    }

    pub(crate) async fn commit_queued_mount(
        &self,
        parent_zone: &str,
        target_zone: &str,
        operation: Operation,
        report_count: bool,
    ) -> Result<(Receipt, Option<i64>)> {
        let Operation::Transfer { target, change } = operation else {
            return Err(RaftError::InvalidState(
                "mount queue requires a transfer".into(),
            ));
        };
        let dispatch = match self.commit_mount_reference(operation).await {
            Ok(receipt) if !report_count => return Ok((receipt, None)),
            Ok(receipt) => Ok(Some(receipt)),
            Err(error @ RaftError::NotLeader { .. }) => {
                let Some(leader) = self.leader_id().filter(|id| *id != self.id()) else {
                    return Err(error);
                };
                let work =
                    QueuedMountTransfer::from_change(parent_zone, target_zone, target, change);
                self.dispatch_queued_mount(leader, work).await.map(|_| None)
            }
            Err(error) => return Err(error),
        };

        // The target can have committed even when its reply did not arrive.
        let observed = self
            .confirmed_read(|sm| {
                if report_count {
                    Ok(sm
                        .mount_receipt_with_links(operation)?
                        .map(|(r, count)| (r, Some(count))))
                } else {
                    Ok(sm.mount_reference_receipt(operation)?.map(|r| (r, None)))
                }
            })
            .await?;
        let Some((receipt, count)) = observed else {
            dispatch?;
            return Err(RaftError::ProposalOutcomeUnknown(
                "target transfer has no retained decision".into(),
            ));
        };
        if let Ok(Some(committed)) = dispatch {
            if receipt != committed {
                return Err(RaftError::InvalidState(
                    "target receipt disagrees with committed decision".into(),
                ));
            }
        }
        Ok((receipt, count))
    }

    async fn dispatch_queued_mount(&self, leader: u64, work: QueuedMountTransfer) -> Result<()> {
        tokio::time::timeout(
            std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS),
            async {
                let confirmed = self
                    .mount_peer(leader)
                    .await?
                    .apply_queued_mount(work)
                    .await
                    .map_err(|e| RaftError::Transport(e.to_string()))?;
                if !confirmed {
                    return Err(RaftError::ProposalOutcomeUnknown(
                        "original parent queue head has changed".into(),
                    ));
                }
                Ok(())
            },
        )
        .await
        .map_err(|_| {
            RaftError::ProposalOutcomeUnknown(
                "target leader did not answer before the deadline".into(),
            )
        })?
    }
}
