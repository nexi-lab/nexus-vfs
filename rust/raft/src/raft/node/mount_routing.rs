//! Route journaled parent operations and queued target transfers to the responsible voter.
use super::{RaftError, Result, ZoneConsensus};
use crate::raft::mount_references::{Operation, Receipt};
use crate::raft::FullStateMachine;
use crate::transport::{proto::QueuedMountTransfer, RaftClient};

impl ZoneConsensus<FullStateMachine> {
    pub(crate) async fn mount_peer(&self, peer: u64) -> Result<RaftClient> {
        let ctx = self
            .forward_ctx
            .as_ref()
            .ok_or_else(|| RaftError::Transport("zone has no peer transport".into()))?;
        let address = ctx
            .peers
            .read()
            .map_err(|_| RaftError::InvalidState("zone routes unavailable".into()))?
            .member_address(peer)
            .ok_or_else(|| RaftError::Transport(format!("zone member {peer} has no route")))?;
        ctx.client_pool
            .get_node(&address)
            .await
            .map_err(|error| RaftError::Transport(error.to_string()))
    }

    pub(crate) async fn resolve_public_mount(
        &self,
        parent: &str,
        zone: &str,
        transfer: Operation,
    ) -> Result<(Receipt, i64)> {
        let (receipt, links) = self
            .commit_queued_mount(parent, zone, transfer, true)
            .await?;
        Ok((
            receipt,
            links.ok_or_else(|| RaftError::InvalidState("missing target mount count".into()))?,
        ))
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
        let observed = if report_count {
            let view = self
                .confirmed_read(FullStateMachine::mount_reference_view)
                .await?;
            tokio::task::spawn_blocking(move || view.receipt_with_links(operation))
                .await
                .map_err(|e| RaftError::ProposalOutcomeUnknown(e.to_string()))??
                .map(|(receipt, count)| (receipt, Some(count)))
        } else {
            self.read_mount_reference_receipt(operation)
                .await?
                .map(|r| (r, None))
        };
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

    pub(crate) async fn resolve_mount_on_peer(
        &self,
        peer: u64,
        parent: &str,
        zone: &str,
        operation: Operation,
    ) -> Result<(Receipt, i64)> {
        let Operation::Transfer { target, change } = operation else {
            return Err(RaftError::InvalidState(
                "expected a queued mount transfer".into(),
            ));
        };
        let work = QueuedMountTransfer::from_change(parent, zone, target, change);
        let observation = self
            .mount_peer(peer)
            .await?
            .resolve_mount_target(work)
            .await
            .map_err(|error| RaftError::Transport(error.to_string()))?;
        let links = observation
            .links
            .ok_or_else(|| RaftError::InvalidState("target count absent".into()))?;
        Ok((bincode::deserialize(&observation.receipt)?, links))
    }

    pub(crate) async fn advance_mount_at_leader(
        &self,
        leader: u64,
        zone: &str,
        parent: [u8; 16],
        id: &str,
    ) -> Result<()> {
        tokio::time::timeout(
            std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS),
            async {
                let acknowledged = self
                    .mount_peer(leader)
                    .await?
                    .advance_journaled_mount(crate::transport::proto::JournaledMountRequest {
                        parent_zone: zone.into(),
                        parent_id: parent.to_vec(),
                        operation_id: id.into(),
                    })
                    .await
                    .map_err(|e| RaftError::Transport(e.to_string()))?;
                if !acknowledged {
                    return Err(RaftError::ProposalOutcomeUnknown(
                        "parent operation is pending".into(),
                    ));
                }
                Ok(())
            },
        )
        .await
        .map_err(|_| {
            RaftError::ProposalOutcomeUnknown(
                "parent leader did not answer before the deadline".into(),
            )
        })?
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
