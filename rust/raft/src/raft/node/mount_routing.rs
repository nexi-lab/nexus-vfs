//! Route journaled parent operations and queued target transfers to the responsible voter.
use super::{RaftError, Result, ZoneConsensus};
use crate::raft::mount_references::{Operation, Receipt};
use crate::raft::FullStateMachine;
use crate::transport::{proto::QueuedMountTransfer, RaftClient};

pub(crate) enum MountSourceRead<T> {
    Local(T),
    DifferentVolume,
    Unconfirmed,
}

/// A mount in the released format enters a group that keeps no mount references.
fn released_mount_source<T>(
    sm: &FullStateMachine,
    read: impl FnOnce(&FullStateMachine) -> Result<T>,
) -> Result<MountSourceRead<T>> {
    if sm.mount_reference_target()?.is_some() {
        return Ok(MountSourceRead::Unconfirmed);
    }
    read(sm).map(MountSourceRead::Local)
}

impl ZoneConsensus<FullStateMachine> {
    pub(crate) async fn mount_peer(&self, peer: u64) -> Result<RaftClient> {
        self.mount_origin(peer, false).await
    }

    pub(crate) async fn mount_origin(&self, peer: u64, private_root: bool) -> Result<RaftClient> {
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
        let client = if private_root {
            ctx.client_pool.get_owner(&address).await
        } else {
            ctx.client_pool.get_node(&address).await
        };
        client.map_err(|error| RaftError::Transport(error.to_string()))
    }

    /// An applied identity is a routing hint. The transfer still requires the
    /// target's committed decision for this physical volume and generation.
    pub(crate) async fn hosts_mount_target(&self, target: [u8; 16]) -> Result<bool> {
        Ok(self
            .with_state_machine(FullStateMachine::physical_volume_id)
            .await?
            == Some(target))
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
        let replica = self.private_mount_origin(parent_zone, target_zone)?;
        let target_operation = match replica {
            Some(replica) => Operation::PrivateTransfer {
                replica,
                target,
                change,
            },
            None => operation,
        };
        // A signed owner is a data learner. Only its target voter may certify a
        // private transfer, even if an unrelated cluster receipt is visible here.
        let local = if replica.is_none() {
            match self.commit_queued_transfer(operation, None).await {
                Ok(receipt) if !report_count => return Ok((receipt, None)),
                Ok(receipt) => Some(receipt),
                Err(RaftError::NotLeader { .. }) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let dispatch = if let Some(receipt) = local {
            Ok(Some(receipt))
        } else {
            let leader = self
                .leader_id()
                .filter(|id| *id != self.id())
                .ok_or(RaftError::NotLeader { leader_hint: None })?;
            let work = QueuedMountTransfer::from_change(parent_zone, target_zone, target, change);
            self.dispatch_queued_mount(leader, work, replica.is_some())
                .await
                .map(|_| None)
        };

        // The target can have committed even when its reply did not arrive.
        let observed = if report_count {
            self.retained_mount_with_links(target_operation)
                .await?
                .map(|(receipt, count)| (receipt, Some(count)))
        } else {
            self.read_mount_reference_receipt(target_operation)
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
        Ok((
            Receipt {
                operation,
                decision: receipt.decision,
            },
            count,
        ))
    }

    /// Read the applied decision and target link count from the same quorum-backed snapshot.
    pub(crate) async fn retained_mount_with_links(
        &self,
        operation: Operation,
    ) -> Result<Option<(Receipt, i64)>> {
        let view = self
            .confirmed_read(FullStateMachine::mount_reference_view)
            .await?;
        tokio::task::spawn_blocking(move || view.receipt_with_links(operation))
            .await
            .map_err(|e| RaftError::ProposalOutcomeUnknown(e.to_string()))?
    }

    /// Check the source grant at one applied, quorum-confirmed point on the target.
    pub(crate) async fn confirms_mount_source(
        &self,
        parent_zone: &str,
        target_zone: &str,
        selected: Option<&crate::raft::mount_parent::SelectedMount>,
    ) -> Result<bool> {
        Ok(self
            .read_mount_source(parent_zone, target_zone, selected, |_| Ok(()))
            .await?
            .is_some())
    }

    /// Read through a published route or report the physical hop that no longer matches.
    pub(crate) async fn read_published_mount<T>(
        &self,
        parent: &str,
        path: &str,
        target: &str,
        selected: Option<&crate::raft::mount_parent::SelectedMount>,
        read: impl FnOnce(&FullStateMachine) -> Result<T>,
    ) -> Result<T> {
        self.read_mount_source(parent, target, selected, read)
            .await?
            .ok_or_else(|| {
                RaftError::InvalidState(format!(
                    "target '{target}' cannot confirm the published mount '{parent}:{path}'"
                ))
            })
    }

    /// Observe this group at the same applied point used to accept the incoming grant.
    pub(crate) async fn read_mount_source<T>(
        &self,
        parent_zone: &str,
        target_zone: &str,
        selected: Option<&crate::raft::mount_parent::SelectedMount>,
        read: impl FnOnce(&FullStateMachine) -> Result<T>,
    ) -> Result<Option<T>> {
        Ok(
            match self
                .locate_mount_source(parent_zone, target_zone, selected, read)
                .await?
            {
                MountSourceRead::Local(value) => Some(value),
                MountSourceRead::DifferentVolume | MountSourceRead::Unconfirmed => None,
            },
        )
    }

    pub(crate) async fn locate_mount_source<T>(
        &self,
        parent_zone: &str,
        target_zone: &str,
        selected: Option<&crate::raft::mount_parent::SelectedMount>,
        read: impl FnOnce(&FullStateMachine) -> Result<T>,
    ) -> Result<MountSourceRead<T>> {
        self.read_selected_source(
            parent_zone,
            target_zone,
            selected.map(|slot| (slot.parent, slot.generation, &slot.target)),
            read,
        )
        .await
    }

    pub(crate) async fn read_selected_source<T>(
        &self,
        parent_zone: &str,
        target_zone: &str,
        selected: Option<(
            crate::raft::mount_parent::Id,
            u64,
            &crate::raft::mount_parent::Selection,
        )>,
        read: impl FnOnce(&FullStateMachine) -> Result<T>,
    ) -> Result<MountSourceRead<T>> {
        let replica = if let Some((_, _, selection)) = selected {
            if selection.zone != target_zone {
                return Ok(MountSourceRead::Unconfirmed);
            }
            self.private_mount_origin(parent_zone, target_zone)?
        } else {
            None
        };
        self.confirmed_read(|sm| {
            let Some((parent, generation, selection)) = selected else {
                return released_mount_source(sm, read);
            };
            match sm.grant_target_state()? {
                Some((id, _)) if id != selection.target => {
                    return Ok(MountSourceRead::DifferentVolume)
                }
                Some((_, true)) if sm.has_mount_grant(parent, generation, replica)? => {}
                None if sm
                    .physical_volume_id()?
                    .is_some_and(|id| id != selection.target) =>
                {
                    return Ok(MountSourceRead::DifferentVolume)
                }
                _ => return Ok(MountSourceRead::Unconfirmed),
            }
            if let Some(lineage) = selection.publication {
                if sm.file_publication_lineage()? != Some(lineage) {
                    return Ok(MountSourceRead::Unconfirmed);
                }
            }
            read(sm).map(MountSourceRead::Local)
        })
        .await
    }

    /// Judge the incoming route of a path walk in this group: a granted route
    /// at the quorum-confirmed point that accepts its grant, a mount in the
    /// released format where this replica has applied.
    pub(crate) async fn route_mount_source<T>(
        &self,
        parent_zone: &str,
        target_zone: &str,
        selected: Option<&crate::raft::mount_parent::SelectedMount>,
        read: impl FnOnce(&FullStateMachine) -> Result<T>,
    ) -> Result<MountSourceRead<T>> {
        if selected.is_some() {
            return self
                .locate_mount_source(parent_zone, target_zone, selected, read)
                .await;
        }
        self.with_state_machine(|sm| released_mount_source(sm, read))
            .await
    }

    fn private_mount_origin(
        &self,
        parent_zone: &str,
        target_zone: &str,
    ) -> Result<Option<std::num::NonZeroU64>> {
        if parent_zone != contracts::ROOT_ZONE_ID
            || contracts::validate_zone_id_for(contracts::ZoneIdUse::TenantCreate, target_zone)
                .is_err()
        {
            return Ok(None);
        }
        let Some(ctx) = &self.forward_ctx else {
            return Ok(None);
        };
        let installed = ctx.client_pool.config().tls.snapshot();
        let Some(tls) = installed
            .config()
            .map_err(|e| RaftError::Transport(e.into()))?
        else {
            return Ok(None);
        };
        let owner = crate::transport::local_mount_replica(tls).map_err(RaftError::Config)?;
        if owner.is_some_and(|id| id.get() != self.id()) {
            return Err(RaftError::Config(
                "mount origin disagrees with local replica".into(),
            ));
        }
        Ok(owner)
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
        self.resolve_queued_on_peer(peer, work).await
    }

    pub(crate) async fn resolve_queued_on_peer(
        &self,
        peer: u64,
        work: QueuedMountTransfer,
    ) -> Result<(Receipt, i64)> {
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

    pub(crate) async fn establish_parent_at_leader(
        &self,
        leader: u64,
        zone: &str,
    ) -> Result<crate::raft::mount_parent::Id> {
        tokio::time::timeout(
            std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS),
            async {
                self.mount_peer(leader)
                    .await?
                    .establish_mount_parent(zone)
                    .await
                    .map_err(|e| RaftError::Transport(e.to_string()))
            },
        )
        .await
        .map_err(|_| RaftError::ProposalOutcomeUnknown("parent establishment timed out".into()))?
    }

    pub(crate) async fn advance_mount_at_leader(
        &self,
        leader: u64,
        zone: &str,
        parent: [u8; 16],
        id: &str,
    ) -> Result<Option<crate::raft::mount_parent::RecordedMount>> {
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
                if !acknowledged.confirmed {
                    return Err(RaftError::ProposalOutcomeUnknown(
                        "parent operation is pending".into(),
                    ));
                }
                acknowledged
                    .recorded_mount
                    .as_deref()
                    .map(bincode::deserialize)
                    .transpose()
                    .map_err(RaftError::from)
            },
        )
        .await
        .map_err(|_| {
            RaftError::ProposalOutcomeUnknown(
                "parent leader did not answer before the deadline".into(),
            )
        })?
    }

    async fn dispatch_queued_mount(
        &self,
        leader: u64,
        work: QueuedMountTransfer,
        private_root: bool,
    ) -> Result<()> {
        tokio::time::timeout(
            std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS),
            async {
                let mut voter = self.mount_peer(leader).await?;
                let confirmed = if private_root {
                    voter.apply_private_root_mount(work).await
                } else {
                    voter.apply_queued_mount(work).await
                }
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
