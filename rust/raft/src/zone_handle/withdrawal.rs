//! Withdraw the original physical generation through its elected parent.
use super::ZoneHandle;
use crate::raft::{
    mount_parent::{Disposition, Id, Operation, Outcome, SelectedMount, Status},
    FullStateMachine, RaftError, Result, StorageActivationView, ZoneConsensus, ZoneRaftRegistry,
};
use crate::transport::proto::{
    mount_withdrawal_selection::Action, MountWithdrawalCall, MountWithdrawalSelection,
};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc};
use uuid::Uuid;

/// Only the elected parent may resolve a call while its authorized kernel caller is waiting.
pub(crate) struct WithdrawalCalls {
    store: usize,
    active: Mutex<HashMap<Uuid, MountWithdrawalSelection>>,
}

impl WithdrawalCalls {
    pub(crate) fn for_parent(
        registry: &ZoneRaftRegistry,
        zone: &str,
        parent: &ZoneConsensus<FullStateMachine>,
    ) -> Result<Arc<Self>> {
        registry
            .resident_resource(zone, |node| Self {
                store: node.coherence_id(),
                active: Mutex::default(),
            })
            .filter(|calls| calls.store == parent.coherence_id())
            .ok_or_else(|| RaftError::InvalidState("withdrawal parent changed".into()))
    }

    pub(crate) fn selection(&self, id: &Uuid) -> Option<MountWithdrawalSelection> {
        self.active.lock().get(id).cloned()
    }
}

struct ActiveCall {
    calls: Arc<WithdrawalCalls>,
    id: Uuid,
}

impl Drop for ActiveCall {
    fn drop(&mut self) {
        self.calls.active.lock().remove(&self.id);
    }
}

impl ZoneHandle {
    pub(crate) async fn forward_withdrawal(
        &self,
        registry: &ZoneRaftRegistry,
        leader: u64,
        path: &str,
        selected: &SelectedMount,
        disposition: Disposition,
    ) -> Result<()> {
        let calls = WithdrawalCalls::for_parent(registry, self.zone_id(), &self.node)?;
        let call = ActiveCall {
            calls,
            id: Uuid::now_v7(),
        };
        call.calls.active.lock().insert(
            call.id,
            MountWithdrawalSelection {
                parent_id: selected.parent.to_vec(),
                path: path.into(),
                action: Some(match disposition {
                    Disposition::RestoreDirectory => Action::Generation(selected.generation),
                    Disposition::Unlink => Action::UnlinkGeneration(selected.generation),
                }),
            },
        );
        let request = MountWithdrawalCall {
            parent_zone: self.zone_id().into(),
            call_id: call.id.as_bytes().to_vec(),
        };
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS),
            async {
                self.node
                    .mount_peer(leader)
                    .await?
                    .withdraw_mount(request)
                    .await
                    .map_err(|e| RaftError::Transport(e.to_string()))
            },
        )
        .await;
        // Either side can lose the reply after the target and parent committed.
        if self
            .node
            .confirmed_read(|sm| {
                sm.mount_release_settled(selected.parent, selected.generation, disposition)
            })
            .await?
        {
            return Ok(());
        }
        response.map_err(|_| {
            RaftError::ProposalOutcomeUnknown("parent withdrawal deadline reached".into())
        })??;
        Err(RaftError::ProposalOutcomeUnknown(
            "original release is not visible".into(),
        ))
    }

    pub(crate) async fn finish_withdrawal(
        &self,
        registry: &Arc<ZoneRaftRegistry>,
        path: &str,
        selected: &SelectedMount,
        disposition: Disposition,
        authority: Option<&StorageActivationView>,
        origin: Option<u64>,
    ) -> Result<()> {
        let owner = selected.parent;
        let generation = selected.generation;
        let settled = || {
            self.node
                .confirmed_read(|sm| sm.mount_release_settled(owner, generation, disposition))
        };
        if selected.pending.is_some_and(|kind| kind != disposition) {
            return Err(RaftError::ProposalRejected(
                "another mount removal is pending".into(),
            ));
        }
        if selected.pending.is_none() {
            if !selected.enabled {
                let activation = self
                    .node
                    .commit_parent_mount_in(
                        Operation::EnableWithdrawals { parent: owner },
                        authority,
                    )
                    .await?;
                if activation.status != Status::Founded {
                    return Err(RaftError::InvalidState(format!(
                        "cannot enable mount withdrawal: {:?}",
                        activation.status
                    )));
                }
            }
            let accepted = self
                .node
                .commit_parent_mount_in(
                    match disposition {
                        Disposition::RestoreDirectory => Operation::Withdraw {
                            parent: owner,
                            path: path.into(),
                            generation,
                        },
                        Disposition::Unlink => Operation::Unlink {
                            parent: owner,
                            path: path.into(),
                            generation,
                        },
                    },
                    authority,
                )
                .await;
            match accepted {
                Ok(out) if out.status == Status::Pending => {}
                _ if settled().await? => return Ok(()),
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
            let result = self
                .settle_withdrawal_target(
                    registry,
                    selected.target.target,
                    &selected.target.zone,
                    authority,
                    origin,
                )
                .await;
            if settled().await? {
                return Ok(());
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
    }

    /// Resume the committed parent queue even when its leader does not host the target.
    pub(crate) async fn settle_withdrawal_target(
        &self,
        registry: &Arc<ZoneRaftRegistry>,
        target: Id,
        zone: &str,
        authority: Option<&StorageActivationView>,
        origin: Option<u64>,
    ) -> Result<Option<Outcome>> {
        let zones = registry.clone();
        let name = zone.to_owned();
        let local = tokio::task::spawn_blocking(move || zones.try_get_node(&name))
            .await
            .map_err(|e| RaftError::Storage(e.to_string()))?
            .map_err(|e| RaftError::Transport(e.to_string()))?;
        if let Some(local) = local {
            if local.hosts_mount_target(target).await? {
                return self
                    .settle_mount_with(target, zone, authority, |transfer, reported| {
                        local.commit_queued_mount(self.zone_id(), zone, transfer, reported)
                    })
                    .await;
            }
        }

        // An in-flight caller supplies its current membership view. After a restart
        // ask the current parent members; only a co-host of the original target
        // can resolve its receipt. No location hint outlives this attempt.
        let fresh;
        let view = match authority {
            Some(view) => view,
            None => {
                fresh = self.node.storage_activation_view().await?;
                &fresh
            }
        };
        self.settle_mount_with(target, zone, Some(view), |transfer, reported| async move {
            let members = view.member_ids();
            let candidates = origin
                .into_iter()
                .chain(members.into_iter().filter(|id| Some(*id) != origin));
            let mut last =
                RaftError::InvalidState(format!("no parent member resolved target {zone}"));
            for peer in candidates.filter(|id| *id != self.node.id()) {
                match self
                    .node
                    .resolve_mount_on_peer(peer, self.zone_id(), zone, transfer)
                    .await
                {
                    Ok((receipt, links)) => return Ok((receipt, reported.then_some(links))),
                    Err(error) => last = error,
                }
            }
            Err(last)
        })
        .await
    }
}
