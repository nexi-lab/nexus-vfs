//! Advance a public mount from its immutable journal binding at the parent leader.
use super::ZoneHandle;
use crate::raft::{
    mount_parent::{Operation, RecordedMount, Status},
    mount_references::{Operation as Transfer, Receipt},
    RaftError, Result, StorageActivationView,
};
use crate::zone_op_journal::NamespaceMount;

impl ZoneHandle {
    pub(crate) async fn journaled_mount_result(
        &self,
        id: &str,
        binding: &NamespaceMount,
    ) -> Result<Option<RecordedMount>> {
        self.node
            .confirmed_read(|sm| {
                if !sm
                    .mount_parent_identity()?
                    .is_some_and(|p| p.id == binding.parent && p.zone == binding.zone)
                {
                    return Ok(None);
                }
                sm.recorded_mount(binding.parent, id, &binding.intent)
            })
            .await
    }

    pub(crate) async fn advance_journaled_mount<F, Fut>(
        &self,
        id: &str,
        binding: &NamespaceMount,
        authority: Option<&StorageActivationView>,
        resolve: F,
    ) -> Result<RecordedMount>
    where
        F: FnOnce(String, Transfer) -> Fut,
        Fut: std::future::Future<Output = Result<(Receipt, i64)>>,
    {
        self.qualify_mount_parent(binding.parent, authority).await?;
        let recorded = || {
            self.node
                .confirmed_read(|sm| sm.recorded_mount(binding.parent, id, &binding.intent))
        };
        let mut fact = recorded().await?;
        if fact.is_none() {
            let accepted = self
                .node
                .commit_parent_mount_in(
                    Operation::Accept {
                        parent: binding.parent,
                        operation_id: id.into(),
                        intent: binding.intent.clone(),
                    },
                    authority,
                )
                .await?;
            if matches!(
                accepted.status,
                Status::WrongParent | Status::RequestConflict | Status::Invalid
            ) {
                return Ok(RecordedMount {
                    status: accepted.status,
                    selection: None,
                    links: None,
                });
            }
            fact = recorded().await?;
        }
        let missing = || RaftError::InvalidState("original mount binding is unavailable".into());
        let fact = fact.ok_or_else(missing)?;
        if fact.status != Status::Pending {
            return Ok(fact);
        }
        let selected = fact
            .selection
            .as_ref()
            .ok_or_else(|| RaftError::InvalidState("pending mount has no target".into()))?;
        let head = self
            .node
            .confirmed_read(|sm| sm.pending_mount_transfer(selected.target, &selected.zone))
            .await?;
        let settlement = async {
            if let Some(transfer) = head {
                let (receipt, links) = resolve(selected.zone.clone(), transfer).await?;
                if receipt.operation != transfer || links < 0 {
                    return Err(RaftError::InvalidState(
                        "invalid target mount observation".into(),
                    ));
                }
                self.node
                    .commit_parent_mount_in(Operation::SettleObserved { receipt, links }, authority)
                    .await?;
            }
            Ok(())
        }
        .await;
        // Another reconciler can complete the operation while a transfer reply is lost.
        let result = recorded().await?.ok_or_else(missing)?;
        if result.status == Status::Pending {
            settlement?;
        }
        Ok(result)
    }
}
