//! Route journal-bound operations between independently placed physical Raft groups.
use super::mount_authority::at_member;
use super::proto::{raft_query::Query, raft_query_response::Result as Value};
use super::MountAuthority;
use crate::raft::ZoneRaftRegistry;
use uuid::Uuid;

impl ZoneRaftRegistry {
    pub(crate) async fn inspect_remote_slot(
        &self,
        zone: &str,
        expected: Uuid,
        release_path: Option<&str>,
    ) -> std::result::Result<crate::zone_runtime::ParentSlot, crate::ZoneRuntimeError> {
        use crate::{zone_runtime::ParentSlot, ZoneRuntimeError::Unavailable};
        let route = MountAuthority::Parent
            .locate(self, zone, expected, self.node_id(), true)
            .await
            .map_err(|e| Unavailable(e.to_string()))?;
        let mut client = at_member(&route, self.shared_tls(), zone.into())
            .await
            .map_err(|e| Unavailable(e.to_string()))?;
        let result = client
            .confirmed_query(
                Query::InspectMountSlot(super::proto::InspectMountSlot {
                    parent_id: expected.as_bytes().to_vec(),
                    release_path: release_path.map(String::from),
                }),
                true,
            )
            .await
            .map_err(|e| Unavailable(e.to_string()))?;
        match result {
            Value::MountSlot(slot) if slot.parent_id == expected.as_bytes() => {
                if slot.missing && release_path.is_some() && slot.generation.is_none() {
                    Ok(ParentSlot::Missing)
                } else if !slot.missing && (slot.generation.is_none() || release_path.is_some()) {
                    Ok(ParentSlot::Selected(*expected.as_bytes(), slot.generation))
                } else {
                    Err(Unavailable("invalid parent slot observation".into()))
                }
            }
            _ => Err(Unavailable(
                "original parent did not confirm the mount slot".into(),
            )),
        }
    }

    pub(crate) async fn advance_remote_namespace(
        &self,
        id: &str,
        binding: &crate::zone_op_journal::NamespaceMount,
    ) -> crate::raft::Result<super::proto::queued_mount_confirmation::Decision> {
        use crate::raft::RaftError;
        let route = MountAuthority::Parent
            .locate(
                self,
                &binding.zone,
                Uuid::from_bytes(binding.parent),
                self.node_id(),
                true,
            )
            .await
            .map_err(|e| RaftError::Transport(e.to_string()))?;
        let control = self
            .try_get_node(contracts::CONTROL_ZONE_ID)
            .map_err(|e| RaftError::Transport(e.to_string()))?
            .ok_or_else(|| RaftError::Transport("control group unavailable".into()))?;
        control
            .advance_mount_at_leader(route.id, &binding.zone, binding.parent, id)
            .await?
            .ok_or_else(|| {
                RaftError::ProposalOutcomeUnknown(
                    "parent did not return a retained decision".into(),
                )
            })
    }

    /// A journal-bound parent resolves the queued head with the exact target leader.
    pub(crate) async fn resolve_journaled_transfer(
        &self,
        id: &str,
        parent_zone: &str,
        zone: &str,
        operation: crate::raft::mount_references::Operation,
    ) -> crate::raft::Result<(crate::raft::mount_references::Receipt, i64)> {
        use crate::raft::{mount_references::Operation, RaftError};
        let Operation::Transfer { target, change } = operation else {
            return Err(RaftError::InvalidState(
                "expected a queued mount transfer".into(),
            ));
        };
        // A node may host another volume under this name. Only the selected
        // physical group can issue a decision for this parent queue.
        if let Some(local) = self
            .try_get_node(zone)
            .map_err(|e| RaftError::Transport(e.to_string()))?
        {
            let observed = local
                .with_state_machine(|sm| sm.mount_reference_target())
                .await?;
            if observed == Some(target) {
                return local
                    .resolve_public_mount(parent_zone, zone, operation)
                    .await;
            }
        }
        let route = MountAuthority::Target
            .locate(self, zone, Uuid::from_bytes(target), self.node_id(), true)
            .await
            .map_err(|e| RaftError::Transport(e.to_string()))?;
        let control = self
            .try_get_node(contracts::CONTROL_ZONE_ID)
            .map_err(|e| RaftError::Transport(e.to_string()))?
            .ok_or_else(|| RaftError::Transport("control group unavailable".into()))?;
        let mut work =
            super::proto::QueuedMountTransfer::from_change(parent_zone, zone, target, change);
        work.journal_operation_id = Some(id.into());
        control.resolve_queued_on_peer(route.id, work).await
    }
}
