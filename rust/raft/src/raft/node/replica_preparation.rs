//! Authenticated preparation of one owning leader's complete member set.

use super::{
    channel_try_send_err, oneshot, RaftError, Result, StateMachine, StorageActivationView,
    ZoneConsensus, ZoneConsensusDriver,
};

/// Every member in the original configuration acknowledged the required wire
/// protocol, and its owning driver revalidated that configuration afterward.
///
/// This process-local observation is bound to a driver incarnation, term and
/// membership epoch. Activation must consume and recheck the original view at
/// submission. Local preparation is durable; this value grants no storage or
/// membership authority and has no serialized representation.
#[derive(Debug)]
pub struct PreparedReplicaControl {
    view: StorageActivationView,
}

/// Preserve the actual consensus or authenticated peer failure at preparation.
#[derive(Debug, thiserror::Error)]
pub enum ReplicaPreparationError {
    #[error(transparent)]
    Consensus(#[from] RaftError),
    #[error("storage reader preparation for member {member}: {error}")]
    Member {
        member: u64,
        #[source]
        error: Box<crate::transport::TransportError>,
    },
}

impl ReplicaPreparationError {
    pub(super) fn before_storage_submission(self) -> RaftError {
        match self {
            Self::Consensus(error) => error.before_storage_submission(),
            Self::Member { .. } => RaftError::ProposalRejected(self.to_string()),
        }
    }
}

enum ReaderPreparation {
    ReplicaControl,
    FullMember(crate::raft::MemberReader),
}

impl PreparedReplicaControl {
    /// The complete configured member set, including learners and witnesses.
    pub fn member_ids(&self) -> Vec<u64> {
        self.view.member_ids()
    }
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Confirm this leader and configuration before requesting a durable change
    /// to another member's disk. A term or roster change across ReadIndex
    /// invalidates the original observation.
    pub(super) async fn confirmed_preparation_view(&self) -> Result<StorageActivationView> {
        super::bounded_replica_read(async {
            let before = self.storage_activation_view().await?;
            self.applied_read_barrier().await?;
            let after = self.storage_activation_view().await?;
            after.confirm(&before)?;
            Ok(after)
        })
        .await
    }

    /// Prepare all members from one driver-owned configuration observation.
    ///
    /// Routes and exact Node channels come from this handle's existing zone
    /// transport. Each remote must explicitly acknowledge the required protocol.
    /// A failure preserves any completed local preparation; retries observe a
    /// fresh configuration and repeat the idempotent preparation operation.
    pub async fn prepare_replica_control_members(
        &self,
    ) -> std::result::Result<PreparedReplicaControl, ReplicaPreparationError> {
        let observed = self
            .prepare_reader_members(ReaderPreparation::ReplicaControl)
            .await?;
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(super::RaftMsg::CompleteReplicaControlPreparation { observed, tx })
            .map_err(channel_try_send_err)?;
        Ok(rx.await.map_err(|_| RaftError::ChannelClosed)??)
    }

    /// Prepare every configured target member, then commit the group's reader
    /// requirement. A repeat checks the current disks and returns the member IDs.
    /// Target founding has its own Raft operation.
    pub async fn prepare_mount_reference_members(
        &self,
    ) -> std::result::Result<Vec<u64>, ReplicaPreparationError> {
        self.select_member_reader(crate::raft::MemberReader::MountReferences)
            .await
    }

    pub(crate) fn zone_operation_reader_selected(&self) -> bool {
        crate::raft::MemberReader::ZoneOperations.included(
            self.required_member_readers
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    pub(crate) async fn ensure_zone_operation_reader(&self) -> Result<()> {
        if self.zone_operation_reader_selected() {
            return Ok(());
        }
        self.propose(super::Command::RequireMemberReader(
            crate::raft::MemberReader::ZoneOperations,
        ))
        .await
        .map(|_| ())
    }

    pub(super) async fn select_zone_operation_reader_here(&self) -> Result<()> {
        let _selection = self.journal_selection.lock().await;
        if self.zone_operation_reader_selected() {
            return Ok(());
        }
        let reader = crate::raft::MemberReader::ZoneOperations;
        if self.config.membership_policy == crate::raft::MembershipPolicy::Managed {
            self.select_member_reader(reader)
                .await
                .map_err(ReplicaPreparationError::before_storage_submission)?;
        } else {
            self.prepare_reader_store(reader, true).await?;
            let result = self
                .enqueue_storage(super::StorageSubmission {
                    command: super::Command::RequireMemberReader(reader),
                    protocol: super::StorageProtocol::MemberReaders,
                    configuration: None,
                })
                .await?;
            if !matches!(result, super::CommandResult::Success) {
                return Err(RaftError::ProposalOutcomeUnknown(
                    "zone journal reader selection failed".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn select_member_reader(
        &self,
        reader: crate::raft::MemberReader,
    ) -> std::result::Result<Vec<u64>, ReplicaPreparationError> {
        let observed = self
            .prepare_reader_members(ReaderPreparation::FullMember(reader))
            .await?;
        let ids = observed.member_ids();
        if reader.included(self.state_machine.read().await.required_member_readers()?) {
            self.storage_activation_view().await?.confirm(&observed)?;
            return Ok(ids);
        }
        let selected = self
            .enqueue_storage(super::StorageSubmission {
                command: super::Command::RequireMemberReader(reader),
                protocol: super::StorageProtocol::MemberReaders,
                configuration: Some(observed),
            })
            .await?;
        if !matches!(selected, super::CommandResult::Success) {
            return Err(RaftError::ProposalOutcomeUnknown(
                "unexpected membership selection receipt".into(),
            )
            .into());
        }
        Ok(ids)
    }

    pub(super) async fn prepare_full_member_readers(
        &self,
        reader: crate::raft::MemberReader,
    ) -> Result<StorageActivationView> {
        self.prepare_reader_members(ReaderPreparation::FullMember(reader))
            .await
            .map_err(ReplicaPreparationError::before_storage_submission)
    }

    pub async fn enable_file_format(&self) -> Result<super::CommandResult> {
        if self
            .file_format_active
            .load(std::sync::atomic::Ordering::Acquire)
            && self
                .read_linearizable(|sm| sm.file_format_enabled())
                .await??
        {
            return Ok(super::CommandResult::Success);
        }
        let observed = self
            .prepare_full_member_readers(crate::raft::MemberReader::Files)
            .await?;
        self.enqueue_storage(super::StorageSubmission {
            protocol: super::StorageProtocol::Files,
            command: super::Command::EnableFileFormat,
            configuration: Some(observed),
        })
        .await
    }

    async fn prepare_reader_members(
        &self,
        reader: ReaderPreparation,
    ) -> std::result::Result<StorageActivationView, ReplicaPreparationError> {
        let observed = self.confirmed_preparation_view().await?;
        let members = observed.member_ids();
        let mut remote = Vec::new();
        // Resolve the original set before making any preparation request. Peer
        // routes may include stale or unconfigured nodes; they never define the
        // member set or qualify a missing member by substitution.
        for member in members {
            if member == self.id() {
                continue;
            }
            let context = self.forward_ctx.as_ref().ok_or_else(|| {
                RaftError::Config("member preparation requires the owning zone transport".into())
            })?;
            let address = context
                .peers
                .read()
                .map_err(|_| RaftError::Config("zone peer routes are unavailable".into()))?
                .member_address(member)
                .ok_or_else(|| {
                    RaftError::Config(format!("configured member {member} has no route"))
                })?;
            remote.push(address);
        }
        if let Some(context) = &self.forward_ctx {
            for address in remote {
                let data_learner = matches!(reader, ReaderPreparation::FullMember(_))
                    && observed.data_learner(&context.zone_id, address.id, None);
                let mut client = context
                    .client_pool
                    .storage_recipient(&address, data_learner)
                    .await
                    .map_err(|error| ReplicaPreparationError::Member {
                        member: address.id,
                        error: Box::new(error),
                    })?;
                match reader {
                    ReaderPreparation::ReplicaControl => {
                        client
                            .prepare_replica_control_transport(&context.zone_id)
                            .await
                    }
                    ReaderPreparation::FullMember(domain) => {
                        client
                            .prepare_local_reader_for(&context.zone_id, domain, None)
                            .await
                    }
                }
                .map_err(|error| ReplicaPreparationError::Member {
                    member: address.id,
                    error: Box::new(error),
                })?;
            }
        }
        match reader {
            ReaderPreparation::ReplicaControl => self.prepare_replica_control_reader().await?,
            ReaderPreparation::FullMember(domain) => {
                self.prepare_reader_store(domain, true).await?
            }
        }
        Ok(observed)
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn complete_replica_control_preparation(
        &self,
        observed: StorageActivationView,
    ) -> Result<PreparedReplicaControl> {
        self.validate_storage_activation_view(&observed)?;
        if !self.replica_control_reader_prepared {
            return Err(RaftError::InvalidState(
                "local replica-control reader has not prepared".into(),
            ));
        }
        Ok(PreparedReplicaControl { view: observed })
    }
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Commit activation using the original complete-member observation.
    ///
    /// A returned fact identifies the original committed operation, which can
    /// differ from this request after a competing activation. On uncertainty,
    /// read the existing fact through `read_linearizable`; retain this request.
    pub async fn activate_replica_control(
        &self,
        prepared: PreparedReplicaControl,
        operation_id: String,
    ) -> Result<crate::raft::ReplicaControlActivation> {
        crate::raft::state_machine::validate_replica_activation_operation(&operation_id)?;
        let (tx, receiver) = oneshot::channel();
        self.msg_tx
            .try_send(super::RaftMsg::ActivateReplicaControl {
                prepared,
                operation_id,
                tx,
            })
            .map_err(channel_try_send_err)?;
        match super::storage_activation::await_storage_commit(receiver).await? {
            super::CommandResult::Value(bytes) => bincode::deserialize(&bytes)
                .map_err(|error| RaftError::ProposalOutcomeUnknown(error.to_string())),
            other => Err(RaftError::ProposalOutcomeUnknown(format!(
                "activation result: {other:?}"
            ))),
        }
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn submit_replica_activation(
        &mut self,
        prepared: PreparedReplicaControl,
        operation_id: String,
        tx: oneshot::Sender<Result<super::CommandResult>>,
    ) {
        let admitted = self
            .validate_storage_activation_view(&prepared.view)
            .and_then(|()| {
                if self.replica_control_reader_prepared {
                    Ok(())
                } else {
                    Err(RaftError::InvalidState(
                        "local replica-control reader has not prepared".into(),
                    ))
                }
            })
            .and_then(|()| {
                crate::raft::state_machine::validate_replica_activation_operation(&operation_id)
            });
        if let Err(error) = admitted {
            let _ = tx.send(Err(error.before_storage_submission()));
            return;
        }
        let command = crate::raft::Command::ActivateReplicaControl { operation_id };
        match bincode::serialize(&command) {
            Ok(data) => self.propose_data(data, tx),
            Err(error) => {
                let _ = tx.send(Err(RaftError::ProposalRejected(error.to_string())));
            }
        }
    }
}
