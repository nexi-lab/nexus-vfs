//! Native entry point for the physical target's committed mount ledger.
use super::{
    Command, CommandResult, RaftError, Result, StateMachine, StorageProtocol, StorageSubmission,
    ZoneConsensus,
};
use crate::raft::{
    mount_references::{Operation, Receipt},
    MemberReader, MembershipPolicy,
};

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Founding a managed target qualifies all its members. After founding, the
    /// existing voters decide grants and retirement with the ordinary Raft quorum.
    pub async fn commit_mount_reference(&self, operation: Operation) -> Result<Receipt> {
        if operation.adopts_original() {
            return Err(RaftError::UnsupportedOperation(
                "original transfer requires a parent reservation",
            ));
        }
        if operation.enrollment_reader().is_some() {
            return Err(RaftError::UnsupportedOperation(
                "mount enrollment requires its dedicated qualification",
            ));
        }
        if matches!(operation, Operation::PrivateTransfer { .. }) {
            return Err(RaftError::UnsupportedOperation(
                "private transfer requires confirmation from its owner",
            ));
        }
        let configuration = if matches!(operation, Operation::Found { .. })
            && self
                .confirmed_read(StateMachine::needs_mount_founding)
                .await?
            && self.config.membership_policy == MembershipPolicy::Managed
        {
            Some(
                self.prepare_full_member_readers(MemberReader::MountReferences)
                    .await?,
            )
        } else {
            None
        };
        self.submit_mount_reference(operation, configuration).await
    }

    pub(crate) async fn qualify_private_mounts(&self) -> Result<()> {
        self.config.membership_policy.require_managed()?;
        if !MemberReader::PrivateMounts
            .included(self.state_machine.read().await.required_member_readers()?)
        {
            self.select_member_reader(MemberReader::PrivateMounts)
                .await
                .map_err(super::ReplicaPreparationError::before_storage_submission)?;
        }
        Ok(())
    }

    async fn submit_mount_reference(
        &self,
        operation: Operation,
        configuration: Option<super::StorageActivationView>,
    ) -> Result<Receipt> {
        let submission = self
            .enqueue_storage(StorageSubmission {
                command: Command::MountReference(operation),
                protocol: StorageProtocol::MountReferences,
                configuration,
            })
            .await;
        let result = match submission {
            Ok(applied) => applied,
            Err(error) => {
                if matches!(
                    error,
                    RaftError::NotLeader { .. } | RaftError::ProposalSuperseded { .. }
                ) {
                    // This submission was not applied. A fresh operation returns at
                    // once: its caller follows the leader hint, or asks the zone's
                    // next leader. A local hit is the receipt of an earlier attempt
                    // and only selects the readback path; ReadIndex decides its result.
                    if let Ok(state) = self.state_machine.try_read() {
                        if matches!(state.mount_reference_receipt(operation), Ok(None)) {
                            return Err(error);
                        }
                    }
                } else if !error.proposal_outcome_unknown() {
                    return Err(error);
                }
                return match self.read_mount_reference_receipt(operation).await {
                    Ok(Some(receipt)) => Ok(receipt),
                    _ => Err(error),
                };
            }
        };
        if let CommandResult::Value(bytes) = result {
            let receipt: Receipt = bincode::deserialize(&bytes)
                .map_err(|e| RaftError::ProposalOutcomeUnknown(e.to_string()))?;
            if receipt.operation == operation {
                return Ok(receipt);
            }
        }
        Err(RaftError::ProposalOutcomeUnknown(
            "unexpected mount-reference receipt".into(),
        ))
    }

    /// Look up an exact retained decision at a quorum-confirmed read point.
    /// A missing receipt leaves the operation's outcome undetermined.
    pub async fn read_mount_reference_receipt(
        &self,
        operation: Operation,
    ) -> Result<Option<Receipt>> {
        self.confirmed_read(|state| state.mount_reference_receipt(operation))
            .await
    }
}

#[cfg(all(feature = "grpc", has_protos))]
impl ZoneConsensus<crate::raft::FullStateMachine> {
    pub(crate) async fn commit_queued_transfer(
        &self,
        transfer: Operation,
        view: Option<super::StorageActivationView>,
    ) -> Result<Receipt> {
        if let Operation::Transfer { target, change }
        | Operation::PrivateTransfer { target, change, .. } = transfer
        {
            if matches!(
                change.effect,
                crate::raft::mount_references::Effect::Grant { .. }
            ) && self.is_leader()
            {
                self.enable_founding_grants(target, view.as_ref()).await?;
            }
        }
        if transfer.adopts_original() {
            self.config.membership_policy.require_managed()?;
            if !self.is_leader() {
                return Err(RaftError::NotLeader { leader_hint: None });
            }
            let active = self.state_machine.read().await.required_member_readers()?;
            if !MemberReader::OriginalMountTarget.included(active) {
                return Err(RaftError::InvalidState(
                    "target has no original enrollment".into(),
                ));
            }
            for reader in [
                MemberReader::OriginalMountAdoption,
                MemberReader::OriginalMountReconciliation,
            ] {
                if !reader.included(active) {
                    self.select_member_reader(reader)
                        .await
                        .map_err(super::ReplicaPreparationError::before_storage_submission)?;
                }
            }
        }
        self.submit_mount_reference(transfer, view).await
    }

    async fn enable_founding_grants(
        &self,
        target: [u8; 16],
        observed: Option<&super::StorageActivationView>,
    ) -> Result<()> {
        {
            let state = self.state_machine.read().await;
            if state.grant_target()?.is_some()
                || state.volume_identity()? != Some(crate::raft::VolumeIdentity::Identified(target))
            {
                return Ok(());
            }
        }
        let ledger = self
            .prepare_full_member_readers(MemberReader::MountReferences)
            .await?;
        let founding = self
            .prepare_full_member_readers(MemberReader::FoundingMountGrants)
            .await?;
        founding.confirm(&ledger)?;
        if let Some(original) = observed {
            founding.confirm(original)?;
        }
        let receipt = self
            .submit_mount_reference(Operation::EnableFoundingGrants { target }, Some(founding))
            .await?;
        if receipt.decision != crate::raft::mount_references::Decision::Accepted {
            return Err(RaftError::InvalidState(format!(
                "founding volume grant qualification: {:?}",
                receipt.decision
            )));
        }
        Ok(())
    }

    /// A freshly recovered voter holds the local proof needed for a new original
    /// enrollment. Ask Raft to hand leadership to that voter before proposing.
    /// The current leader controls the transfer and catches the voter up first.
    pub(in crate::raft) async fn lead_original_recovery(&self) -> Result<()> {
        if self.is_leader() {
            return Ok(());
        }
        let refused = || RaftError::NotLeader {
            leader_hint: self.leader_hint_addr(),
        };
        if self.is_witness()
            || self.leader_id().is_none()
            || !self.membership().await?.voters.contains(&self.id())
        {
            return Err(refused());
        }
        let mut request = raft::eraftpb::Message::default();
        request.set_msg_type(raft::eraftpb::MessageType::MsgTransferLeader);
        request.from = self.id();
        self.step(request).await?;
        let local = self.clone();
        let elected = tokio::task::spawn_blocking(move || {
            local.wait_for_leader(std::time::Duration::from_secs(30))
        })
        .await
        .map_err(|error| RaftError::InvalidState(error.to_string()))?;
        if elected {
            Ok(())
        } else {
            Err(refused())
        }
    }

    pub(in crate::raft) async fn enroll_original_target(
        &self,
        target: [u8; 16],
        backup: [u8; 32],
    ) -> Result<Receipt> {
        let op = Operation::EnrollOriginal { target, backup };
        let prior = self
            .confirmed_read(|sm| {
                if sm
                    .volume_identity()?
                    .is_some_and(|physical| physical.id() != target)
                {
                    return Err(RaftError::InvalidState(
                        "original target identity differs from the requested enrollment".into(),
                    ));
                }
                sm.mount_reference_receipt(op)
            })
            .await?;
        if let Some(receipt) = prior {
            return Ok(receipt);
        }
        self.lead_original_recovery().await?;
        let original = self
            .prepare_full_member_readers(MemberReader::OriginalMountTarget)
            .await?;
        let membership = self
            .prepare_full_member_readers(MemberReader::MountReferences)
            .await?;
        membership.confirm(&original)?;
        self.submit_mount_reference(op, Some(membership)).await
    }

    pub(crate) fn mount_reference_reader_prepared(&self) -> bool {
        MemberReader::MountReferences.included(
            self.member_reader_mask
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    pub(crate) fn local_mount_target(&self) -> Result<Option<[u8; 16]>> {
        self.state_machine
            .try_read()
            .map_err(|_| RaftError::InvalidState("replica is applying a change".into()))?
            .mount_reference_target()
    }
}
