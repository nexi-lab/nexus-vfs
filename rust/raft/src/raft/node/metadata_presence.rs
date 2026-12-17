//! Admission of create-only metadata comparisons on the owning leader.

use super::*;
use crate::raft::MembershipPolicy;

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    pub(super) async fn submit_metadata_create(
        &self,
        command: &Command,
        deadline: tokio::time::Instant,
    ) -> Result<oneshot::Receiver<Result<CommandResult>>> {
        if !self.is_leader() {
            return Err(RaftError::NotLeader {
                leader_hint: self.leader_hint_addr(),
            });
        }
        tokio::time::timeout_at(deadline, self.prepare_metadata_presence())
            .await
            .map_err(|_| {
                RaftError::ProposalRejected("metadata reader preparation timed out".into())
            })?
            .map_err(RaftError::before_storage_submission)?;
        self.submit_storage(StorageSubmission {
            protocol: StorageProtocol::MetadataPresence,
            command: command.clone(),
            configuration: None,
        })
    }

    async fn prepare_metadata_presence(&self) -> Result<()> {
        let reader = MemberReader::MetadataPresence;
        // Wide readers cannot enter the legacy per-disk membership baseline. In a
        // managed group this bit is published by apply or snapshot installation.
        let fixed = self.config.membership_policy == MembershipPolicy::FixedLocal;
        let selected = if fixed {
            &self.member_reader_mask
        } else {
            &self.required_member_readers
        };
        if reader.included(selected.load(Ordering::Acquire)) {
            return Ok(());
        }
        let _preparing = self.metadata_reader_preparation.lock().await;
        if reader.included(selected.load(Ordering::Acquire)) {
            return Ok(());
        }
        if fixed {
            return self.prepare_reader_store(reader, true).await;
        }
        #[cfg(all(feature = "grpc", has_protos))]
        {
            self.select_member_reader(reader)
                .await
                .map(|_| ())
                .map_err(ReplicaPreparationError::before_storage_submission)
        }
        #[cfg(not(all(feature = "grpc", has_protos)))]
        {
            let observed = self.storage_activation_view().await?;
            if observed.member_ids() != [self.id()] {
                return Err(RaftError::UnsupportedOperation(
                    "storage member preparation requires authenticated transport",
                ));
            }
            self.applied_read_barrier().await?;
            self.prepare_reader_store(reader, true).await?;
            let receipt = self.submit_storage(StorageSubmission {
                protocol: StorageProtocol::MemberReaders,
                command: Command::RequireMemberReader(reader),
                configuration: Some(observed),
            })?;
            match receipt.await.map_err(|_| RaftError::ChannelClosed)?? {
                CommandResult::Success => Ok(()),
                _ => Err(RaftError::ProposalRejected(
                    "metadata reader selection failed".into(),
                )),
            }
        }
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// Only a Ready accepted by raft-rs can change the local log format. An obsolete
    /// AppendEntries or a capability observation leaves a previously flat disk alone.
    pub(super) fn prepare_metadata_log(&mut self, entries: &[Entry]) -> Result<()> {
        let reader = MemberReader::MetadataPresence;
        if !reader.included(self.member_reader_mask.load(Ordering::Acquire)) {
            static SELECTION: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
                bincode::serialize(&Command::RequireMemberReader(
                    MemberReader::MetadataPresence,
                ))
                .expect("fixed membership command is serializable")
            });
            if entries.iter().any(|entry| {
                entry.get_entry_type() == EntryType::EntryNormal
                    && entry.data.get(8..) == Some(SELECTION.as_slice())
            }) {
                self.prepare_reader_store(reader, true)?;
            }
        }
        Ok(())
    }
}
