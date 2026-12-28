//! Admission of data-log codecs on the owning leader.

use super::*;
use crate::raft::MembershipPolicy;

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    pub(super) async fn submit_log_command(
        &self,
        reader: MemberReader,
        command: &Command,
        deadline: tokio::time::Instant,
    ) -> Result<oneshot::Receiver<Result<CommandResult>>> {
        if !self.is_leader() {
            return Err(RaftError::NotLeader {
                leader_hint: self.leader_hint_addr(),
            });
        }
        tokio::time::timeout_at(deadline, self.prepare_log_reader(reader))
            .await
            .map_err(|_| {
                RaftError::ProposalRejected(format!("{reader:?} reader preparation timed out"))
            })?
            .map_err(RaftError::before_storage_submission)?;
        self.submit_storage(StorageSubmission {
            protocol: StorageProtocol::LogCodec(reader),
            command: command.clone(),
            configuration: None,
        })
    }

    async fn prepare_log_reader(&self, reader: MemberReader) -> Result<()> {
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
                _ => Err(RaftError::ProposalRejected(format!(
                    "{reader:?} reader selection failed"
                ))),
            }
        }
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// Only a Ready accepted by raft-rs can change the local log format. An obsolete
    /// AppendEntries or a capability observation leaves a previously flat disk alone.
    pub(super) fn prepare_metadata_log(&mut self, entries: &[Entry]) -> Result<()> {
        static SELECTIONS: std::sync::LazyLock<Vec<(MemberReader, Vec<u8>)>> =
            std::sync::LazyLock::new(|| {
                MemberReader::LOG_CODECS
                    .into_iter()
                    .map(|reader| {
                        let bytes = bincode::serialize(&Command::RequireMemberReader(reader))
                            .expect("fixed membership command is serializable");
                        (reader, bytes)
                    })
                    .collect()
            });
        for &(reader, ref selection) in SELECTIONS.iter() {
            if reader.included(self.member_reader_mask.load(Ordering::Acquire)) {
                continue;
            }
            if entries.iter().any(|entry| {
                entry.get_entry_type() == EntryType::EntryNormal
                    && entry.data.get(8..) == Some(selection.as_slice())
            }) {
                self.prepare_reader_store(reader, true)?;
            }
        }
        Ok(())
    }
}
