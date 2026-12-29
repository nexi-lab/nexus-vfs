use super::{recovery, RaftError, RaftMsg, Result, StateMachine, ZoneConsensusDriver};
use crate::raft::StorageReaders;
use raft::Ready;
use std::sync::atomic::Ordering;
use tokio::task::JoinHandle;

struct InstalledApplication {
    formats: Option<InstalledFormats>,
    applied: u64,
}

struct InstalledFormats {
    replica_control_active: bool,
    required_member_readers: u16,
    mount_target_active: bool,
    file_format_active: bool,
}

/// The driver owns this Ready until both durable stores have installed its snapshot.
pub(super) struct InstallingSnapshot {
    ready: Ready,
    worker: JoinHandle<Result<Option<InstalledApplication>>>,
    pub(super) transport_reports: Vec<RaftMsg>,
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) async fn take_installed_ready(&mut self) -> Result<(Ready, Vec<RaftMsg>)> {
        if self.installing_snapshot.is_none() {
            let ready = self.raw_node.ready();
            let snapshot = ready.snapshot();
            if snapshot.is_empty() {
                return Ok((ready, Vec::new()));
            }
            let meta = snapshot.get_metadata();
            let voters = &meta.get_conf_state().voters;
            tracing::info!(
                index = meta.index,
                term = meta.term,
                ?voters,
                voter_count = voters.len(),
                "Applying snapshot from leader"
            );

            let image = snapshot.clone();
            let log = self.raw_node.store().clone();
            let application = self.state_machine.clone();
            let is_witness = self.config.is_witness;
            let policy = self.config.membership_policy;
            let mask = self.member_reader_mask.clone();
            let readers = StorageReaders::for_member(
                self.replica_control_reader_prepared,
                self.member_reader_mask.load(Ordering::Acquire),
            );
            let worker = tokio::task::spawn_blocking(move || {
                let selected = crate::raft::state_machine::snapshot_member_readers(&image.data)?;
                for reader in crate::raft::MemberReader::LOG_CODECS {
                    if !readers.supports(reader) && reader.included(selected) {
                        log.prepare_local_reader(reader)?;
                        mask.fetch_or(reader as u16, Ordering::Release);
                    }
                }
                let readers = StorageReaders::for_member(
                    readers.replica_control,
                    mask.load(Ordering::Acquire),
                );
                log.apply_snapshot(&image)?;
                if image.data.is_empty() && !is_witness {
                    return Ok(None);
                }
                let mut state = application.blocking_write();
                let formats = if image.data.is_empty() {
                    None
                } else {
                    state
                        .restore_snapshot_for_reader(&image.data, policy, readers)
                        .map_err(|e| RaftError::Storage(format!("restore snapshot: {e}")))?;
                    Some(InstalledFormats {
                        replica_control_active: state.replica_control_activation()?.is_some(),
                        required_member_readers: log.membership_reader_baseline()?
                            | state.required_member_readers()?,
                        mount_target_active: state.mount_target_initialized()?,
                        file_format_active: state.file_format_enabled()?,
                    })
                };
                recovery::apply_witness_snapshot_cut(
                    is_witness,
                    &mut *state,
                    image.get_metadata().index,
                )?;
                Ok(Some(InstalledApplication {
                    formats,
                    applied: state.last_applied_index(),
                }))
            });
            self.installing_snapshot = Some(InstallingSnapshot {
                ready,
                worker,
                transport_reports: Vec::new(),
            });
        }

        // A caller can drop its advance future while disk I/O is outstanding.
        // The next advance rejoins the same job before asking RawNode for another Ready.
        let pending = self
            .installing_snapshot
            .as_mut()
            .expect("snapshot install started");
        let result = (&mut pending.worker).await;
        let completed = self
            .installing_snapshot
            .take()
            .expect("finished snapshot install");
        if let Some(state) =
            result.map_err(|e| RaftError::Storage(format!("snapshot worker: {e}")))??
        {
            if let Some(formats) = state.formats {
                self.replica_control_active = formats.replica_control_active;
                self.required_member_readers
                    .store(formats.required_member_readers, Ordering::Release);
                self.mount_target_active = formats.mount_target_active;
                self.file_format_active
                    .store(formats.file_format_active, Ordering::Release);
            }
            self.publish_applied_progress(|| state.applied);
        }
        Ok((completed.ready, completed.transport_reports))
    }
}
