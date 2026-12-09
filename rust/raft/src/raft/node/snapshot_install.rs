use super::{RaftError, RaftMsg, Result, StateMachine, ZoneConsensusDriver};
use raft::Ready;
use tokio::task::JoinHandle;

/// The driver owns this Ready until both durable stores have installed its snapshot.
pub(super) struct InstallingSnapshot {
    ready: Ready,
    worker: JoinHandle<Result<Option<InstalledFormats>>>,
    pub(super) transport_reports: Vec<RaftMsg>,
}

struct InstalledFormats {
    replica_control: bool,
    required_member_readers: u16,
    mount_target: bool,
    files: bool,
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
            let policy = self.config.membership_policy;
            let readers = crate::raft::StorageReaders::for_member(
                self.replica_control_reader_prepared,
                self.member_reader_mask
                    .load(std::sync::atomic::Ordering::Acquire),
            );
            let worker = tokio::task::spawn_blocking(move || {
                log.apply_snapshot(&image)?;
                if image.data.is_empty() {
                    return Ok(None);
                }
                let mut state = application.blocking_write();
                state
                    .restore_snapshot_for_reader(&image.data, policy, readers)
                    .map_err(|e| RaftError::Storage(format!("restore snapshot: {e}")))?;
                Ok(Some(InstalledFormats {
                    replica_control: state.replica_control_activation()?.is_some(),
                    required_member_readers: log.membership_reader_baseline()?
                        | state.required_member_readers()?,
                    mount_target: state.mount_target_initialized()?,
                    files: state.file_format_enabled()?,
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
        let formats = result.map_err(|e| RaftError::Storage(format!("snapshot worker: {e}")))??;
        if let Some(formats) = formats {
            self.replica_control_active = formats.replica_control;
            self.required_member_readers.store(
                formats.required_member_readers,
                std::sync::atomic::Ordering::Release,
            );
            self.mount_target_active = formats.mount_target;
            self.file_format_active
                .store(formats.files, std::sync::atomic::Ordering::Release);
        }
        Ok((completed.ready, completed.transport_reports))
    }
}
