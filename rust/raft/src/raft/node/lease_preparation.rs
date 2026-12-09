//! Prepare the lease reader on the complete configuration of one serving term.

use super::member_preparation::MemberReader;
use super::{
    channel_try_send_err, oneshot, RaftError, RaftMsg, ReplicaPreparationError, Result,
    StateMachine, StorageActivationView, ZoneConsensus, ZoneConsensusDriver,
};

/// All observed members durably prepared their lease readers. The observation
/// belongs to one driver and configuration. A later activation must revalidate it.
#[derive(Debug)]
pub struct PreparedAdvisoryLeaseReaders(StorageActivationView);

impl PreparedAdvisoryLeaseReaders {
    pub fn member_ids(&self) -> Vec<u64> {
        self.0.member_ids()
    }
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Prepare configured members on their authenticated Node channels. A
    /// retry observes a fresh configuration and reuses completed disk upgrades.
    pub async fn prepare_advisory_lease_members(
        &self,
    ) -> std::result::Result<PreparedAdvisoryLeaseReaders, ReplicaPreparationError> {
        let observed = self.storage_activation_view().await?;
        self.prepare_remote_readers(&observed, MemberReader::AdvisoryLease)
            .await?;
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::CompleteLeaseReaderPreparation { observed, tx })
            .map_err(channel_try_send_err)?;
        Ok(rx.await.map_err(|_| RaftError::ChannelClosed)??)
    }

    pub(crate) async fn prepare_advisory_lease_reader(&self, leader: u64, term: u64) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .try_send(RaftMsg::PrepareAdvisoryLeaseReader { leader, term, tx })
            .map_err(channel_try_send_err)?;
        rx.await.map_err(|_| RaftError::ChannelClosed)?
    }
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn complete_lease_reader_preparation(
        &self,
        observed: StorageActivationView,
    ) -> Result<PreparedAdvisoryLeaseReaders> {
        self.validate_storage_activation_view(&observed)?;
        self.prepare_advisory_lease_reader(self.config.id, observed.term)?;
        Ok(PreparedAdvisoryLeaseReaders(observed))
    }

    pub(super) fn prepare_advisory_lease_reader(&self, leader: u64, term: u64) -> Result<()> {
        self.config.membership_policy.require_managed()?;
        let raft = &self.raw_node.raft;
        let log = &raft.raft_log;
        if self.failed
            || leader == 0
            || term == 0
            || term != raft.term
            || leader != raft.leader_id
            || !raft.prs().conf().voters().contains(leader)
            || !self.is_replication_member(self.config.id)
        {
            return Err(RaftError::Config(
                "lease reader preparation requires this member's current leader and term".into(),
            ));
        }
        if log.applied == 0
            || log
                .term(log.applied)
                .map_err(|error| RaftError::Raft(error.to_string()))?
                != term
        {
            return Err(RaftError::Config(
                "lease reader preparation waits for an applied commit in the leader's term".into(),
            ));
        }
        let disk = self.raw_node.store();
        if !disk.advisory_lease_reader_required()? {
            disk.prepare_advisory_lease_reader()?;
        }
        Ok(())
    }
}
