//! Order a zone operation against the applied prefix while writing its original row format.
use super::{
    channel_try_send_err, oneshot, Command, CommandResult, RaftError, RaftMsg, Result,
    StateMachine, ZoneConsensus, ZoneConsensusDriver,
};
use crate::raft::FullStateMachine;
use crate::zone_op_journal::{JournalRecord, JournalUpdate};
use tokio::time::Instant;

#[derive(Debug)]
pub enum Admission {
    Recheck(u64),
    Submitted(oneshot::Receiver<Result<CommandResult>>),
}

/// A decision held against the row it would replace.
enum Judged {
    /// The row already settles the decision.
    Settled(Vec<u8>),
    /// The row the decision leaves, and the applied index it was read at.
    Replaces { index: u64, value: Vec<u8> },
}

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    pub(super) fn append_zone_decision(
        &mut self,
        term: u64,
        index: u64,
        key: String,
        value: Vec<u8>,
        tx: oneshot::Sender<Result<Admission>>,
    ) {
        if tx.is_closed() {
            return;
        }
        if !self.is_leader() {
            let _ = tx.send(Err(RaftError::NotLeader { leader_hint: None }));
            return;
        }
        let raft = &self.raw_node.raft;
        let tail = raft.raft_log.last_index();
        if raft.term != term {
            let _ = tx.send(Ok(Admission::Recheck(tail)));
            return;
        }
        // A new term can inherit undecided rows from a previous leader. Once
        // its initial prefix is covered, only this admission path can replace
        // an existing journal row. Unrelated proposals need not drain.
        let required = match self.zone_decision_prefix {
            Some((observed_term, required)) if observed_term == term => required,
            _ => {
                self.zone_decision_prefix = Some((term, tail));
                tail
            }
        };
        if index < required {
            let _ = tx.send(Ok(Admission::Recheck(required)));
            return;
        }
        let command = Command::PutControlState {
            namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
            key,
            value,
            if_absent: false,
        };
        let (reply, committed) = oneshot::channel();
        self.propose_command(&command, reply);
        self.zone_decision_prefix = Some((term, self.raw_node.raft.raft_log.last_index()));
        let _ = tx.send(Ok(Admission::Submitted(committed)));
    }
}

impl ZoneConsensus<FullStateMachine> {
    pub(crate) async fn decide_zone_operation(
        &self,
        id: &str,
        update: JournalUpdate<'_>,
    ) -> Result<CommandResult> {
        let deadline =
            Instant::now() + std::time::Duration::from_secs(super::PROPOSAL_TIMEOUT_SECS);
        match self
            .decide_zone_operation_here(id, update, deadline, Some(self.id()), None)
            .await
        {
            Err(RaftError::NotLeader { .. }) => {}
            result => return result,
        }
        let Some(ctx) = &self.forward_ctx else {
            return Err(RaftError::NotLeader {
                leader_hint: self.leader_hint_addr(),
            });
        };
        let _demand = self.leader_demand.hold();
        let committed = crate::raft::proposal::retry_leader_refusals(
            deadline,
            || self.leader_id(),
            |leader| async move {
                let leader = leader.ok_or(RaftError::NotLeader { leader_hint: None })?;
                if leader == self.id() {
                    let result = self
                        .decide_zone_operation_here(id, update, deadline, Some(self.id()), None)
                        .await?;
                    return Ok(crate::raft::proposal::Committed {
                        result,
                        index: Some(self.applied_index()),
                    });
                }
                let endpoint = ctx
                    .peers
                    .read()
                    .unwrap()
                    .route(leader)
                    .cloned()
                    .ok_or(RaftError::NotLeader { leader_hint: None })?;
                let decided = crate::transport::forward_zone_operation(
                    &ctx.client_pool,
                    &endpoint,
                    &ctx.zone_id,
                    id,
                    update,
                    deadline,
                    &ctx.cached_api_client,
                )
                .await?;
                match decided {
                    Some(committed) => Ok(committed),
                    None => {
                        self.forward_released_row(ctx, &endpoint, id, update, deadline)
                            .await
                    }
                }
            },
        )
        .await?;
        let result = self.applied_here(committed, deadline).await?;
        match update {
            JournalUpdate::Claim(_) => self.claim_outcome(id, result).await,
            _ => Ok(result),
        }
    }

    /// Settle `update` through a leader of the previous release. That
    /// release orders journal rows and judges none. The row is therefore
    /// judged here, at a read the leader's quorum confirms, and sent the way
    /// that release sends it: a claim as an insert, every other update as
    /// the row it leaves.
    async fn forward_released_row(
        &self,
        ctx: &super::ForwardContext,
        leader: &crate::transport::NodeAddress,
        id: &str,
        update: JournalUpdate<'_>,
        deadline: Instant,
    ) -> Result<crate::raft::proposal::Committed> {
        let (value, if_absent) = match update {
            JournalUpdate::Claim(bytes) => (bytes.to_vec(), true),
            decision => {
                let judged = self
                    .judge_zone_decision(id, decision, deadline, Some(self.id()), None)
                    .await?;
                match judged {
                    Judged::Settled(row) => {
                        return Ok(crate::raft::proposal::Committed {
                            result: CommandResult::Value(row),
                            index: Some(self.applied_index()),
                        })
                    }
                    Judged::Replaces { value, .. } => (value, false),
                }
            }
        };
        let row = Command::PutControlState {
            namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
            key: id.into(),
            value,
            if_absent,
        };
        crate::transport::forward_propose(
            &ctx.client_pool,
            leader,
            &row,
            &ctx.zone_id,
            deadline,
            &ctx.cached_api_client,
        )
        .await
    }

    /// A claim that found its operation taken answers with the row that
    /// took it.
    async fn claim_outcome(&self, id: &str, result: CommandResult) -> Result<CommandResult> {
        let CommandResult::Error(reason) = result else {
            return Ok(result);
        };
        let existing = self
            .with_state_machine(|sm| sm.get_control_state(contracts::CONTROL_NS_ZONE_OPS, id))
            .await?;
        existing
            .map(CommandResult::Value)
            .ok_or(RaftError::InvalidState(reason))
    }

    /// Read the row of `id` at a quorum-confirmed point and apply `update`
    /// to it.
    async fn judge_zone_decision(
        &self,
        id: &str,
        update: JournalUpdate<'_>,
        deadline: Instant,
        caller: Option<u64>,
        expected: Option<&JournalRecord>,
    ) -> Result<Judged> {
        let (index, row) = tokio::time::timeout_at(
            deadline,
            self.read_linearizable(|sm| {
                (
                    sm.last_applied_index(),
                    sm.get_control_state(contracts::CONTROL_NS_ZONE_OPS, id),
                )
            }),
        )
        .await
        .map_err(|_| RaftError::ProposalRejected("zone journal read timed out".into()))??;
        let bytes =
            row?.ok_or_else(|| RaftError::InvalidState(format!("missing zone operation '{id}'")))?;
        let mut record: JournalRecord =
            serde_json::from_slice(&bytes).map_err(|e| RaftError::InvalidState(e.to_string()))?;
        record.require_membership_executor(caller)?;
        if record.operation_id != id
            || expected.is_some_and(|claim| {
                !claim.matches(id, &record.kind, &record.zone_id, record.payload_hash())
            })
        {
            return Err(RaftError::InvalidState(format!(
                "zone operation '{id}' has a different identity"
            )));
        }
        if !record.apply_decision(update)? {
            return Ok(Judged::Settled(bytes));
        }
        let value =
            serde_json::to_vec(&record).map_err(|e| RaftError::Serialization(e.to_string()))?;
        Ok(Judged::Replaces { index, value })
    }

    pub(crate) async fn decide_zone_operation_here(
        &self,
        id: &str,
        update: JournalUpdate<'_>,
        deadline: Instant,
        caller: Option<u64>,
        expected: Option<&JournalRecord>,
    ) -> Result<CommandResult> {
        loop {
            if Instant::now() >= deadline {
                return Err(RaftError::ProposalRejected(
                    "zone journal observation expired".into(),
                ));
            }
            if !self.is_leader() {
                return Err(RaftError::NotLeader {
                    leader_hint: self.leader_hint_addr(),
                });
            }
            if let JournalUpdate::Claim(bytes) = update {
                let proposed: JournalRecord =
                    serde_json::from_slice(bytes).map_err(|e| RaftError::Config(e.to_string()))?;
                use crate::zone_op_journal::{STATUS_PENDING, STATUS_REJECTED};
                proposed.require_membership_executor(caller)?;
                let initial = matches!(
                    (proposed.status.as_str(), &proposed.error),
                    (STATUS_PENDING, None) | (STATUS_REJECTED, Some(_))
                );
                if proposed.operation_id != id || proposed.receipt.is_some() || !initial {
                    return Err(RaftError::ProposalRejected(
                        "invalid zone operation claim".into(),
                    ));
                }
                let put = Command::PutControlState {
                    namespace: contracts::CONTROL_NS_ZONE_OPS.into(),
                    key: id.into(),
                    value: bytes.to_vec(),
                    if_absent: true,
                };
                let result = self.propose_as_leader(&put, deadline).await?;
                return self.claim_outcome(id, result).await;
            }
            let term = self.term();
            let judged = self
                .judge_zone_decision(id, update, deadline, caller, expected)
                .await?;
            let (index, value) = match judged {
                Judged::Settled(row) => return Ok(CommandResult::Value(row)),
                Judged::Replaces { index, value } => (index, value),
            };
            let (tx, rx) = oneshot::channel();
            self.msg_tx
                .try_send(RaftMsg::AppendZoneDecision {
                    term,
                    index,
                    key: id.into(),
                    value,
                    tx,
                })
                .map_err(channel_try_send_err)?;
            let admission = tokio::time::timeout_at(deadline, rx)
                .await
                .map_err(|_| RaftError::Timeout(super::PROPOSAL_TIMEOUT_SECS))?
                .map_err(|_| RaftError::ProposalDropped)??;
            match admission {
                Admission::Recheck(tail) => {
                    self.await_applied(tail, deadline).await.map_err(|_| {
                        RaftError::ProposalRejected("zone journal log is still pending".into())
                    })?
                }
                Admission::Submitted(receipt) => {
                    return crate::raft::proposal::wait_for_commit(receipt, deadline).await
                }
            }
        }
    }
}
