//! Decode node-to-leader zone journal requests.
use super::*;
use crate::transport::proto::nexus::raft::ZoneOperationDecision;
use crate::zone_op_journal::{JournalRecord, JournalUpdate, STATUS_COMPLETED, STATUS_REJECTED};

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_secs(crate::raft::PROPOSAL_TIMEOUT_SECS)
}

fn require_member(
    node: &ZoneConsensus<FullStateMachine>,
    caller: Option<u64>,
) -> std::result::Result<(), Status> {
    if caller.is_some_and(|id| !node.is_replication_member(id)) {
        return Err(Status::permission_denied(
            "zone operation requires a replication member",
        ));
    }
    Ok(())
}

pub(super) async fn forward(
    node: &ZoneConsensus<FullStateMachine>,
    caller: Option<u64>,
    req: &ProposeRequest,
    intent: &ZoneOperationDecision,
) -> std::result::Result<Response<ProposeResponse>, Status> {
    use crate::transport::proto::nexus::raft::zone_operation_decision::Change;
    if !req.forwarded || !req.raw_command.is_empty() || req.command.is_some() {
        return Err(Status::invalid_argument(
            "expected one forwarded zone operation",
        ));
    }
    require_member(node, caller)?;
    contracts::validate_operation_id(&intent.operation_id)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let change = match intent
        .change
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("missing zone operation change"))?
    {
        Change::Claim(value) => JournalUpdate::Claim(value),
        Change::Complete(value) => JournalUpdate::Complete(value),
        Change::Reject(reason) => JournalUpdate::Reject(reason),
        Change::RefreshObservedMs(stamp) => JournalUpdate::Refresh(*stamp),
    };
    let result = node
        .decide_zone_operation_here(&intent.operation_id, change, deadline(), caller, None)
        .await;
    proposal_response(result, node)
}

pub(super) async fn forward_terminal_row(
    node: &ZoneConsensus<FullStateMachine>,
    caller: Option<u64>,
    key: &str,
    bytes: &[u8],
) -> std::result::Result<Response<ProposeResponse>, Status> {
    require_member(node, caller)?;
    let requested: JournalRecord = serde_json::from_slice(bytes)
        .map_err(|_| Status::invalid_argument("invalid zone operation row"))?;
    let update = match (
        requested.status.as_str(),
        requested.receipt.as_deref(),
        requested.error.as_deref(),
    ) {
        (STATUS_COMPLETED, Some(receipt), None) => JournalUpdate::Complete(receipt),
        (STATUS_REJECTED, None, Some(reason)) => JournalUpdate::Reject(reason),
        _ => {
            return Err(Status::failed_precondition(
                "a zone operation refresh requires its observed timestamp",
            ))
        }
    };
    let result = node
        .decide_zone_operation_here(key, update, deadline(), caller, Some(&requested))
        .await
        .and_then(|result| match result {
            CommandResult::Value(bytes) => {
                let winner: JournalRecord = serde_json::from_slice(&bytes)
                    .map_err(|e| RaftError::InvalidState(e.to_string()))?;
                Ok(match winner.confirm_terminal(update) {
                    Ok(()) => CommandResult::Success,
                    Err(reason) => CommandResult::Error(reason),
                })
            }
            other => Ok(other),
        });
    proposal_response(result, node)
}
