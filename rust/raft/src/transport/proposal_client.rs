//! Shared connection for proposals forwarded to a zone leader.

use super::{
    connect_api_client, decode_propose_response, propose_request,
    proto::nexus::raft::ProposeResponse, NodeAddress, RaftApiClient, RaftClientPool,
    NO_COMMAND_ERROR,
};
use crate::raft::{proposal::Committed, Command, RaftError, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::{sync::Mutex, time::Instant};

#[derive(Clone)]
pub(crate) struct ForwardClient {
    client: RaftApiClient,
    reusable: Arc<AtomicBool>,
}

impl ForwardClient {
    pub(crate) fn new(client: RaftApiClient) -> Self {
        Self {
            client,
            reusable: Arc::new(AtomicBool::new(true)),
        }
    }
}

/// Whether the channel could not open a connection for this call. It
/// reconnects inside a call once its connection has ended, and a connection
/// it could not open carried no request.
fn never_connected(status: &tonic::Status) -> bool {
    let mut source = std::error::Error::source(status);
    while let Some(error) = source {
        if error.is::<tonic::ConnectError>() {
            return true;
        }
        source = error.source();
    }
    false
}

/// The caller can cancel the future at its proposal deadline before tonic
/// returns a status. Retire only the connection that carried that request.
struct PendingReply<'a> {
    reusable: &'a AtomicBool,
    answered: bool,
}

impl Drop for PendingReply<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.reusable.store(false, Ordering::Relaxed);
        }
    }
}

pub(crate) async fn forward_propose(
    client_pool: &RaftClientPool,
    leader_addr: &NodeAddress,
    command: &Command,
    zone_id: &str,
    deadline: Instant,
    cache: &Mutex<Option<ForwardClient>>,
) -> Result<Committed> {
    let request = propose_request(command, zone_id, true, deadline)?;
    decode_propose_response(forward_request(client_pool, leader_addr, request, cache).await?)
}

/// Ask the leader at `endpoint` to decide a zone operation.
///
/// `None` is a leader that read no zone operation in the request and
/// submitted nothing. The previous release answers so: the request carries
/// no command that it knows.
pub(crate) async fn forward_zone_operation(
    pool: &RaftClientPool,
    endpoint: &NodeAddress,
    zone: &str,
    id: &str,
    change: crate::zone_op_journal::JournalUpdate<'_>,
    deadline: Instant,
    cache: &Mutex<Option<ForwardClient>>,
) -> Result<Option<Committed>> {
    use super::proto::nexus::raft::{
        zone_operation_decision::Change, ProposeRequest, ZoneOperationDecision,
    };
    use crate::zone_op_journal::JournalUpdate;
    let change = match change {
        JournalUpdate::Claim(bytes) => Change::Claim(bytes.to_vec()),
        JournalUpdate::Complete(value) => Change::Complete(value.to_vec()),
        JournalUpdate::Reject(reason) => Change::Reject(reason.into()),
        JournalUpdate::Refresh(stamp) => Change::RefreshObservedMs(stamp),
    };
    let mut request = tonic::Request::new(ProposeRequest {
        zone_id: zone.into(),
        forwarded: true,
        zone_operation: Some(ZoneOperationDecision {
            operation_id: id.into(),
            change: Some(change),
        }),
        ..Default::default()
    });
    request.set_timeout(deadline.saturating_duration_since(Instant::now()));
    let reply = forward_request(pool, endpoint, request, cache).await?;
    if read_no_command(&reply) {
        return Ok(None);
    }
    decode_propose_response(reply).map(Some)
}

fn read_no_command(reply: &ProposeResponse) -> bool {
    !reply.success
        && reply.result.is_none()
        && reply.applied_index.is_none()
        && reply.error.as_deref() == Some(NO_COMMAND_ERROR)
}

async fn forward_request(
    client_pool: &RaftClientPool,
    leader_addr: &NodeAddress,
    request: tonic::Request<super::proto::nexus::raft::ProposeRequest>,
    cache: &Mutex<Option<ForwardClient>>,
) -> Result<ProposeResponse> {
    let mut connection = {
        let mut cached = cache.lock().await;
        match cached.as_ref() {
            Some(entry)
                if entry.client.endpoint() == leader_addr.endpoint
                    && entry.reusable.load(Ordering::Relaxed)
                    && entry.client.uses_current_credentials(client_pool.config()) =>
            {
                entry.clone()
            }
            _ => {
                *cached = None;
                let client =
                    connect_api_client(client_pool.config(), &leader_addr.endpoint).await?;
                cached.insert(ForwardClient::new(client)).clone()
            }
        }
    };
    let client = connection
        .client
        .inner_mut()
        .map_err(|err| RaftError::NotSubmitted {
            endpoint: leader_addr.endpoint.clone(),
            reason: err.to_string(),
        })?;
    let mut pending = PendingReply {
        reusable: &connection.reusable,
        answered: false,
    };
    match client.propose(request).await {
        Ok(reply) => {
            pending.answered = true;
            Ok(reply.into_inner())
        }
        // The connection is retired with the call, as after any missing answer.
        Err(status) if never_connected(&status) => Err(RaftError::NotSubmitted {
            endpoint: leader_addr.endpoint.clone(),
            reason: status.to_string(),
        }),
        Err(status) => {
            // Explicit service refusals still establish that the RPC returned.
            // A transport failure after dispatch leaves the command outcome unknown.
            pending.answered = !matches!(
                status.code(),
                tonic::Code::Cancelled
                    | tonic::Code::DeadlineExceeded
                    | tonic::Code::Unknown
                    | tonic::Code::Unavailable
            );
            Err(RaftError::Transport(status.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{read_no_command, ProposeResponse, NO_COMMAND_ERROR};

    /// The previous release has no field that marks a refusal as one made
    /// before submission. It answers a request without a command with this
    /// text, and this release answers with the same text.
    #[test]
    fn a_leader_that_read_no_command_is_recognised_in_either_release() {
        let released = ProposeResponse {
            error: Some("No command provided".into()),
            ..Default::default()
        };
        assert!(read_no_command(&released));
        assert!(read_no_command(&super::super::proposal_refusal(
            NO_COMMAND_ERROR.into()
        )));
        let another_refusal = ProposeResponse {
            error: Some(super::super::NOT_LEADER_ERROR.into()),
            ..Default::default()
        };
        assert!(!read_no_command(&another_refusal));
        let committed = ProposeResponse {
            success: true,
            ..Default::default()
        };
        assert!(!read_no_command(&committed));
        let applied = ProposeResponse {
            applied_index: Some(7),
            ..released
        };
        assert!(!read_no_command(&applied));
    }
}
