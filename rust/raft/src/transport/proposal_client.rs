//! Shared connection for proposals forwarded to a zone leader.

use super::{
    connect_api_client, decode_propose_response, propose_request, NodeAddress, RaftApiClient,
    RaftClientPool,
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
    forward_request(client_pool, leader_addr, request, cache).await
}

pub(crate) async fn forward_zone_operation(
    pool: &RaftClientPool,
    endpoint: &NodeAddress,
    zone: &str,
    id: &str,
    change: crate::zone_op_journal::JournalUpdate<'_>,
    deadline: Instant,
    cache: &Mutex<Option<ForwardClient>>,
) -> Result<Committed> {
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
    forward_request(pool, endpoint, request, cache).await
}

async fn forward_request(
    client_pool: &RaftClientPool,
    leader_addr: &NodeAddress,
    request: tonic::Request<super::proto::nexus::raft::ProposeRequest>,
    cache: &Mutex<Option<ForwardClient>>,
) -> Result<Committed> {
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
                cached
                    .insert(ForwardClient {
                        client,
                        reusable: Arc::new(AtomicBool::new(true)),
                    })
                    .clone()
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
            decode_propose_response(reply.into_inner())
        }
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
