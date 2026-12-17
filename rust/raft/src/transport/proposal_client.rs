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
            decode_propose_response(reply.into_inner())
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
