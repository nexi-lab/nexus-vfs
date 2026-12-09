//! Resolve the configured Raft members and prepare each authenticated destination.
use super::{RaftError, StateMachine, StorageActivationView, ZoneConsensus};
use crate::transport::NodeAddress;

/// Preserve the actual consensus or authenticated peer failure at preparation.
#[derive(Debug, thiserror::Error)]
pub enum ReplicaPreparationError {
    #[error(transparent)]
    Consensus(#[from] RaftError),
    #[error("member {member} reader preparation: {error}")]
    Member {
        member: u64,
        #[source]
        error: Box<crate::transport::TransportError>,
    },
}

pub(super) enum MemberReader {
    ReplicaControl,
    AdvisoryLease,
}

impl<S: StateMachine + 'static> ZoneConsensus<S> {
    /// Confirm this leader and configuration before requesting a durable change
    /// to another member's disk. A term or roster change across ReadIndex
    /// invalidates the original observation.
    pub(super) async fn confirmed_preparation_view(&self) -> super::Result<StorageActivationView> {
        let before = self.storage_activation_view().await?;
        tokio::time::timeout(super::REPLICA_READ_BUDGET, self.applied_read_barrier())
            .await
            .map_err(|_| {
                RaftError::ProposalRejected(
                    "quorum read timed out before reader preparation".into(),
                )
            })??;
        let after = self.storage_activation_view().await?;
        after.confirm(&before)?;
        Ok(after)
    }

    pub(super) async fn prepare_remote_readers(
        &self,
        reader: MemberReader,
    ) -> Result<StorageActivationView, ReplicaPreparationError> {
        let observed = self.confirmed_preparation_view().await?;
        let mut members = observed.member_ids();
        members.retain(|id| *id != self.id());
        if members.is_empty() {
            return Ok(observed);
        }
        let context = self.forward_ctx.as_ref().ok_or_else(|| {
            RaftError::Config("member preparation requires the owning zone transport".into())
        })?;
        // Resolve every member before the first disk upgrade. A route can
        // supply an endpoint, while the configured ID selects its Node channel.
        let destinations: Vec<NodeAddress> = {
            let peers = context
                .peers
                .read()
                .map_err(|_| RaftError::Config("zone peer routes are unavailable".into()))?;
            members
                .into_iter()
                .map(|id| {
                    peers
                        .route(id)
                        .map(|route| NodeAddress::new(id, route.endpoint.clone()))
                        .ok_or_else(|| {
                            RaftError::Config(format!("configured member {id} has no route"))
                        })
                })
                .collect::<Result<_, _>>()?
        };
        for address in destinations {
            let prepare = async {
                let mut client = context.client_pool.get_node(&address).await?;
                match reader {
                    MemberReader::ReplicaControl => {
                        client
                            .prepare_replica_control_transport(&context.zone_id)
                            .await
                    }
                    MemberReader::AdvisoryLease => {
                        client
                            .prepare_advisory_lease_reader(&context.zone_id, observed.term)
                            .await
                    }
                }
            };
            prepare
                .await
                .map_err(|error| ReplicaPreparationError::Member {
                    member: address.id,
                    error: Box::new(error),
                })?;
        }
        Ok(observed)
    }
}
