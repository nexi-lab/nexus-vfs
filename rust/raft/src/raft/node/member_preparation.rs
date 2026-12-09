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
    pub(super) async fn prepare_remote_readers(
        &self,
        observed: &StorageActivationView,
        reader: MemberReader,
    ) -> Result<(), ReplicaPreparationError> {
        let mut members = observed.member_ids();
        members.retain(|id| *id != self.id());
        if members.is_empty() {
            return Ok(());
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
        Ok(())
    }
}
