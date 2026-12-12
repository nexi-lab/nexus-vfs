//! Quorum observations of physical mount identities and placement-independent lookup.
use super::proto::{
    raft_query::Query, raft_query_response::Result as Value, GetMountParent, GetMountTarget,
    MountParentResult, MountTargetResult,
};
use super::{ClientConfig, NodeAddress, RaftApiClient, Result, TransportError};
use crate::raft::ZoneRaftRegistry;
use std::{num::NonZeroU64, time::Duration};
use tokio::task::JoinSet;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum MountAuthority {
    Parent,
    Target,
}

pub(super) async fn control_members(
    registry: &ZoneRaftRegistry,
    requester: u64,
) -> std::result::Result<crate::raft::Membership, tonic::Status> {
    let control = registry
        .try_get_node(contracts::CONTROL_ZONE_ID)
        .map_err(|e| tonic::Status::unavailable(e.to_string()))?
        .ok_or_else(|| tonic::Status::unavailable("control group unavailable"))?;
    let members = crate::raft::bounded_replica_read(async {
        control.read_linearizable(|_| ()).await?;
        control.membership().await
    })
    .await
    .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    if !members.voters.contains(&requester) && !members.learners.contains(&requester) {
        return Err(tonic::Status::permission_denied(
            "mount lookup requires a control member",
        ));
    }
    Ok(members)
}

pub(super) async fn at_member(
    route: &NodeAddress,
    tls: lib::transport_primitives::SharedTlsConfig,
    zone: String,
) -> Result<RaftApiClient> {
    let id =
        NonZeroU64::new(route.id).ok_or_else(|| TransportError::Rpc("missing Node ID".into()))?;
    let config = ClientConfig {
        tls,
        connect_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    Ok(
        RaftApiClient::connect_node_or_endpoint(&route.endpoint, config, Some(id))
            .await?
            .with_zone_id(zone),
    )
}

impl MountAuthority {
    fn query(self, expected: Option<Uuid>) -> Query {
        let expected_id = expected.map(|id| id.as_bytes().to_vec());
        match self {
            Self::Parent => Query::GetMountParent(GetMountParent { expected_id }),
            Self::Target => Query::GetMountTarget(GetMountTarget { expected_id }),
        }
    }

    pub(super) fn requested(query: Option<&Query>) -> Option<(Self, &[u8])> {
        match query? {
            Query::GetMountParent(q) => Some((Self::Parent, q.expected_id.as_deref()?)),
            Query::GetMountTarget(q) => Some((Self::Target, q.expected_id.as_deref()?)),
            _ => None,
        }
    }

    pub(super) fn value(self, id: Uuid) -> Value {
        let bytes = Some(id.as_bytes().to_vec());
        match self {
            Self::Parent => Value::MountParent(MountParentResult { parent_id: bytes }),
            Self::Target => Value::MountTarget(MountTargetResult { target_id: bytes }),
        }
    }

    /// Require the authenticated caller to lead the named physical group.
    pub(super) async fn require_peer_leader(
        self,
        registry: &ZoneRaftRegistry,
        peer: u64,
        zone: &str,
        expected: Uuid,
    ) -> std::result::Result<(), tonic::Status> {
        control_members(registry, peer).await?;
        let route = registry
            .peer_address(contracts::CONTROL_ZONE_ID, peer)
            .ok_or_else(|| tonic::Status::unavailable("control member has no route"))?;
        let mut remote = at_member(&route, registry.shared_tls(), zone.into())
            .await
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        // Leader-only queries can never be routed to another machine.
        remote
            .query_mount_identity(self, Some(expected), true)
            .await
            .map_err(|e| tonic::Status::failed_precondition(e.to_string()))?;
        Ok(())
    }

    /// Probe only control members with advertised routes. Their addresses are
    /// hints. An exact Node channel and a quorum observation establish the match.
    pub(crate) async fn locate(
        self,
        registry: &ZoneRaftRegistry,
        zone: &str,
        expected: Uuid,
        requester: u64,
        leader_only: bool,
    ) -> std::result::Result<NodeAddress, tonic::Status> {
        let members = control_members(registry, requester).await?;
        let mut routes = members
            .voters
            .into_iter()
            .chain(members.learners)
            .filter(|&id| id != registry.node_id())
            .filter_map(|id| registry.peer_address(contracts::CONTROL_ZONE_ID, id));
        let mut probes = JoinSet::new();
        loop {
            while probes.len() < 4 {
                let Some(route) = routes.next() else { break };
                let zone = zone.to_owned();
                let tls = registry.shared_tls();
                probes.spawn(async move {
                    let mut remote = at_member(&route, tls, zone).await.ok()?;
                    // Each probe terminates at its addressed group.
                    (remote
                        .query_mount_identity(self, None, leader_only)
                        .await
                        .ok()?
                        == Some(expected))
                    .then_some(route)
                });
            }
            match probes.join_next().await {
                Some(Ok(Some(found))) => return Ok(found),
                Some(_) => continue,
                None => {
                    return Err(tonic::Status::unavailable(format!(
                        "no reachable quorum confirmed {expected} for zone '{zone}'"
                    )))
                }
            }
        }
    }
}

impl RaftApiClient {
    /// With a recorded UUID, a control Node can resolve a zone it does not host.
    pub async fn mount_identity(
        &mut self,
        authority: MountAuthority,
        expected: Option<Uuid>,
    ) -> Result<Option<Uuid>> {
        self.query_mount_identity(authority, expected, false).await
    }

    pub(super) async fn query_mount_identity(
        &mut self,
        authority: MountAuthority,
        expected: Option<Uuid>,
        leader_only: bool,
    ) -> Result<Option<Uuid>> {
        let result = self
            .confirmed_query(authority.query(expected), leader_only)
            .await?;
        let observed = match (authority, result) {
            (MountAuthority::Parent, Value::MountParent(reply)) => {
                super::client::mount_uuid(reply.parent_id, "mount parent")
            }
            (MountAuthority::Target, Value::MountTarget(reply)) => {
                super::client::mount_uuid(reply.target_id, "mount target")
            }
            _ => Err(TransportError::Rpc(
                "missing confirmed mount identity".into(),
            )),
        }?;
        if let Some(id) = expected {
            if observed != Some(id) {
                return Err(TransportError::Rpc(format!(
                    "zone did not confirm expected mount identity {id}"
                )));
            }
        }
        Ok(observed)
    }
}
