//! Quorum observations of physical mount identities and placement-independent lookup.
use super::proto::{
    raft_query::Query, raft_query_response::Result as Value, GetMountParent, GetMountTarget,
    MountParentResult, MountTargetResult,
};
use super::{RaftApiClient, Result, TransportError};
use crate::raft::{FullStateMachine, Membership, ZoneConsensus, ZoneRaftRegistry};
use std::time::Duration;
use tokio::task::JoinSet;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum MountAuthority {
    Parent,
    /// The physical volume that can be selected by a new mount.
    Target,
    /// A target with a committed grant ledger.
    GrantLedger,
}

pub(super) async fn control_members(
    registry: &ZoneRaftRegistry,
    requester: u64,
) -> std::result::Result<(ZoneConsensus<FullStateMachine>, Membership), tonic::Status> {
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
    Ok((control, members))
}

async fn at_member(
    control: &ZoneConsensus<FullStateMachine>,
    peer: u64,
    zone: String,
) -> Result<RaftApiClient> {
    tokio::time::timeout(Duration::from_secs(2), control.mount_peer(peer))
        .await
        .map_err(|_| TransportError::Connection("mount peer connection timed out".into()))?
        .map_err(|e| TransportError::Connection(e.to_string()))?
        .into_mount_api(zone)
}

impl MountAuthority {
    fn query(self, expected: Option<Uuid>) -> Query {
        let expected_id = expected.map(|id| id.as_bytes().to_vec());
        match self {
            Self::Parent => Query::GetMountParent(GetMountParent { expected_id }),
            Self::Target | Self::GrantLedger => Query::GetMountTarget(GetMountTarget {
                expected_id,
                include_founding: matches!(self, Self::Target),
            }),
        }
    }

    pub(super) fn requested(query: Option<&Query>) -> Option<(Self, &[u8])> {
        match query? {
            Query::GetMountParent(q) => Some((Self::Parent, q.expected_id.as_deref()?)),
            Query::GetMountTarget(q) => Some((
                if q.include_founding {
                    Self::Target
                } else {
                    Self::GrantLedger
                },
                q.expected_id.as_deref()?,
            )),
            _ => None,
        }
    }

    pub(super) fn value(self, id: Uuid) -> Value {
        let bytes = Some(id.as_bytes().to_vec());
        match self {
            Self::Parent => Value::MountParent(MountParentResult { parent_id: bytes }),
            Self::Target | Self::GrantLedger => {
                Value::MountTarget(MountTargetResult { target_id: bytes })
            }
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
        let (control, _) = control_members(registry, peer).await?;
        let mut remote = at_member(&control, peer, zone.into())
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
    ) -> std::result::Result<(u64, RaftApiClient), tonic::Status> {
        let (control, members) = control_members(registry, requester).await?;
        let mut peers = members
            .voters
            .into_iter()
            .chain(members.learners)
            .filter(|&id| id != registry.node_id());
        let mut probes = JoinSet::new();
        loop {
            while probes.len() < 4 {
                let Some(peer) = peers.next() else { break };
                let zone = zone.to_owned();
                let control = control.clone();
                probes.spawn(async move {
                    let mut remote = at_member(&control, peer, zone).await.ok()?;
                    // Each probe terminates at its addressed group.
                    (remote
                        .query_mount_identity(self, None, leader_only)
                        .await
                        .ok()?
                        == Some(expected))
                    .then_some((peer, remote))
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

/// A target-side handle to one grant observed at its originating parent.
pub struct PublishedMountSource {
    node: ZoneConsensus<FullStateMachine>,
    parent_zone: String,
    binding: kernel::vfs_router::MountBinding,
    selection: crate::raft::mount_parent::Selection,
}

impl PublishedMountSource {
    pub fn subtree(&self) -> &str {
        &self.selection.subtree
    }

    pub fn storage_identity(&self) -> usize {
        self.node.coherence_id()
    }

    /// A withdrawal or retirement during an observation invalidates its result.
    pub async fn confirm(&self) -> std::result::Result<(), tonic::Status> {
        let read = self
            .node
            .read_selected_source(
                &self.parent_zone,
                &self.selection.zone,
                Some((
                    self.binding.parent_id,
                    self.binding.generation,
                    &self.selection,
                )),
                |_| Ok(()),
            )
            .await
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        match read {
            crate::raft::MountSourceRead::Local(())
                if self.node.is_replication_member(self.node.id()) =>
            {
                Ok(())
            }
            _ => Err(tonic::Status::failed_precondition(
                "target cannot confirm this published grant",
            )),
        }
    }
}

impl ZoneRaftRegistry {
    /// Address the Node that confirmed this physical volume.
    pub async fn published_mount_member(
        &self,
        zone: &str,
        target: [u8; 16],
    ) -> std::result::Result<u64, tonic::Status> {
        MountAuthority::Target
            .locate(self, zone, Uuid::from_bytes(target), self.node_id(), false)
            .await
            .map(|(peer, _)| peer)
    }

    /// Consult the authenticated relay's own parent group and confirm the grant locally.
    pub async fn accept_published_mount(
        &self,
        relay: u64,
        path: &kernel::vfs_router::RemoteMountPath,
    ) -> std::result::Result<PublishedMountSource, tonic::Status> {
        let (control, _) = control_members(self, relay).await?;
        let mut parent = at_member(&control, relay, path.parent_zone.clone())
            .await
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        let binding = path.binding;
        let selection = parent
            .published_mount(
                Uuid::from_bytes(binding.parent_id),
                &path.slot,
                binding.generation,
                Uuid::from_bytes(binding.target_id),
            )
            .await
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        if selection.zone != path.target_zone || self.deletion_outranks_disk(&selection.zone) {
            return Err(tonic::Status::failed_precondition(
                "target is not the published zone",
            ));
        }
        let node = self
            .try_get_node(&selection.zone)
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?
            .ok_or_else(|| tonic::Status::unavailable("published volume is not hosted here"))?;
        let source = PublishedMountSource {
            node,
            binding,
            selection,
            parent_zone: path.parent_zone.clone(),
        };
        source.confirm().await?;
        Ok(source)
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

    /// Resolve the selected subtree and publication at the addressed parent quorum.
    pub async fn published_mount(
        &mut self,
        parent: Uuid,
        path: &str,
        generation: u64,
        target: Uuid,
    ) -> Result<crate::raft::mount_parent::Selection> {
        let query = Query::GetPublishedMount(super::proto::GetPublishedMount {
            parent_id: parent.as_bytes().to_vec(),
            path: path.into(),
            generation,
            target_id: target.as_bytes().to_vec(),
        });
        let Value::PublishedMount(selection) = self.confirmed_query(query, false).await? else {
            return Err(TransportError::Rpc(
                "missing published mount selection".into(),
            ));
        };
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &selection.target_zone)
            .map_err(|_| TransportError::Rpc("invalid published mount zone".into()))?;
        contracts::validate_zone_wire_path(&selection.subtree)
            .map_err(|_| TransportError::Rpc("invalid published mount subtree".into()))?;
        let publication = super::client::mount_uuid(selection.publication_id, "file publication")?;
        Ok(crate::raft::mount_parent::Selection {
            target: target.into_bytes(),
            zone: selection.target_zone,
            subtree: selection.subtree,
            publication: publication.map(Uuid::into_bytes),
        })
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
            (MountAuthority::Target | MountAuthority::GrantLedger, Value::MountTarget(reply)) => {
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
