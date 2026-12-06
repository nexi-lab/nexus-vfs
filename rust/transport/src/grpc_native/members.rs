//! Contact only the installations selected by the data zone, within one deadline.
use super::unavailable;
use crate::federation::FederationClient;
use crate::grpc::VfsServiceImpl;
use futures::{stream, StreamExt, TryStreamExt};
use kernel::abc::meta_store::{NativeMountReceipt, NativeReadSources};
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, NativeSourceRequest,
};
use kernel::kernel::{KernelError, NativeSourcePath};
use nexus_raft::raft::ZoneRaftRegistry;
use std::{future::Future, num::NonZeroU64, sync::Arc, time::Duration};
use tokio::time::Instant;
use tonic::{transport::Channel, Request};

struct SourceSet {
    client: Arc<FederationClient>,
    registry: Arc<ZoneRaftRegistry>,
    zone: String,
    key: String,
    relative: String,
    certificate: Option<Vec<u8>>,
    limit: usize,
    deadline: Instant,
}

#[derive(Clone)]
pub(super) struct NativeMember {
    set: Arc<SourceSet>,
    id: u64,
    pub(super) receipt: NativeMountReceipt,
    pub(super) local: bool,
}

impl NativeMember {
    pub(super) fn source(&self) -> NativeSourcePath<'_> {
        NativeSourcePath {
            zone: &self.set.zone,
            key: &self.set.key,
            relative: &self.set.relative,
            receipt: self.receipt,
        }
    }

    pub(super) fn deadline(&self) -> Instant {
        self.set.deadline
    }

    pub(super) fn check_membership(&self) -> Result<(), KernelError> {
        self.set
            .registry
            .get_node(&self.set.zone)
            .filter(|node| node.is_replication_member(self.id))
            .map(|_| ())
            .ok_or_else(|| unavailable("selected disk owner is outside the data zone"))
    }

    pub(super) async fn peer_request(
        &self,
    ) -> Result<(NexusVfsServiceClient<Channel>, Request<NativeSourceRequest>), KernelError> {
        let certificate = self.set.certificate.as_deref().ok_or_else(|| {
            unavailable("original agent identity is unavailable for the selected source")
        })?;
        let member =
            NonZeroU64::new(self.id).ok_or_else(|| unavailable("invalid selected member"))?;
        let address = self
            .set
            .registry
            .peer_address(&self.set.zone, self.id)
            .ok_or_else(|| unavailable("selected disk owner has no address"))?;
        let channel = self
            .set
            .client
            .channels
            .channel_for_node(&address.endpoint, member)
            .await
            .map_err(unavailable)?;
        let client = NexusVfsServiceClient::new(channel)
            .max_decoding_message_size(self.set.limit)
            .max_encoding_message_size(self.set.limit);
        let mut request = Request::new(NativeSourceRequest {
            zone: self.set.zone.clone(),
            zone_path: self.set.key.clone(),
            relative_path: self.set.relative.clone(),
            installation: self.receipt.installation.to_vec(),
            revision: self.receipt.revision.get(),
            agent_certificate_der: certificate.into(),
        });
        request.set_timeout(self.set.deadline.saturating_duration_since(Instant::now()));
        Ok((client, request))
    }
}

impl VfsServiceImpl {
    pub(super) async fn observe_members<T: Send, F, Fut>(
        &self,
        zone: &str,
        sources: NativeReadSources,
        certificate: Option<&[u8]>,
        observe: F,
    ) -> Result<Vec<T>, KernelError>
    where
        F: Fn(NativeMember) -> Fut + Send + Sync,
        Fut: Future<Output = Result<T, KernelError>> + Send,
    {
        if sources.selected.members.is_empty() {
            return Err(unavailable("no registered disk can confirm this path"));
        }
        let peers = self
            .peer_mounts
            .get()
            .ok_or_else(|| unavailable("native peer transport unavailable"))?;
        let relative = sources
            .zone_path
            .strip_prefix(sources.selected.root.trim_end_matches('/'))
            .and_then(|s| {
                if s.is_empty() {
                    Some(s)
                } else {
                    s.strip_prefix('/')
                }
            })
            .ok_or_else(|| unavailable("native selection does not cover the requested path"))?;
        let registry = peers.registry().map_err(unavailable)?;
        let node = registry
            .get_node(zone)
            .ok_or_else(|| unavailable("data zone unavailable"))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let set = Arc::new(SourceSet {
            client: peers.client.clone(),
            registry,
            zone: zone.into(),
            relative: relative.into(),
            key: sources.zone_path,
            certificate: certificate.map(<[u8]>::to_vec),
            limit: self.max_message_bytes,
            deadline,
        });
        let observations = stream::iter(sources.selected.members)
            .map(|(id, receipt)| {
                let member = NativeMember {
                    set: set.clone(),
                    id,
                    receipt,
                    local: id == sources.local_member,
                };
                let active = node.is_replication_member(id);
                let task = observe(member);
                let node = node.clone();
                async move {
                    if !active {
                        return Err(unavailable("selected disk owner is outside the data zone"));
                    }
                    let result = task.await?;
                    if !node.is_replication_member(id) {
                        return Err(unavailable("selected disk owner left the data zone"));
                    }
                    Ok(result)
                }
            })
            .buffer_unordered(4)
            .try_collect();
        tokio::time::timeout_at(deadline, observations)
            .await
            .map_err(|_| unavailable("native observation deadline expired"))?
    }
}
