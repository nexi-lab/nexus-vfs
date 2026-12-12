//! Continue an ordinary agent observation through a published physical mount.
use super::{observation_error, unavailable};
use crate::grpc::{run_blocking, VfsServiceImpl};
use kernel::kernel::vfs_proto::{
    mounted_file_read_response::Result as ReadReply,
    nexus_vfs_service_client::NexusVfsServiceClient, MountedFileReadRequest, MountedPathRequest,
    PublishedMountSlot, StatResponse,
};
use kernel::kernel::{KernelError, OperationContext};
use kernel::vfs_router::RemoteMountPath;
use std::{num::NonZeroU64, time::Duration};
use tokio::time::{timeout_at, Instant};
use tonic::Request;

mod member;

pub(super) struct PublishedReader {
    client: NexusVfsServiceClient<tonic::transport::Channel>,
    request: MountedPathRequest,
    visible: String,
    deadline: Instant,
}

impl VfsServiceImpl {
    pub(super) async fn authorize_published_member(
        &self,
        path: &RemoteMountPath,
        certificate: Option<&[u8]>,
        ctx: &OperationContext,
    ) -> Result<PublishedReader, KernelError> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let agent = certificate.ok_or_else(|| {
            unavailable("original agent identity unavailable for the published mount")
        })?;
        let mut reader = self
            .connect_published_member(path, agent, Vec::new(), deadline)
            .await?;
        let zone = reader.owner().await?;
        self.check_member_read(&reader.visible, &zone, ctx).await?;
        reader.request.expected_owner_zone = zone;
        Ok(reader)
    }

    async fn check_member_read(
        &self,
        path: &str,
        zone: &str,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let (path, zone, ctx, kernel) = (
            path.to_owned(),
            zone.to_owned(),
            ctx.clone(),
            self.kernel.clone(),
        );
        run_blocking(move || kernel.check_published_read(&path, &zone, &ctx))
            .await
            .map_err(unavailable)?
    }

    async fn connect_published_member(
        &self,
        path: &RemoteMountPath,
        agent: &[u8],
        visited: Vec<PublishedMountSlot>,
        deadline: Instant,
    ) -> Result<PublishedReader, KernelError> {
        timeout_at(deadline, async {
            let peers = self
                .peer_mounts
                .get()
                .ok_or_else(|| unavailable("mount transport unavailable"))?;
            let registry = peers.registry().map_err(observation_error)?;
            let member = registry
                .published_mount_member(&path.target_zone, path.binding.target_id)
                .await
                .map_err(observation_error)?;
            let address = registry
                .peer_address(contracts::CONTROL_ZONE_ID, member)
                .ok_or_else(|| unavailable("selected volume has no member address"))?;
            let member =
                NonZeroU64::new(member).ok_or_else(|| unavailable("invalid volume member"))?;
            let channel = peers
                .client
                .channels
                .channel_for_node(&address.endpoint, member)
                .await
                .map_err(unavailable)?;
            let client = NexusVfsServiceClient::new(channel)
                .max_decoding_message_size(self.max_message_bytes)
                .max_encoding_message_size(self.max_message_bytes);
            let body = MountedPathRequest {
                visited,
                parent_zone: path.parent_zone.clone(),
                slot: path.slot.clone(),
                parent_id: path.binding.parent_id.into(),
                generation: path.binding.generation,
                target_zone: path.target_zone.clone(),
                target_id: path.binding.target_id.into(),
                surface: path.surface.clone(),
                relative: path.relative.clone(),
                agent_certificate_der: agent.into(),
                expected_owner_zone: String::new(),
            };
            Ok(PublishedReader {
                client,
                request: body,
                visible: path.visible_path(),
                deadline,
            })
        })
        .await
        .map_err(|_| unavailable("published mount observation deadline expired"))?
    }
}

impl PublishedReader {
    async fn owner(&mut self) -> Result<String, KernelError> {
        let mut probe = Request::new(self.request.clone());
        probe.set_timeout(self.deadline.saturating_duration_since(Instant::now()));
        let zone = timeout_at(self.deadline, self.client.resolve_mounted_file_owner(probe))
            .await
            .map_err(|_| unavailable("published mount observation deadline expired"))?
            .map_err(observation_error)?
            .into_inner()
            .zone;
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &zone)
            .map_err(unavailable)?;
        Ok(zone)
    }

    pub(super) async fn stat(mut self) -> Result<StatResponse, KernelError> {
        let expected = self.request.expected_owner_zone.clone();
        let mut request = Request::new(self.request);
        request.set_timeout(self.deadline.saturating_duration_since(Instant::now()));
        timeout_at(self.deadline, async {
            let stat = self
                .client
                .stat_mounted_file(request)
                .await
                .map_err(observation_error)?
                .into_inner();
            if stat.is_error
                || (stat.found
                    && (stat.path != self.visible || stat.zone_id != expected || stat.size < 0))
            {
                return Err(unavailable(
                    "published mount returned invalid file attributes",
                ));
            }
            Ok(stat)
        })
        .await
        .map_err(|_| unavailable("published mount observation deadline expired"))?
    }

    pub(super) async fn read(
        mut self,
        range: contracts::FileRange,
        budget: usize,
    ) -> Result<ReadReply, KernelError> {
        let mut request = Request::new(MountedFileReadRequest {
            source: Some(self.request),
            offset: range.offset,
            length: range.length,
            response_budget: budget as u64,
        });
        request.set_timeout(self.deadline.saturating_duration_since(Instant::now()));
        timeout_at(self.deadline, async {
            let reply = self
                .client
                .read_mounted_file(request)
                .await
                .map_err(|e| match e.code() {
                    tonic::Code::NotFound => KernelError::FileNotFound(self.visible),
                    tonic::Code::InvalidArgument => KernelError::InvalidPath(e.message().into()),
                    _ => observation_error(e),
                })?
                .into_inner()
                .result
                .ok_or_else(|| unavailable("missing published file observation"))?;
            match &reply {
                ReadReply::File(f)
                    if f.is_error
                        || f.entry_type != i32::from(kernel::meta_store::DT_REG)
                        || f.stream_next_offset.is_some()
                        || f.size != f.content.len() as i64
                        || f.content.len() > budget
                        || range.length.is_some_and(|l| l < f.content.len() as u64) =>
                {
                    Err(unavailable("invalid published file response"))
                }
                ReadReply::Link(target) if contracts::validate_zone_path(target).is_err() => {
                    Err(unavailable("invalid published link target"))
                }
                _ => Ok(reply),
            }
        })
        .await
        .map_err(|_| unavailable("published mount observation deadline expired"))?
    }
}
