//! Continue an ordinary agent observation through a published physical mount.
use super::{observation_error, unavailable};
use crate::grpc::{
    read_response, run_blocking, stat_response, stat_status, wait_for_data_plane, VfsServiceImpl,
};
use kernel::kernel::vfs_proto::{
    mounted_file_read_response::Result as ReadReply,
    nexus_vfs_service_client::NexusVfsServiceClient, MountedFileOwner, MountedFileReadRequest,
    MountedFileReadResponse, MountedPathRequest, StatResponse,
};
use kernel::kernel::{
    KernelError, MountedFileRead, OperationContext, PreparedStat, PublishedFileRoute,
};
use kernel::vfs_router::{MountBinding, RemoteMountPath};
use std::{num::NonZeroU64, time::Duration};
use tokio::time::{timeout_at, Instant};
use tonic::{Request, Status};

fn decode_mount(body: MountedPathRequest) -> Result<RemoteMountPath, Status> {
    for zone in [&body.parent_zone, &body.target_zone] {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
    }
    contracts::validate_zone_wire_path(&body.slot)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let uuid = |id: &[u8]| {
        <[u8; 16]>::try_from(id)
            .ok()
            .filter(|id| *id != [0; 16])
            .ok_or_else(|| Status::invalid_argument("invalid physical mount identity"))
    };
    if body.generation == 0 {
        return Err(Status::invalid_argument("missing mount generation"));
    }
    // Validate both halves before any zone lookup. Ordinary file names can contain Unicode.
    contracts::validate_zone_path(&body.surface)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    let path = RemoteMountPath {
        binding: MountBinding {
            parent_id: uuid(&body.parent_id)?,
            generation: body.generation,
            target_id: uuid(&body.target_id)?,
        },
        parent_zone: body.parent_zone,
        slot: body.slot,
        target_zone: body.target_zone,
        surface: body.surface,
        relative: body.relative,
    };
    contracts::validate_zone_path(&path.visible_path())
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    Ok(path)
}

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
        timeout_at(deadline, async {
            let agent = certificate.ok_or_else(|| {
                unavailable("original agent identity unavailable for the published mount")
            })?;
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
            let mut client = NexusVfsServiceClient::new(channel)
                .max_decoding_message_size(self.max_message_bytes)
                .max_encoding_message_size(self.max_message_bytes);
            let mut body = MountedPathRequest {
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
            let mut probe = Request::new(body.clone());
            probe.set_timeout(deadline.saturating_duration_since(Instant::now()));
            let zone = client
                .resolve_mounted_file_owner(probe)
                .await
                .map_err(observation_error)?
                .into_inner()
                .zone;
            contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &zone)
                .map_err(unavailable)?;
            let visible = path.visible_path();
            let caller = ctx.clone();
            let kernel = self.kernel.clone();
            let (visible, zone) = run_blocking(move || {
                kernel.check_published_read(&visible, &zone, &caller)?;
                Ok::<_, KernelError>((visible, zone))
            })
            .await
            .map_err(unavailable)??;
            body.expected_owner_zone = zone;
            Ok(PublishedReader {
                client,
                request: body,
                visible,
                deadline,
            })
        })
        .await
        .map_err(|_| unavailable("published mount observation deadline expired"))?
    }
}

impl PublishedReader {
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

impl VfsServiceImpl {
    async fn published_source(
        &self,
        request: Request<MountedPathRequest>,
        observing: bool,
    ) -> Result<
        (
            PublishedFileRoute,
            nexus_raft::transport::PublishedMountSource,
            OperationContext,
            Vec<u8>,
        ),
        Status,
    > {
        wait_for_data_plane(&self.ready).await?;
        let relay = self.mount_relay_id(&request)?;
        let mut body = request.into_inner();
        let certificate = std::mem::take(&mut body.agent_certificate_der);
        let ctx = self.relayed_agent(&certificate)?;
        let expected = std::mem::take(&mut body.expected_owner_zone);
        let path = decode_mount(body)?;
        let peers = self
            .peer_mounts
            .get()
            .ok_or_else(|| Status::unavailable("mount transport unavailable"))?;
        let source = peers
            .registry()?
            .accept_published_mount(relay, &path)
            .await?;
        let kernel = self.kernel.clone();
        let subtree = source.subtree().to_owned();
        let identity = source.storage_identity();
        let file = run_blocking(move || kernel.open_published_file(path, subtree, identity))
            .await?
            .map_err(stat_status)?;
        if observing && file.owner_zone() != expected {
            return Err(Status::failed_precondition("published file owner changed"));
        }
        Ok((file, source, ctx, certificate))
    }

    pub(crate) async fn published_file_owner(
        &self,
        req: Request<MountedPathRequest>,
    ) -> Result<MountedFileOwner, Status> {
        let (file, _, _, _) = self.published_source(req, false).await?;
        Ok(MountedFileOwner {
            zone: file.owner_zone().into(),
        })
    }

    pub(crate) async fn read_published_mount(
        &self,
        req: Request<MountedFileReadRequest>,
    ) -> Result<MountedFileReadResponse, Status> {
        let body = req.get_ref();
        let range = contracts::FileRange {
            offset: body.offset,
            length: body.length,
        };
        let budget = self
            .max_message_bytes
            .min(usize::try_from(body.response_budget).unwrap_or(usize::MAX));
        let (file, source, ctx, certificate) = self
            .published_source(req.map(|r| r.source.unwrap_or_default()), true)
            .await?;
        let visible = file.visible_path();
        let context = ctx.clone();
        let kernel = self.kernel.clone();
        let read =
            run_blocking(move || kernel.read_mounted_file(file, &context, range, budget)).await?;
        let result = match read {
            Ok(MountedFileRead::Link(path)) => Ok(ReadReply::Link(path)),
            Ok(MountedFileRead::File(read)) => Ok(ReadReply::File(read_response(read))),
            Ok(MountedFileRead::Native(prepared)) => self
                .finish_file_read(prepared, &visible, &ctx, range, budget, Some(&certificate))
                .await
                .map(|read| ReadReply::File(read_response(read))),
            Err(error) => Err(error),
        };
        source.confirm().await?;
        let result = result.map_err(|error| match error {
            KernelError::FileNotFound(path) => Status::not_found(path),
            other => stat_status(other),
        })?;
        Ok(MountedFileReadResponse {
            result: Some(result),
        })
    }

    pub(crate) async fn stat_published_mount(
        &self,
        request: Request<MountedPathRequest>,
    ) -> Result<StatResponse, Status> {
        let (file, source, ctx, certificate) = self.published_source(request, true).await?;
        let kernel = self.kernel.clone();
        let visible = file.visible_path();
        let context = ctx.clone();
        let prepared = run_blocking(move || kernel.prepare_mounted_stat(file, &context))
            .await?
            .map_err(stat_status)?;
        let result = match prepared {
            PreparedStat::Observed(stat) => stat_response(stat),
            PreparedStat::Native { zone, sources } => {
                self.observe_native_file(&visible, &zone, sources, &ctx, Some(&certificate))
                    .await
                    .map_err(stat_status)?
                    .stat
            }
            PreparedStat::Remote(_) => {
                return Err(Status::unavailable(
                    "published route requires another storage member",
                ))
            }
        };
        source.confirm().await?;
        Ok(result)
    }
}
