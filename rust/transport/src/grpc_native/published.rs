//! Continue an ordinary agent observation through a published physical mount.
use super::{observation_error, unavailable};
use crate::grpc::{run_blocking, stat_response, stat_status, wait_for_data_plane, VfsServiceImpl};
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, MountedPathRequest, StatResponse,
};
use kernel::kernel::{KernelError, PreparedStat};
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

impl VfsServiceImpl {
    pub(super) async fn remote_mount_stat(
        &self,
        path: RemoteMountPath,
        certificate: Option<&[u8]>,
    ) -> Result<StatResponse, KernelError> {
        let agent = certificate.ok_or_else(|| {
            unavailable("original agent identity unavailable for the published mount")
        })?;
        let peers = self
            .peer_mounts
            .get()
            .ok_or_else(|| unavailable("mount transport unavailable"))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let observe = async {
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
            let visible = path.visible_path();
            let mut request = Request::new(MountedPathRequest {
                parent_zone: path.parent_zone,
                slot: path.slot,
                parent_id: path.binding.parent_id.into(),
                generation: path.binding.generation,
                target_zone: path.target_zone,
                target_id: path.binding.target_id.into(),
                surface: path.surface,
                relative: path.relative,
                agent_certificate_der: agent.into(),
            });
            request.set_timeout(deadline.saturating_duration_since(Instant::now()));
            let stat = client
                .stat_mounted_file(request)
                .await
                .map_err(observation_error)?
                .into_inner();
            if stat.is_error
                || (stat.found
                    && (stat.path != visible || stat.zone_id.is_empty() || stat.size < 0))
            {
                return Err(unavailable(
                    "published mount returned invalid file attributes",
                ));
            }
            Ok(stat)
        };
        timeout_at(deadline, observe)
            .await
            .map_err(|_| unavailable("published mount Stat deadline expired"))?
    }

    pub(crate) async fn stat_published_mount(
        &self,
        request: Request<MountedPathRequest>,
    ) -> Result<StatResponse, Status> {
        wait_for_data_plane(&self.ready).await?;
        let relay = self.mount_relay_id(&request)?;
        let mut body = request.into_inner();
        let certificate = std::mem::take(&mut body.agent_certificate_der);
        let ctx = self.relayed_agent(&certificate)?;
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
        let visible = path.visible_path();
        let context = ctx.clone();
        let prepared =
            run_blocking(move || kernel.prepare_mounted_stat(&path, &subtree, identity, &context))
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
