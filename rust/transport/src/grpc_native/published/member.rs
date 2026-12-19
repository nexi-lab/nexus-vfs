//! Verify an incoming physical grant and continue at the terminal route or next mount.
use super::{unavailable, PublishedReader};
use crate::grpc::{
    read_response, run_blocking, stat_response, stat_status, wait_for_data_plane, VfsServiceImpl,
};
use kernel::kernel::{
    vfs_proto::{
        mounted_file_read_response::Result as ReadReply, MountedFileOwner, MountedFileReadRequest,
        MountedFileReadResponse, MountedPathRequest, PublishedMountSlot, StatResponse,
    },
    KernelError, MountedFileRead, OperationContext, PreparedStat, PublishedFileLocation,
    PublishedFileRoute,
};
use kernel::vfs_router::{MountBinding, RemoteMountPath};
use std::time::Duration;
use tokio::time::Instant;
use tonic::{Request, Status};

enum MemberTarget {
    Local(PublishedFileRoute),
    Remote(PublishedReader),
}

#[derive(Clone, Copy)]
enum Observation {
    Owner,
    Stat,
    Read,
}

struct MemberObservation {
    target: MemberTarget,
    source: nexus_raft::transport::PublishedMountSource,
    ctx: OperationContext,
    certificate: Vec<u8>,
}

/// A name conflict travels under its own code, which the calling member reads its kind from.
pub(super) fn member_status(error: KernelError) -> Status {
    match error {
        error @ KernelError::AmbiguousPath(_) => Status::already_exists(error.to_string()),
        other => stat_status(other),
    }
}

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
    async fn published_source(
        &self,
        request: Request<MountedPathRequest>,
        operation: Observation,
    ) -> Result<MemberObservation, Status> {
        let max = Duration::from_secs(10);
        let budget = crate::grpc_deadline::request_timeout(request.metadata())?
            .unwrap_or(max)
            .min(max);
        let deadline = Instant::now() + budget;
        wait_for_data_plane(&self.ready).await?;
        let relay = self.mount_relay_id(&request)?;
        let mut body = request.into_inner();
        let certificate = std::mem::take(&mut body.agent_certificate_der);
        let ctx = self.relayed_agent(&certificate)?;
        let expected = std::mem::take(&mut body.expected_owner_zone);
        let mut visited = std::mem::take(&mut body.visited);
        if visited
            .iter()
            .any(|hop| hop.parent_id == body.parent_id && hop.slot == body.slot)
        {
            return Err(Status::failed_precondition("published mount cycle"));
        }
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
        let slot = PublishedMountSlot {
            parent_id: path.binding.parent_id.into(),
            slot: path.slot.clone(),
        };
        let visible = path.visible_path();
        let location = run_blocking(move || kernel.open_published_file(path, subtree, identity))
            .await?
            .map_err(member_status)?;
        let target = match location {
            PublishedFileLocation::Local(file) => {
                if !matches!(operation, Observation::Owner) && file.owner_zone() != expected {
                    return Err(Status::failed_precondition("published file owner changed"));
                }
                MemberTarget::Local(*file)
            }
            PublishedFileLocation::Remote(relay) => {
                if relay.visible_path() != visible {
                    return Err(Status::failed_precondition(
                        "published path spelling changed",
                    ));
                }
                if !matches!(operation, Observation::Owner) {
                    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &expected)
                        .map_err(|e| Status::invalid_argument(e.to_string()))?;
                    let kernel = self.kernel.clone();
                    let (path, zone, caller) = (visible.clone(), expected.clone(), ctx.clone());
                    run_blocking(move || match operation {
                        Observation::Read => kernel.admit_published_read(&path, &zone, &caller),
                        _ => kernel.check_published_read(&path, &zone, &caller),
                    })
                    .await?
                    .map_err(member_status)?;
                }
                visited.push(slot);
                let mut reader = self
                    .connect_published_member(&relay, &certificate, visited, deadline)
                    .await
                    .map_err(member_status)?;
                reader.request.expected_owner_zone = expected;
                MemberTarget::Remote(reader)
            }
        };
        Ok(MemberObservation {
            target,
            source,
            ctx,
            certificate,
        })
    }

    pub(crate) async fn published_file_owner(
        &self,
        mut req: Request<MountedPathRequest>,
    ) -> Result<MountedFileOwner, Status> {
        let hint = std::mem::take(&mut req.get_mut().expected_owner_zone);
        let budget = self
            .max_message_bytes
            .min(usize::try_from(req.get_ref().stat_reply_budget).unwrap_or(usize::MAX));
        let hint = (!hint.is_empty() && budget > 0).then_some(hint.as_str());
        if let Some(zone) = hint {
            contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
        }
        let observation = self.published_source(req, Observation::Owner).await?;
        let mut owner = match observation.target {
            MemberTarget::Local(file) => {
                let zone = file.owner_zone().to_owned();
                let stat = if hint == Some(zone.as_str()) {
                    Some(
                        self.local_published_stat(file, &observation.ctx, &observation.certificate)
                            .await?,
                    )
                } else {
                    let kernel = self.kernel.clone();
                    run_blocking(move || {
                        file.authorized_path(&kernel, &observation.ctx).map(|_| ())
                    })
                    .await?
                    .map_err(member_status)?;
                    None
                };
                MountedFileOwner { zone, stat }
            }
            MemberTarget::Remote(mut peer) => self
                .resolve_member(&mut peer, &observation.ctx, hint)
                .await
                .map_err(member_status)?,
        };
        if owner.stat.is_some() {
            if prost::Message::encoded_len(&owner) <= budget {
                observation.source.confirm().await?;
            } else {
                owner.stat = None;
            }
        }
        Ok(owner)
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
        let MemberObservation {
            target,
            source,
            ctx,
            certificate,
        } = self
            .published_source(req.map(|r| r.source.unwrap_or_default()), Observation::Read)
            .await?;
        let result = match target {
            MemberTarget::Local(file) => {
                self.local_published_read(file, &ctx, &certificate, range, budget)
                    .await
            }
            MemberTarget::Remote(peer) => peer.read(range, budget).await,
        };
        source.confirm().await?;
        let result = result.map_err(|error| match error {
            KernelError::FileNotFound(path) => Status::not_found(path),
            other => member_status(other),
        })?;
        Ok(MountedFileReadResponse {
            result: Some(result),
        })
    }

    async fn local_published_read(
        &self,
        file: PublishedFileRoute,
        ctx: &OperationContext,
        certificate: &[u8],
        range: contracts::FileRange,
        budget: usize,
    ) -> Result<ReadReply, KernelError> {
        let visible = file.visible_path();
        let context = ctx.clone();
        let kernel = self.kernel.clone();
        let read = run_blocking(move || kernel.read_mounted_file(file, &context, range, budget))
            .await
            .map_err(unavailable)?;
        match read {
            Ok(MountedFileRead::Link(path)) => Ok(ReadReply::Link(path)),
            Ok(MountedFileRead::File(read)) => Ok(ReadReply::File(read_response(read))),
            Ok(MountedFileRead::Native(prepared)) => self
                .finish_file_read(prepared, &visible, ctx, range, budget, Some(certificate))
                .await
                .map(|read| ReadReply::File(read_response(read))),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn stat_published_mount(
        &self,
        request: Request<MountedPathRequest>,
    ) -> Result<StatResponse, Status> {
        let MemberObservation {
            target,
            source,
            ctx,
            certificate,
        } = self.published_source(request, Observation::Stat).await?;
        let file = match target {
            MemberTarget::Local(file) => file,
            MemberTarget::Remote(peer) => {
                let result = peer.stat().await;
                source.confirm().await?;
                return result.map_err(member_status);
            }
        };
        let stat = self.local_published_stat(file, &ctx, &certificate).await?;
        source.confirm().await?;
        Ok(stat)
    }

    async fn local_published_stat(
        &self,
        file: PublishedFileRoute,
        ctx: &OperationContext,
        certificate: &[u8],
    ) -> Result<StatResponse, Status> {
        let kernel = self.kernel.clone();
        let visible = file.visible_path();
        let context = ctx.clone();
        let prepared = run_blocking(move || kernel.prepare_mounted_stat(file, &context))
            .await?
            .map_err(member_status)?;
        let result = match prepared {
            PreparedStat::Observed(stat) => stat_response(stat),
            PreparedStat::Native { zone, sources } => {
                self.observe_native_file(&visible, &zone, sources, ctx, Some(certificate))
                    .await
                    .map_err(member_status)?
                    .stat
            }
            PreparedStat::Remote(_) => {
                return Err(Status::unavailable(
                    "published route requires another storage member",
                ))
            }
        };
        Ok(result)
    }
}
