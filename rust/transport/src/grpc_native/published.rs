//! Continue an ordinary agent observation through a published physical mount.
use super::{observation_error, unavailable};
use crate::grpc::{run_blocking, VfsServiceImpl};
use kernel::kernel::vfs_proto::{
    mounted_file_read_response::Result as ReadReply,
    nexus_vfs_service_client::NexusVfsServiceClient, MountedFileOwner, MountedFileReadRequest,
    MountedPathRequest, PublishedMountSlot, StatResponse,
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
    pub(super) async fn published_stat(
        &self,
        path: &RemoteMountPath,
        certificate: Option<&[u8]>,
        ctx: &OperationContext,
    ) -> Result<StatResponse, KernelError> {
        let mut reader = self.connect_agent_mount(path, certificate).await?;
        let owner = self
            .resolve_member(&mut reader, ctx, Some(&path.target_zone))
            .await?;
        match owner.stat {
            Some(stat) => Ok(stat),
            None => reader.stat().await,
        }
    }

    pub(super) async fn authorize_published_member(
        &self,
        path: &RemoteMountPath,
        certificate: Option<&[u8]>,
        ctx: &OperationContext,
    ) -> Result<PublishedReader, KernelError> {
        let mut reader = self.connect_agent_mount(path, certificate).await?;
        self.resolve_member(&mut reader, ctx, None).await?;
        Ok(reader)
    }

    async fn connect_agent_mount(
        &self,
        path: &RemoteMountPath,
        certificate: Option<&[u8]>,
    ) -> Result<PublishedReader, KernelError> {
        let agent = certificate.ok_or_else(|| {
            unavailable("original agent identity unavailable for the published mount")
        })?;
        self.connect_published_member(
            path,
            agent,
            Vec::new(),
            Instant::now() + Duration::from_secs(10),
        )
        .await
    }

    async fn resolve_member(
        &self,
        reader: &mut PublishedReader,
        ctx: &OperationContext,
        stat_if_owner: Option<&str>,
    ) -> Result<MountedFileOwner, KernelError> {
        // Authorize this spelling locally before asking for any file attributes.
        // An owner-only reply can identify a different policy zone at a nested mount.
        let admission = match stat_if_owner {
            Some(zone) => Some((
                zone,
                self.check_member_read(&reader.visible, zone, ctx).await,
            )),
            None => None,
        };
        let approved = admission
            .as_ref()
            .and_then(|(zone, check)| check.is_ok().then_some(*zone));
        let owner = reader.owner(approved, self.max_message_bytes).await?;
        match admission {
            Some((zone, decision)) if zone == owner.zone => decision?,
            _ => {
                self.check_member_read(&reader.visible, &owner.zone, ctx)
                    .await?
            }
        }
        reader.request.expected_owner_zone = owner.zone.clone();
        Ok(owner)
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
                stat_reply_budget: 0,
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
    async fn owner(
        &mut self,
        approved: Option<&str>,
        budget: usize,
    ) -> Result<MountedFileOwner, KernelError> {
        let mut probe = Request::new(self.request.clone());
        if let Some(zone) = approved {
            probe.get_mut().expected_owner_zone = zone.into();
            probe.get_mut().stat_reply_budget = budget as u64;
            if prost::Message::encoded_len(probe.get_ref()) > budget {
                probe.get_mut().expected_owner_zone.clear();
                probe.get_mut().stat_reply_budget = 0;
            }
        }
        let requested_attributes = probe.get_ref().stat_reply_budget > 0;
        probe.set_timeout(self.deadline.saturating_duration_since(Instant::now()));
        let owner = timeout_at(self.deadline, self.client.resolve_mounted_file_owner(probe))
            .await
            .map_err(|_| unavailable("published mount observation deadline expired"))?
            .map_err(|status| member_error(status, &self.visible))?
            .into_inner();
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &owner.zone)
            .map_err(unavailable)?;
        if let Some(stat) = &owner.stat {
            if !requested_attributes || approved != Some(owner.zone.as_str()) {
                return Err(unavailable("received attributes for an unapproved owner"));
            }
            validate_attributes(stat, &self.visible, &owner.zone)?;
        }
        Ok(owner)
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
                .map_err(|status| member_error(status, &self.visible))?
                .into_inner();
            validate_attributes(&stat, &self.visible, &expected)?;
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
                    _ => member_error(e, &self.visible),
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

/// A name conflict at the storage member is an answer about the path this member resolved.
fn member_error(status: tonic::Status, visible: &str) -> KernelError {
    match status.code() {
        tonic::Code::AlreadyExists => KernelError::AmbiguousPath(visible.into()),
        _ => observation_error(status),
    }
}

fn validate_attributes(stat: &StatResponse, visible: &str, owner: &str) -> Result<(), KernelError> {
    if stat.is_error
        || (stat.found && (stat.path != visible || stat.zone_id != owner || stat.size < 0))
    {
        return Err(unavailable(
            "published mount returned invalid file attributes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_conflict_keeps_its_kind_across_the_mount() {
        let refusal = member::member_status(KernelError::AmbiguousPath("/ledger".into()));
        assert!(matches!(member_error(refusal, "/agents/books/ledger"),
            KernelError::AmbiguousPath(path) if path == "/agents/books/ledger"));
        assert!(matches!(
            member_error(
                tonic::Status::failed_precondition("published file owner changed"),
                "/agents/books/ledger"
            ),
            KernelError::WouldBlock(_)
        ));
    }
}
