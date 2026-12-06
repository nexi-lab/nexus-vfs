//! Route native filesystem observations to enrolled data-zone members.
mod source;
use std::num::NonZeroU64;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use futures::{stream, StreamExt, TryStreamExt};
use kernel::abc::meta_store::NativeReadSources;
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, NativeDirectoryObservation,
    NativeSourceRequest, ReaddirEntry, ReaddirRequest, ReaddirResponse,
};
use kernel::kernel::{KernelError, OperationContext, PeerDirectory, SelectedDirectory};
use nexus_raft::raft::ZoneRaftRegistry;
use tonic::{Request, Status};

use crate::federation::FederationClient;
use crate::grpc::{run_blocking, VfsServiceImpl};
use crate::peer_identity::with_leaf_der;

pub type PeerMountSlot = Arc<OnceLock<PeerMounts>>;

/// The registry owns membership and routing. Connections use the existing federation pool.
pub struct PeerMounts {
    registry: Weak<ZoneRaftRegistry>,
    client: Arc<FederationClient>,
}

impl PeerMounts {
    pub fn new(registry: &Arc<ZoneRaftRegistry>, client: Arc<FederationClient>) -> Self {
        Self {
            registry: Arc::downgrade(registry),
            client,
        }
    }

    fn registry(&self) -> Result<Arc<ZoneRaftRegistry>, Status> {
        self.registry
            .upgrade()
            .ok_or_else(|| Status::unavailable("zone registry retired"))
    }
}

fn unavailable(message: impl std::fmt::Display) -> KernelError {
    KernelError::WouldBlock(message.to_string())
}

fn observation_error(status: Status) -> KernelError {
    use contracts::metadata_visibility::{MetadataVisibility, GRPC_TRAILER};
    match status.code() {
        tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
            KernelError::PermissionDenied(status.message().to_owned())
        }
        tonic::Code::Unavailable => {
            let reason = status
                .metadata()
                .get_bin(GRPC_TRAILER)
                .and_then(|value| value.to_bytes().ok())
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .as_ref()
                .and_then(MetadataVisibility::from_wire_data);
            match reason {
                Some(reason) => {
                    KernelError::MetadataVisibility(kernel::meta_store::VisibilityError {
                        reason,
                        message: status.message().to_owned(),
                    })
                }
                None => unavailable(status),
            }
        }
        _ => unavailable(status),
    }
}

pub(crate) fn directory_response(directory: PeerDirectory) -> ReaddirResponse {
    let receipt = directory.native.receipt;
    ReaddirResponse {
        native_directory: Some(NativeDirectoryObservation {
            installation: receipt.installation.to_vec(),
            revision: receipt.revision.get(),
            present: directory.native.present,
        }),
        entries: directory
            .entries
            .into_iter()
            .map(|(name, kind)| ReaddirEntry {
                name,
                entry_type: kind.into(),
            })
            .collect(),
        ..Default::default()
    }
}

impl VfsServiceImpl {
    pub(crate) async fn shared_native_directory(
        &self,
        req: &Request<ReaddirRequest>,
        ctx: &OperationContext,
    ) -> Result<ReaddirResponse, KernelError> {
        // A certificate-backed agent keeps exactly its authenticated identity on the peer hop.
        // Bearer precedence and runtime confinement must never be replaced by a TLS identity.
        let agent_cert = std::sync::LazyLock::new(|| {
            if req.get_ref().auth_token.is_empty()
                && ctx.subject_type == "agent"
                && ctx.trust_domain.is_none()
                && !ctx.is_admin
                && !ctx.is_system
                && self.runtime_scope.is_none()
                && req
                    .extensions()
                    .get::<crate::grpc::AuthenticatedRequestContext>()
                    .is_none()
                && !req
                    .metadata()
                    .contains_key(crate::runtime_scope::RUNTIME_DELEGATION_METADATA_KEY)
            {
                with_leaf_der(req.extensions(), |der| der.to_vec())
            } else {
                None
            }
        });
        let request = req.get_ref();
        let options = kernel::kernel::syscall::ReaddirOpts {
            recursive: request.recursive,
            limit: (request.limit != 0).then_some(request.limit as usize),
        };
        let entries = self
            .kernel
            .read_shared_directory(
                request.path.clone(),
                options,
                ctx.clone(),
                |level, sources| self.observe_sources(level, sources, ctx, agent_cert.as_deref()),
            )
            .await?;
        Ok(ReaddirResponse {
            entries: entries
                .into_iter()
                .map(|(name, kind)| ReaddirEntry {
                    name,
                    entry_type: kind.into(),
                })
                .collect(),
            ..Default::default()
        })
    }

    async fn observe_sources(
        &self,
        level: Arc<SelectedDirectory>,
        sources: NativeReadSources,
        ctx: &OperationContext,
        cert: Option<&[u8]>,
    ) -> Result<Vec<PeerDirectory>, KernelError> {
        let SelectedDirectory { path, route } = level.as_ref();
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
            .get_node(&route.zone_id)
            .ok_or_else(|| unavailable("data zone unavailable"))?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let directory = stream::iter(sources.selected.members)
            .map(|(member, expected)| {
                let registry = &registry;
                let key = &sources.zone_path;
                let node = &node;
                async move {
                    if !node.is_replication_member(member) {
                        return Err(unavailable("selected disk owner is outside the data zone"));
                    }
                    if member == sources.local_member {
                        let (kernel, visible, suffix, context, captured) = (
                            self.kernel.clone(),
                            path.to_owned(),
                            relative.to_owned(),
                            ctx.clone(),
                            route.clone(),
                        );
                        return run_blocking(move || {
                            kernel.local_native_directory(
                                &visible, &suffix, expected, &context, &captured,
                            )
                        })
                        .await
                        .map_err(unavailable)?;
                    }
                    let listing = {
                        let cert = cert.ok_or_else(|| {
                            unavailable(
                                "original agent identity is unavailable for the selected source",
                            )
                        })?;
                        let member = NonZeroU64::new(member)
                            .ok_or_else(|| unavailable("invalid selected member"))?;
                        let address = registry
                            .peer_address(&route.zone_id, member.get())
                            .ok_or_else(|| unavailable("selected disk owner has no address"))?;
                        let channel = peers
                            .client
                            .channels
                            .channel_for_node(&address.endpoint, member)
                            .await
                            .map_err(unavailable)?;
                        let mut client = NexusVfsServiceClient::new(channel)
                            .max_decoding_message_size(self.max_message_bytes)
                            .max_encoding_message_size(self.max_message_bytes);
                        let mut request = Request::new(NativeSourceRequest {
                            zone: route.zone_id.clone(),
                            zone_path: key.clone(),
                            relative_path: relative.to_owned(),
                            installation: expected.installation.to_vec(),
                            revision: expected.revision.get(),
                            agent_certificate_der: cert.to_vec(),
                        });
                        request.set_timeout(
                            deadline.saturating_duration_since(tokio::time::Instant::now()),
                        );
                        client
                            .observe_native_directory(request)
                            .await
                            .map_err(observation_error)?
                            .into_inner()
                    };
                    let proof = listing
                        .native_directory
                        .filter(|p| {
                            !listing.is_error
                                && p.installation.as_slice() == expected.installation
                                && p.revision == expected.revision.get()
                        })
                        .ok_or_else(|| {
                            unavailable("selected disk did not confirm this directory")
                        })?;
                    let entries = listing
                        .entries
                        .into_iter()
                        .map(|e| {
                            Ok((
                                e.name,
                                u8::try_from(e.entry_type)
                                    .map_err(|_| unavailable("invalid native entry type"))?,
                            ))
                        })
                        .collect::<Result<Vec<_>, KernelError>>()?;
                    Ok(PeerDirectory {
                        native: kernel::kernel::NativeDirectoryObservation {
                            present: proof.present,
                            receipt: expected,
                        },
                        entries,
                    })
                }
            })
            .buffer_unordered(4)
            .try_collect::<Vec<_>>();
        tokio::time::timeout_at(deadline, directory)
            .await
            .map_err(|_| unavailable("native directory deadline expired"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::metadata_visibility::MetadataVisibility;

    #[test]
    fn source_visibility_survives_the_directory_relay() {
        let reason = MetadataVisibility::ReplicaBehind {
            required: u64::MAX,
            applied: 7,
        };
        let error = KernelError::MetadataVisibility(kernel::meta_store::VisibilityError {
            reason,
            message: "waiting for a committed directory".into(),
        });
        assert!(matches!(observation_error(crate::grpc::stat_status(error)),
            KernelError::MetadataVisibility(error) if error.reason == reason));
        assert!(matches!(
            observation_error(Status::unavailable("offline")),
            KernelError::WouldBlock(_)
        ));
    }
}
