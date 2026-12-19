//! Authenticate one member relay and the original agent on the selected source.
use crate::auth::AuthCredentials;
use crate::grpc::{run_blocking, stat_status, wait_for_data_plane, VfsServiceImpl};
use crate::peer_identity::{classify_current_peer_cert, with_leaf_der};
use kernel::abc::meta_store::NativeMountReceipt;
use kernel::kernel::{
    vfs_proto::NativeSourceRequest, Kernel, KernelError, NativeSourcePath, OperationContext,
};
use std::num::NonZeroU64;
use tonic::{Request, Status};

impl VfsServiceImpl {
    pub(super) fn mount_relay_id<T>(&self, req: &Request<T>) -> Result<u64, Status> {
        if self.runtime_scope.is_some()
            || req
                .extensions()
                .get::<crate::grpc::AuthenticatedRequestContext>()
                .is_some()
            || req
                .metadata()
                .contains_key(crate::runtime_scope::RUNTIME_DELEGATION_METADATA_KEY)
        {
            return Err(Status::permission_denied(
                "mount observation requires a direct Node connection",
            ));
        }
        let verifier = self
            .foreign_ca_verifier
            .get()
            .ok_or_else(|| Status::permission_denied("a local Node certificate is required"))?;
        let node = with_leaf_der(req.extensions(), |der| {
            lib::transport_primitives::node_credential::current_local_node_certificate(
                der,
                verifier.cluster_ca_der(),
            )
        })
        .and_then(Result::ok)
        .ok_or_else(|| Status::permission_denied("a local Node certificate is required"))?;
        let caller = crate::grpc::resolve_request_identity(
            &self.auth,
            &self.foreign_ca_verifier,
            self.runtime_scope.as_ref(),
            "",
            req.extensions(),
            req.metadata(),
        )?;
        if caller.subject_type != "node" || !caller.is_system {
            return Err(Status::permission_denied(
                "native observation requires an authorized Node",
            ));
        }
        Ok(node.node_id)
    }

    pub(super) fn relayed_agent(&self, der: &[u8]) -> Result<OperationContext, Status> {
        let verifier = self
            .foreign_ca_verifier
            .get()
            .ok_or_else(|| Status::permission_denied("a local Node certificate is required"))?;
        let agent =
            classify_current_peer_cert(der, verifier.cluster_ca_der(), &verifier.foreign_anchors())
                .filter(|identity| {
                    identity.agent_name.is_some()
                        && identity.trust_domain.is_none()
                        && identity.node_id.is_none()
                        && identity.runtime_server_name.is_none()
                })
                .ok_or_else(|| {
                    Status::unauthenticated("a current local agent certificate is required")
                })?;
        let ctx = self.auth.resolve(&AuthCredentials {
            token: "",
            peer: Some(&agent),
        })?;
        if ctx.is_admin || ctx.is_system || ctx.agent_id != agent.resolved_agent_id() {
            return Err(Status::permission_denied(
                "native observation requires an agent identity",
            ));
        }
        Ok(ctx)
    }

    pub(crate) async fn observe_agent_source<T, F>(
        &self,
        req: Request<NativeSourceRequest>,
        observe: F,
    ) -> Result<T, Status>
    where
        F: FnOnce(&Kernel, NativeSourcePath<'_>, &OperationContext) -> Result<T, KernelError>
            + Send
            + 'static,
        T: Send + 'static,
    {
        wait_for_data_plane(&self.ready).await?;
        let peers = self
            .peer_mounts
            .get()
            .ok_or_else(|| Status::unavailable("native peer transport is unavailable"))?;
        let relay = self.mount_relay_id(&req)?;
        let body = req.into_inner();
        contracts::validate_zone_id_for(contracts::ZoneIdUse::TenantCreate, &body.zone)
            .map_err(|_| Status::invalid_argument("invalid data zone"))?;
        let zone = peers
            .registry()?
            .get_node(&body.zone)
            .ok_or_else(|| Status::permission_denied("unknown data zone"))?;
        if !zone.is_replication_member(relay) || !zone.is_replication_member(zone.config().id) {
            return Err(Status::permission_denied(
                "native observation requires data-zone membership",
            ));
        }
        let ctx = self.relayed_agent(&body.agent_certificate_der)?;
        let receipt = NativeMountReceipt {
            installation: body
                .installation
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("invalid installation"))?,
            revision: NonZeroU64::new(body.revision)
                .ok_or_else(|| Status::invalid_argument("invalid revision"))?,
        };
        let kernel = self.kernel.clone();
        let result = run_blocking(move || {
            let source = NativeSourcePath {
                zone: &body.zone,
                key: &body.zone_path,
                relative: &body.relative_path,
                receipt,
            };
            observe(&kernel, source, &ctx)
        })
        .await?
        .map_err(stat_status)?;
        if !zone.is_replication_member(relay) || !zone.is_replication_member(zone.config().id) {
            return Err(Status::permission_denied("data-zone membership changed"));
        }
        Ok(result)
    }
}
