//! Access control for SearchService at the daemon's gRPC boundary.
//!
//! Query, BatchQuery, Glob, Grep and Locate use the kernel's installed file
//! permission policy. User and service keys also require a readable zone grant.
//! Certificate agents carry identity without zone tenancy. Index management
//! and aggregate diagnostics require an administrator or a cluster node on a
//! shared host. A confined runtime's validated owner may manage its private index;
//! external path-context configuration retains its administrator gate.
//! Every returned path is checked after
//! plugin execution, including cached and expanded results. Indexed hits are
//! also checked against the live VFS namespace. Filtering may leave
//! fewer results than the requested limit.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kernel::kernel::{validate_path_fast, Kernel, KernelError, OperationContext};
use kernel::vfs_router::PathLocation;
use kernel::Permission;
use nexus_search_common::delegation::from_metadata;
use nexus_search_common::{
    require_discovery_filters, DELEGATION_METADATA_KEY, MAX_DISCOVERY_FILES,
};
use prost::Message;
use tonic::{metadata::MetadataMap, Status};

use crate::auth::{AuthCredentials, AuthProvider, PeerIdentity};
use crate::grpc_plugin_access::{
    request_token, AuthenticatedResponse, AuthorizedPluginCall, PluginGrpcPolicy,
};
use crate::runtime_scope::RuntimeScope;

/// Generated from the shared SearchService protocol, without the search engine.
pub mod proto {
    tonic::include_proto!("nexus.search.v1");
}

use proto::*;

pub const SERVICE_NAME: &str = "nexus.search.v1.SearchService";

pub struct SearchGrpcPolicy {
    kernel: Arc<Kernel>,
    auth: Arc<dyn AuthProvider>,
    runtime_scope: Option<Arc<RuntimeScope>>,
}

impl SearchGrpcPolicy {
    pub fn new(kernel: Arc<Kernel>, auth: Arc<dyn AuthProvider>) -> Self {
        Self {
            kernel,
            auth,
            runtime_scope: None,
        }
    }

    /// Confine requests to the runtime owner before applying Search policy.
    #[must_use]
    pub fn with_runtime_scope(mut self, scope: Arc<RuntimeScope>) -> Self {
        self.runtime_scope = Some(scope);
        self
    }

    fn authenticate(
        &self,
        metadata: &MetadataMap,
        peer: Option<&PeerIdentity>,
        token: &str,
    ) -> Result<OperationContext, Status> {
        let token = request_token(metadata, token)?;
        let ctx = self.auth.resolve(&AuthCredentials { token, peer })?;
        match &self.runtime_scope {
            Some(scope) => scope.resolve(self.auth.as_ref(), ctx, peer, token, metadata),
            None => Ok(ctx),
        }
    }

    fn view(&self, ctx: OperationContext, requested: &str) -> Result<ReadView, Status> {
        ReadView::new(Arc::clone(&self.kernel), ctx, requested)
    }

    fn path_view(&self, ctx: OperationContext, path: &str) -> Result<ReadView, Status> {
        let zone = search_zone_for_path(&self.kernel.vfs_router_arc(), &ctx, path)?;
        self.view(ctx, &zone)
    }

    fn management_context(
        &self,
        metadata: &MetadataMap,
        peer: Option<&PeerIdentity>,
        token: &str,
    ) -> Result<OperationContext, Status> {
        let ctx = self.authenticate(metadata, peer, token)?;
        if self.runtime_scope.is_none() {
            require_administrator(&ctx)?;
        }
        Ok(ctx)
    }

    fn administrator_context(
        &self,
        metadata: &MetadataMap,
        peer: Option<&PeerIdentity>,
        token: &str,
    ) -> Result<OperationContext, Status> {
        let ctx = self.authenticate(metadata, peer, token)?;
        require_administrator(&ctx)?;
        Ok(ctx)
    }
}

impl PluginGrpcPolicy for SearchGrpcPolicy {
    fn authorize(
        &self,
        method: &str,
        payload: &mut Vec<u8>,
        metadata: &MetadataMap,
        peer: Option<&PeerIdentity>,
    ) -> Result<Box<dyn AuthorizedPluginCall>, Status> {
        let method = method.rsplit('/').next().unwrap_or("");
        if method != "Query" && metadata.contains_key(DELEGATION_METADATA_KEY) {
            return Err(Status::unauthenticated(format!(
                "SearchDelegation permits only Query, got {method}",
            )));
        }

        macro_rules! authorize {
            ($request:ty, $context:ident) => {{
                let request = decode_request::<$request>(payload)?;
                self.$context(metadata, peer, &request.auth_token)?;
                return Ok(Box::new(AuthenticatedResponse));
            }};
        }

        let filter = match method {
            "Query" => {
                let mut request = decode_request::<QueryRequest>(payload)?;
                // Peer fan-out carries the protobuf credential. Header-only
                // callers must retain their identity on those downstream calls.
                request.auth_token = request_token(metadata, &request.auth_token)?.to_owned();
                let target = if request.zone_id.is_empty() {
                    contracts::ROOT_ZONE_ID
                } else {
                    &request.zone_id
                };
                let delegation = from_metadata(
                    metadata,
                    peer.is_some_and(PeerIdentity::is_cluster_node),
                    "search",
                    target,
                )?;
                let ctx = match delegation {
                    Some(delegation) => {
                        if !request.auth_token.is_empty() {
                            return Err(Status::unauthenticated(
                                "delegation and bearer credentials cannot be combined",
                            ));
                        }
                        // Authenticate the issuing connection as well as its
                        // provenance, so provider revocations still apply.
                        self.authenticate(metadata, peer, &request.auth_token)?;
                        let (kind, subject) = delegation.subject;
                        if kind.is_empty() || subject.is_empty() {
                            return Err(Status::unauthenticated("empty delegated subject"));
                        }
                        let mut ctx = OperationContext::new(&subject, target, false, None, false);
                        ctx.subject_type = kind;
                        ctx.subject_id = Some(subject);
                        ctx.context_zone_id = Some(target.to_owned());
                        ctx.zone_perms = vec![(target.to_owned(), "r".into())];
                        ctx
                    }
                    None => self.authenticate(metadata, peer, &request.auth_token)?,
                };
                let view = self.view(ctx, &request.zone_id)?;
                request.zone_id = view.zone.clone();
                *payload = request.encode_to_vec();
                SearchResponse::Query(view)
            }
            "BatchQuery" => {
                let mut request = decode_request::<BatchQueryRequest>(payload)?;
                request.auth_token = request_token(metadata, &request.auth_token)?.to_owned();
                let ctx = self.authenticate(metadata, peer, &request.auth_token)?;
                nexus_search_common::query::validate_batch_size(request.queries.len())
                    .map_err(Status::invalid_argument)?;
                let mut views = Vec::with_capacity(request.queries.len());
                for query in &mut request.queries {
                    let view = self.view(ctx.clone(), &query.zone_id)?;
                    query.zone_id = view.zone.clone();
                    // The protocol specifies one credential for the entire batch.
                    query.auth_token = request.auth_token.clone();
                    views.push(view);
                }
                *payload = request.encode_to_vec();
                SearchResponse::Batch(views)
            }
            "Glob" => {
                let mut request = decode_request::<GlobRequest>(payload)?;
                let ctx = self.authenticate(metadata, peer, &request.auth_token)?;
                if request.root_path.is_empty() {
                    request.root_path = "/".into();
                }
                let view = self.path_view(ctx, &request.root_path)?;
                view.prepare_candidates(&request.root_path, request.files.as_mut())?;
                *payload = request.encode_to_vec();
                SearchResponse::Glob {
                    view,
                    expected_filters: if request.files.is_some() {
                        DiscoveryFilter::Files as u32
                    } else {
                        0
                    },
                }
            }
            "Grep" => {
                let mut request = decode_request::<GrepRequest>(payload)?;
                let ctx = self.authenticate(metadata, peer, &request.auth_token)?;
                if request.root_path.is_empty() {
                    request.root_path = "/".into();
                }
                let view = self.path_view(ctx, &request.root_path)?;
                nexus_search_common::discovery::StructuralFilter::parse(
                    request.block_type.as_deref(),
                    request.section.as_deref(),
                )
                .map_err(Status::invalid_argument)?;
                view.prepare_candidates(&request.root_path, request.files.as_mut())?;
                *payload = request.encode_to_vec();
                SearchResponse::Grep {
                    view,
                    expected_filters: (if request.files.is_some() {
                        DiscoveryFilter::Files as u32
                    } else {
                        0
                    }) | (if request.block_type.is_some() {
                        DiscoveryFilter::BlockType as u32
                    } else {
                        0
                    }) | (if request.section.is_some() {
                        DiscoveryFilter::Section as u32
                    } else {
                        0
                    }),
                }
            }
            "Locate" => {
                let mut request = decode_request::<LocateRequest>(payload)?;
                let ctx = self.authenticate(metadata, peer, &request.auth_token)?;
                let view = self.view(ctx, &request.zone_id)?;
                if !view.allows(&request.path)? {
                    return Err(Status::permission_denied("search path is not readable"));
                }
                request.zone_id = view.zone.clone();
                let path = request.path.clone();
                *payload = request.encode_to_vec();
                SearchResponse::Locate(view, path)
            }
            "Index" => authorize!(IndexRequest, management_context),
            "Refresh" => authorize!(RefreshRequest, management_context),
            "IndexDocuments" => authorize!(IndexDocumentsRequest, management_context),
            "IndexFile" => {
                let mut request = decode_request::<IndexFileRequest>(payload)?;
                let ctx = self.management_context(metadata, peer, &request.auth_token)?;
                let zone =
                    search_zone_for_path(&self.kernel.vfs_router_arc(), &ctx, &request.path)?;
                if !request.zone_id.is_empty() && request.zone_id != zone {
                    return Err(Status::invalid_argument(
                        "zone_id does not match the file's owning zone",
                    ));
                }
                request.zone_id = zone;
                *payload = request.encode_to_vec();
                return Ok(Box::new(AuthenticatedResponse));
            }
            "NotifyFileChange" => authorize!(NotifyFileChangeRequest, management_context),
            "AddIndexedDirectory" => authorize!(AddIndexedDirectoryRequest, management_context),
            "RemoveIndexedDirectory" => {
                authorize!(RemoveIndexedDirectoryRequest, management_context)
            }
            "ListIndexedDirectories" => {
                authorize!(ListIndexedDirectoriesRequest, management_context)
            }
            "SetZoneIndexingMode" => authorize!(SetZoneIndexingModeRequest, management_context),
            "PutPathContext" => authorize!(PutPathContextRequest, administrator_context),
            "DeletePathContext" => authorize!(DeletePathContextRequest, administrator_context),
            "ListPathContexts" => {
                let mut request = decode_request::<ListPathContextsRequest>(payload)?;
                let ctx = self.authenticate(metadata, peer, &request.auth_token)?;
                if !privileged(&ctx) {
                    let view = self.view(ctx, request.zone_id.as_deref().unwrap_or(""))?;
                    // Configuration enumeration requires a zone grant. A
                    // certificate agent's per-file permissions alone do not
                    // authorize reading every prefix description in a zone.
                    if !view
                        .ctx
                        .zone_perms
                        .iter()
                        .any(|(zone, perms)| zone == &view.zone && perms.contains('r'))
                    {
                        return Err(Status::permission_denied(
                            "path-context zone is not readable",
                        ));
                    }
                    request.zone_id = Some(view.zone);
                    *payload = request.encode_to_vec();
                }
                return Ok(Box::new(AuthenticatedResponse));
            }
            "ListZoneIndexingModes" => authorize!(ListZoneIndexingModesRequest, management_context),
            "Health" => authorize!(HealthRequest, management_context),
            "Stats" => authorize!(StatsRequest, management_context),
            _ => return Err(Status::unimplemented("unknown SearchService method")),
        };
        Ok(Box::new(filter))
    }
}

/// Resolve the zone owning a discovery root in the canonical VFS namespace.
/// HTTP fences and the gRPC policy must use the same mount decision.
pub fn search_zone_for_path(
    router: &kernel::vfs_router::VFSRouter,
    ctx: &OperationContext,
    path: &str,
) -> Result<String, Status> {
    let path = if path.is_empty() { "/" } else { path };
    validate_path_fast(path).map_err(|error| Status::invalid_argument(error.to_string()))?;
    let owner = owner_of(router, path, &ctx.zone_id)?;
    Ok(owner.zone().unwrap_or(&ctx.zone_id).to_owned())
}

/// The mount that owns a path, for an access decision.
enum Owner {
    /// This member serves the path: its route, or none where no mount covers
    /// it and the caller's own zone owns it.
    Local(Option<kernel::vfs_router::RouteResult>),
    /// The mount point of a zone another member serves.
    Published(String),
}

impl Owner {
    /// The zone of the owning mount, whichever member serves it.
    fn zone(&self) -> Option<&str> {
        match self {
            Self::Local(route) => route.as_ref().map(|route| route.zone_id.as_str()),
            Self::Published(zone) => Some(zone),
        }
    }
}

/// Select the mount that owns `path`. A selection that did not complete is
/// refused with its visibility receipt: only a completed one can say that no
/// mount, and so the caller's own zone, owns the path. A mount another member
/// serves names its owner at the mount point; below it the owner is the
/// mounted zone's to name, and the selection's outcome is the answer.
fn owner_of(
    router: &kernel::vfs_router::VFSRouter,
    path: &str,
    zone: &str,
) -> Result<Owner, Status> {
    let refused = |error: kernel::meta_store::MetaStoreError| {
        crate::grpc::stat_status(KernelError::from_metastore(&error, error.to_string()))
    };
    match router.locate_path(path, zone).map_err(refused)? {
        PathLocation::Local(route) => Ok(Owner::Local(route)),
        PathLocation::Remote(mount) => match mount.owner_at_mount_point() {
            Some(owner) => Ok(Owner::Published(owner.to_owned())),
            None => Err(refused(mount.not_served_here())),
        },
    }
}

fn privileged(ctx: &OperationContext) -> bool {
    ctx.is_admin || ctx.is_system
}

fn require_administrator(ctx: &OperationContext) -> Result<(), Status> {
    if !privileged(ctx) {
        return Err(Status::permission_denied(
            "search index management requires an administrator",
        ));
    }
    Ok(())
}

struct ReadView {
    kernel: Arc<Kernel>,
    ctx: OperationContext,
    zone: String,
}

impl ReadView {
    fn new(
        kernel: Arc<Kernel>,
        mut ctx: OperationContext,
        requested: &str,
    ) -> Result<Self, Status> {
        let zone = if requested.is_empty() {
            ctx.context_zone_id.as_deref().unwrap_or(&ctx.zone_id)
        } else {
            requested
        };
        let zone = if zone.is_empty() && privileged(&ctx) {
            contracts::ROOT_ZONE_ID
        } else {
            zone
        }
        .to_owned();
        // Certificate agents have no zone tenancy. The installed kernel policy
        // controls their file access, including containment and ReBAC.
        let certificate_agent =
            ctx.subject_type == "agent" && ctx.agent_id.is_some() && ctx.zone_perms.is_empty();
        if zone.is_empty()
            || (!privileged(&ctx)
                && !certificate_agent
                && !ctx
                    .zone_perms
                    .iter()
                    .any(|(granted, perms)| granted == &zone && perms.contains('r')))
        {
            return Err(Status::permission_denied("search zone is not readable"));
        }
        ctx.zone_id = zone.clone();
        Ok(Self { kernel, ctx, zone })
    }

    /// Validate every supplied path before dispatch, then intersect with the
    /// subtree and current caller's permissions. An empty set stays explicit.
    fn prepare_candidates(
        &self,
        root: &str,
        files: Option<&mut DiscoveryFiles>,
    ) -> Result<(), Status> {
        let Some(files) = files else {
            if !self.allows(root)? {
                return Err(Status::permission_denied("search path is not readable"));
            }
            return Ok(());
        };
        if files.paths.len() > MAX_DISCOVERY_FILES {
            return Err(Status::invalid_argument(format!(
                "files list exceeds {MAX_DISCOVERY_FILES} paths"
            )));
        }
        let mut seen = HashSet::new();
        let mut normalized = Vec::with_capacity(files.paths.len());
        for path in &files.paths {
            let path = if path.starts_with('/') {
                path.clone()
            } else {
                format!("/{path}")
            };
            validate_path_fast(&path)
                .map_err(|error| Status::invalid_argument(error.to_string()))?;
            let owner = owner_of(&self.kernel.vfs_router_arc(), &path, &self.zone)?;
            if owner.zone().is_some_and(|zone| zone != self.zone) {
                return Err(Status::permission_denied(
                    "working set crosses search zones",
                ));
            }
            if seen.insert(path.clone()) {
                normalized.push(path);
            }
        }
        let root = root.trim_end_matches('/');
        let mut permitted = Vec::with_capacity(normalized.len());
        for path in normalized {
            let in_scope = root.is_empty()
                || path == root
                || path
                    .strip_prefix(root)
                    .is_some_and(|suffix| suffix.starts_with('/'));
            if in_scope && self.allows(&path)? {
                permitted.push(path);
            }
        }
        files.paths = permitted;
        Ok(())
    }

    fn allows(&self, path: &str) -> Result<bool, Status> {
        if validate_path_fast(path).is_err() {
            return Ok(false);
        }
        // Synthetic views enforce their own access in sys_read, outside the
        // permission-provider slot. Cached snippets never execute sys_read.
        if !privileged(&self.ctx)
            && path
                .split('/')
                .find(|part| !part.is_empty() && *part != ".")
                == Some("__sys__")
        {
            return Ok(false);
        }
        let owner = owner_of(&self.kernel.vfs_router_arc(), path, &self.zone)?;
        if !privileged(&self.ctx) && owner.zone().is_some_and(|zone| zone != self.zone) {
            return Ok(false);
        }
        let allowed = match &owner {
            Owner::Local(route) => self.kernel.check_permission_with_route(
                path,
                route.as_ref(),
                Permission::Read,
                &self.ctx,
            ),
            // Another member serves the mount; the owning zone's policy decides.
            Owner::Published(zone) => self.kernel.check_published_read(path, zone, &self.ctx),
        };
        match allowed {
            Ok(()) => Ok(true),
            Err(KernelError::PermissionDenied(_)) => Ok(false),
            Err(error) => Err(Status::internal(format!(
                "search authorization failed: {error}"
            ))),
        }
    }

    fn exists(&self, path: &str) -> Result<bool, Status> {
        self.kernel
            .try_stat(path, &self.zone)
            .map(|stat| stat.is_some())
            .map_err(crate::grpc::stat_status)
    }

    fn filter<T>(
        &self,
        values: &mut Vec<T>,
        path: impl Fn(&T) -> &str,
        require_existing: bool,
    ) -> Result<(), Status> {
        let mut decisions = HashMap::<String, bool>::new();
        let mut kept = Vec::with_capacity(values.len());
        for value in std::mem::take(values) {
            let path = path(&value);
            let allowed = if let Some(allowed) = decisions.get(path) {
                *allowed
            } else {
                // An index entry is a candidate, not a namespace fact. Check
                // the live VFS once per path, including on warm cache hits.
                let allowed = self.allows(path)? && (!require_existing || self.exists(path)?);
                decisions.insert(path.to_owned(), allowed);
                allowed
            };
            if allowed {
                kept.push(value);
            }
        }
        *values = kept;
        Ok(())
    }

    fn query(&self, response: &mut QueryResponse) -> Result<(), Status> {
        response
            .results
            .retain(|hit| hit.zone_id.is_empty() || hit.zone_id == self.zone);
        self.filter(&mut response.results, |hit| &hit.path, true)?;
        self.redact_error(&mut response.error);
        Ok(())
    }

    fn redact_error(&self, error: &mut Option<String>) {
        if !privileged(&self.ctx) && error.is_some() {
            // A walk/index error may name a file the caller cannot read.
            tracing::debug!(error = ?error, "search response error redacted");
            *error = Some("search operation failed".into());
        }
    }
}

enum SearchResponse {
    Query(ReadView),
    Batch(Vec<ReadView>),
    Glob {
        view: ReadView,
        expected_filters: u32,
    },
    Grep {
        view: ReadView,
        expected_filters: u32,
    },
    Locate(ReadView, String),
}

impl AuthorizedPluginCall for SearchResponse {
    fn complete(self: Box<Self>, payload: Vec<u8>) -> Result<Vec<u8>, Status> {
        match *self {
            Self::Query(view) => {
                let mut response = decode_response::<QueryResponse>(&payload)?;
                view.query(&mut response)?;
                Ok(response.encode_to_vec())
            }
            Self::Batch(views) => {
                let mut response = decode_response::<BatchQueryResponse>(&payload)?;
                if response.responses.len() != views.len() {
                    return Err(Status::internal("search batch response length mismatch"));
                }
                for (response, view) in response.responses.iter_mut().zip(views) {
                    view.query(response)?;
                }
                Ok(response.encode_to_vec())
            }
            Self::Glob {
                view,
                expected_filters,
            } => {
                let mut response = decode_response::<GlobResponse>(&payload)?;
                require_discovery_filters(expected_filters, response.applied_filters)?;
                view.filter(&mut response.paths, |path| path, false)?;
                view.redact_error(&mut response.error);
                Ok(response.encode_to_vec())
            }
            Self::Grep {
                view,
                expected_filters,
            } => {
                let mut response = decode_response::<GrepResponse>(&payload)?;
                require_discovery_filters(expected_filters, response.applied_filters)?;
                view.filter(&mut response.matches, |hit| &hit.path, false)?;
                view.redact_error(&mut response.error);
                Ok(response.encode_to_vec())
            }
            Self::Locate(view, path) => {
                if !view.allows(&path)? {
                    return Err(Status::permission_denied("search path is not readable"));
                }
                if !view.exists(&path)? {
                    return Ok(LocateResponse {
                        zone_id: view.zone,
                        ..Default::default()
                    }
                    .encode_to_vec());
                }
                Ok(payload)
            }
        }
    }
}

fn decode_request<M: Message + Default>(payload: &[u8]) -> Result<M, Status> {
    M::decode(payload).map_err(|_| Status::invalid_argument("invalid search request"))
}

fn decode_response<M: Message + Default>(payload: &[u8]) -> Result<M, Status> {
    M::decode(payload).map_err(|_| Status::internal("invalid search response"))
}

#[cfg(test)]
#[path = "grpc_search_access_tests.rs"]
mod tests;
