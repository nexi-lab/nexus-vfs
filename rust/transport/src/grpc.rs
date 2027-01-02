//! Rust-native gRPC server for `NexusVFSService`.
//!
//! Owns the :2028 socket via tonic. Auth is handled by
//! `transport::auth::AuthProvider` (pure Rust).
//!
//! Per-RPC architecture:
//!
//! | RPC                              | Path                                     |
//! | -------------------------------- | ---------------------------------------- |
//! | `Read`/`Write`/`Delete`/`Ping`   | Pure Rust → `Kernel::sys_*`              |
//! | `BatchRead`                      | Pure Rust → `Kernel::sys_read` (batch)   |
//! | `Call`                           | Kernel-native service dispatcher         |

pub(crate) const PEER_STAT: &str = "x-nexus-peer-stat";

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::auth::{AuthCredentials, AuthProvider};
use crate::peer_identity;
use crate::runtime_gateway::{UserRuntimeGateway, UserRuntimeResolver};
use crate::runtime_scope::{RuntimeScope, RUNTIME_DELEGATION_METADATA_KEY};
use tokio::sync::oneshot;
use tonic::{transport::Server, Request, Response, Status};

pub use crate::grpc_native::{PeerMountSlot, PeerMounts};
use crate::TlsConfig;
pub use contracts::RpcErrorCode;
use kernel::hal::object_store_provider::{get_provider, ObjectStoreProviderArgs};
use kernel::kernel::convenience::KernelConvenience;
use kernel::kernel::syscall::KernelSyscall;
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_server::{NexusVfsService, NexusVfsServiceServer},
    BatchReadItemResponse, BatchReadRequest, BatchReadResponse, BatchStatItem, BatchStatRequest,
    BatchStatResponse, BatchWriteItemResponse, BatchWriteRequest, BatchWriteResponse, CallRequest,
    CallResponse, ChmodRequest, ChmodResponse, CopyRequest, CopyResponse, DeleteRequest,
    DeleteResponse, GetXattrBulkItem, GetXattrBulkRequest, GetXattrBulkResponse, GetXattrRequest,
    GetXattrResponse, InspectTargetRequest, InspectTargetResponse, IpcAck, IpcEmpty,
    IpcHasResponse, IpcPathRequest, LockRequest, LockResponse, MkdirRequest, MkdirResponse,
    PingRequest, PingResponse, ReadFromDeviceRequest, ReadGuardedRequest, ReadRequest,
    ReadResponse, ReadVersionedRequest, ReadVersionedResponse, ReaddirEntry, ReaddirRequest,
    ReaddirResponse, RenameRequest, RenameResponse, SetXattrRequest, SetXattrResponse,
    SetattrRequest, SetattrResponse, StatRequest, StatResponse, StreamCollectAllResponse,
    StreamReadAtRequest, StreamReadAtResponse, StreamWriteRequest, StreamWriteResponse,
    UnlockRequest, UnlockResponse, WatchRequest, WatchResponse, WriteGuardedRequest,
    WriteIfVersionRequest, WriteIfVersionResponse, WriteRequest, WriteResponse,
    WriteStreamOnceRequest, WriteStreamOnceResponse,
};
use kernel::kernel::vfs_proto::{
    MountedFileOwner, MountedFileReadRequest, MountedFileReadResponse, MountedPathRequest,
    NativeFileReadRequest, NativeFileReadResponse, NativeSourceRequest,
};
use kernel::kernel::{Kernel, KernelError, OperationContext};
use kernel::Permission;

/// Configuration for the VFS gRPC server.
#[derive(Clone)]
pub struct VfsGrpcConfig {
    pub bind_addr: SocketAddr,
    /// Optional mTLS config (PEM bytes). `None` = plaintext HTTP/2.
    pub tls: Option<TlsConfig>,
    /// Max gRPC message size in bytes (default 64 MiB to match
    /// `contracts::constants::MAX_GRPC_MESSAGE_BYTES`).
    pub max_message_bytes: usize,
    /// Server `version` advertised in `Ping` responses.
    pub server_version: String,
}

/// Handle returned at startup. Dropping it (or calling `shutdown()`)
/// triggers graceful shutdown of the tonic server. The dedicated tokio
/// runtime is dropped with the handle, so the server task is
/// guaranteed to stop.
pub struct VfsGrpcHandle {
    pub(crate) shutdown_tx: Option<oneshot::Sender<()>>,
    pub(crate) runtime: Option<tokio::runtime::Runtime>,
}

impl VfsGrpcHandle {
    pub fn shutdown_blocking(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(std::time::Duration::from_secs(5));
        }
    }
}

impl Drop for VfsGrpcHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(std::time::Duration::from_secs(5));
        }
    }
}

/// Core VFS service implementation — pure Rust.
///
/// Auth is delegated to `Arc<dyn AuthProvider>`.  `Call` RPC returns
/// `Unimplemented`.
/// Set-once slot sharing the live client-cert verifier from the daemon into the
/// VFS service. A slot (not a plain handle) because the VFS routes are built
/// BEFORE the `ZoneManager` that owns the verifier exists — the routes are handed
/// INTO `open_zone_manager` — so the daemon fills this the instant the manager is
/// up. `Arc<OnceLock<..>>` = lock-free reads on the auth path, shared with the
/// filler. Empty forever on an auth-off node (no cross-org trust plane).
pub type ForeignCaVerifierSlot =
    Arc<std::sync::OnceLock<Arc<lib::transport_primitives::FederatedClientCertVerifier>>>;

#[derive(Clone)]
pub(crate) struct VfsServiceImpl {
    pub(crate) peer_mounts: PeerMountSlot,
    pub(crate) max_message_bytes: usize,
    pub(crate) kernel: Arc<Kernel>,
    pub(crate) auth: Arc<dyn AuthProvider>,
    pub(crate) runtime_scope: Option<Arc<RuntimeScope>>,
    /// Late-bound verifier (see [`ForeignCaVerifierSlot`]). Filled ⇒ `authenticate`
    /// classifies the peer cert against it so a registered foreign CA's agent
    /// resolves qualified (`{trust_domain}/agent/{name}`) rather than a bare local
    /// name; empty ⇒ plain local-only resolution. The filled Arc is the SAME one
    /// the mTLS handshake admits against AND the apply observer refreshes, so
    /// classification, admission, and the live foreign-anchor set never disagree.
    pub(crate) foreign_ca_verifier: ForeignCaVerifierSlot,
    /// Boot-window gate — see [`DataPlaneReady`]. Held closed until the owning
    /// server says the kernel behind this service is fully wired.
    pub(crate) ready: Arc<DataPlaneReady>,
    pub(crate) server_started_at: Instant,
    pub(crate) server_version: Arc<str>,
    pub(crate) started_secs: Arc<AtomicU64>,
}

/// "Is the kernel behind the VFS service fully wired?" — the gate every VFS
/// request passes through before it may touch the kernel.
///
/// A cluster daemon MUST bind its gRPC port early: the port is the raft
/// data plane, and peers have to reach it to form the cluster at all. The VFS
/// service is co-hosted on that same port, so it starts accepting client
/// requests long before boot has installed the DistributedCoordinator, wired
/// the mounts, and enlisted the services. A request served in that window is
/// not merely early — it is answered by a DIFFERENT kernel: no coordinator
/// means no zone metastore, so a `wal` DT_STREAM (an A2A mailbox) silently
/// resolved to a node-local backend and the message was written into a buffer
/// nothing replicates and nothing reads back. That is the #276 failure: two
/// successful RPCs and an empty mailbox.
///
/// So the gate WAITS rather than refusing on sight: the condition is transient
/// by construction (boot always finishes or the process dies), and holding a
/// request for the tail of boot is strictly better for every caller than
/// either a lie or a retry loop each client would have to write. It refuses
/// only when the wait itself times out, and refuses with `Unavailable` — a
/// retryable code that can never be mistaken for "your write landed".
///
/// The `false → true` edge is one-way and event-driven (a `watch` channel, not
/// a poll loop): the boot thread marks ready, and every held request wakes.
/// Steady state — the whole life of the process after boot — costs one relaxed
/// atomic load per request; the `watch` is touched only while still closed.
///
/// This also subsumes the older per-RPC wait on the SERVICE set: a gate is
/// opened by a boot that has already enlisted its services, so a `Call` that
/// gets through can trust "service not found" to mean exactly that.
pub struct DataPlaneReady {
    /// Hot-path mirror of the `watch` value. One-way `false → true`.
    ready: AtomicBool,
    tx: tokio::sync::watch::Sender<bool>,
}

impl DataPlaneReady {
    /// A gate that starts CLOSED — for a server whose kernel is still being
    /// wired while the port is already accepting (the cluster daemon).
    /// The owner must call [`Self::mark_ready`] when boot completes; until it
    /// does, every VFS request is held and then refused, which is loud and
    /// immediate rather than silently wrong.
    pub fn pending() -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            tx: tokio::sync::watch::channel(false).0,
        })
    }

    /// A gate that is OPEN from the start — for a server handed a kernel that
    /// is already fully wired (coordinator, mounts, services) before it ever
    /// serves: the standalone [`spawn`] path, and tests.
    pub fn open() -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(true),
            tx: tokio::sync::watch::channel(true).0,
        })
    }

    /// Open the gate, waking every held request. Idempotent; callable from
    /// sync boot code.
    pub fn mark_ready(&self) {
        // Publish through the watch FIRST, then the hot-path mirror: a waiter
        // woken by the watch must never find the mirror still false.
        self.tx.send_replace(true);
        self.ready.store(true, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Wait (event-driven) for the gate to open, up to `budget`. `false` ⇒ it
    /// never opened and the caller must refuse.
    pub(crate) async fn wait(&self, budget: std::time::Duration) -> bool {
        if self.is_ready() {
            return true; // hot path: one atomic read, no subscription
        }
        let mut rx = self.tx.subscribe();
        let waited = tokio::time::timeout(budget, rx.wait_for(|ready| *ready)).await;
        matches!(waited, Ok(Ok(_)))
    }
}

/// How long a request will wait out the boot window before being refused.
///
/// Generous on purpose: the alternative to waiting is failing a caller that
/// did nothing wrong. Boot reaches ready in well under a second on an idle
/// machine; the observed worst case is a heavily loaded CI runner forming raft
/// zones, which took tens of seconds.
pub(crate) const DATA_PLANE_READY_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Every VFS request message carries its bearer token in an `auth_token`
/// field. Naming that shape as a trait is what lets [`VfsServiceImpl::authenticate`]
/// be written once instead of 28 times.
pub trait AuthedRequest {
    fn auth_token(&self) -> &str;
}

macro_rules! impl_authed_request {
    ($($t:ty),+ $(,)?) => {
        $(impl AuthedRequest for $t {
            #[inline]
            fn auth_token(&self) -> &str {
                &self.auth_token
            }
        })+
    };
}

impl_authed_request!(
    ReadFromDeviceRequest,
    BatchReadRequest,
    BatchStatRequest,
    BatchWriteRequest,
    CallRequest,
    ChmodRequest,
    CopyRequest,
    DeleteRequest,
    GetXattrBulkRequest,
    GetXattrRequest,
    IpcEmpty,
    IpcPathRequest,
    LockRequest,
    MkdirRequest,
    PingRequest,
    ReadRequest,
    ReadGuardedRequest,
    ReadVersionedRequest,
    ReaddirRequest,
    RenameRequest,
    SetXattrRequest,
    SetattrRequest,
    StatRequest,
    InspectTargetRequest,
    StreamReadAtRequest,
    StreamWriteRequest,
    UnlockRequest,
    WatchRequest,
    WriteRequest,
    WriteStreamOnceRequest,
    WriteGuardedRequest,
    WriteIfVersionRequest,
);

/// An identity already resolved for this in-process request. Extensions never
/// cross the network, so a caller cannot supply this authentication result.
#[derive(Clone)]
pub(crate) struct AuthenticatedRequestContext(pub(crate) OperationContext);

/// The authenticate half of the VFS request path, as a free function so
/// the ZoneRuntime service (same port, same boot gate, same auth plane)
/// rides the IDENTICAL door: ready-gate wait → in-process identity → peer
/// identity (foreign-CA aware) → `AuthProvider::resolve` → runtime
/// delegation scope. Extracted from [`VfsServiceImpl::authenticate`],
/// which now forwards here.
pub(crate) async fn authenticate_with<T: AuthedRequest>(
    auth: &Arc<dyn AuthProvider>,
    ready: &DataPlaneReady,
    foreign_ca_verifier: &ForeignCaVerifierSlot,
    runtime_scope: Option<&Arc<RuntimeScope>>,
    req: Request<T>,
) -> Result<(OperationContext, T), Status> {
    let ctx =
        resolve_request_context(auth, ready, foreign_ca_verifier, runtime_scope, &req).await?;
    Ok((ctx, req.into_inner()))
}

/// The context-resolution half shared by every door on this port. Callers
/// that have already resolved an identity in-process (see
/// [`AuthenticatedRequestContext`]) skip re-resolution; runtime delegation
/// is honoured only where a scope was wired, and refused — not silently
/// ignored — everywhere else.
pub(crate) async fn resolve_request_context<T: AuthedRequest>(
    auth: &Arc<dyn AuthProvider>,
    ready: &DataPlaneReady,
    foreign_ca_verifier: &ForeignCaVerifierSlot,
    runtime_scope: Option<&Arc<RuntimeScope>>,
    req: &Request<T>,
) -> Result<OperationContext, Status> {
    wait_for_data_plane(ready).await?;
    if let Some(ctx) = req.extensions().get::<AuthenticatedRequestContext>() {
        return Ok(ctx.0.clone());
    }
    resolve_request_identity(
        auth,
        foreign_ca_verifier,
        runtime_scope,
        req.get_ref().auth_token(),
        req.extensions(),
        req.metadata(),
    )
}

pub(crate) async fn wait_for_data_plane(ready: &DataPlaneReady) -> Result<(), Status> {
    if !ready.wait(DATA_PLANE_READY_BUDGET).await {
        return Err(Status::unavailable(
            "nexusd is still booting: the VFS data plane is not wired yet \
             (no distributed coordinator) — retry",
        ));
    }
    Ok(())
}

// Identity depends on the envelope, independently of the protobuf message type.
// Keep one compiled resolver for every VFS and ZoneRuntime request shape.
#[inline(never)]
pub(crate) fn resolve_request_identity(
    auth: &Arc<dyn AuthProvider>,
    foreign_ca_verifier: &ForeignCaVerifierSlot,
    runtime_scope: Option<&Arc<RuntimeScope>>,
    token: &str,
    extensions: &tonic::Extensions,
    metadata: &tonic::metadata::MetadataMap,
) -> Result<OperationContext, Status> {
    let peer = request_peer(foreign_ca_verifier, extensions)?;
    let ctx = auth.resolve(&AuthCredentials {
        token,
        peer: peer.as_ref(),
    })?;
    let ctx = match runtime_scope {
        Some(scope) => scope.resolve(auth.as_ref(), ctx, peer.as_ref(), token, metadata)?,
        None => {
            if metadata.get_bin(RUNTIME_DELEGATION_METADATA_KEY).is_some() {
                return Err(Status::permission_denied(
                    "runtime delegation is not enabled on this endpoint",
                ));
            }
            ctx
        }
    };
    Ok(ctx)
}

/// The verified peer certificate of a request, classified against the current
/// trust roots. A node taken out of the cluster is refused here, whatever the
/// provider makes of a caller without a certificate or what token it brings.
fn request_peer(
    foreign_ca_verifier: &ForeignCaVerifierSlot,
    extensions: &tonic::Extensions,
) -> Result<Option<crate::auth::PeerIdentity>, Status> {
    // Reclassify against CURRENT roots even when the foreign set is empty.
    // A connection established before its last foreign anchor was removed
    // still carries that leaf; parsing it as local would revive its identity.
    let Some(verifier) = foreign_ca_verifier.get() else {
        return Ok(peer_identity::from_extensions(extensions));
    };
    let peer = peer_identity::classify_from_extensions(
        extensions,
        verifier.cluster_ca_der(),
        &verifier.foreign_anchors(),
    );
    match peer.as_ref().and_then(|peer| peer.node_id) {
        Some(node) if verifier.is_removed_node(node) => Err(Status::permission_denied(format!(
            "node {node} was removed from the cluster"
        ))),
        _ => Ok(peer),
    }
}

impl VfsServiceImpl {
    async fn read_batch_for(
        &self,
        req: Request<BatchReadRequest>,
        device: Option<std::num::NonZeroU64>,
    ) -> Result<Response<BatchReadResponse>, Status> {
        let ctx = self.request_context(&req).await?;
        let mut req = req;
        let rust_reqs: Vec<_> = std::mem::take(&mut req.get_mut().items)
            .into_iter()
            .map(|it| kernel::kernel::ReadRequest {
                path: it.path,
                offset: it.offset,
                len: it.length,
                timeout_ms: 5000,
            })
            .collect();
        let results = if self.peer_mounts.get().is_some() {
            self.shared_batch_reads(&req, rust_reqs, &ctx, device)
                .await?
        } else if device.is_some() {
            return Err(Status::failed_precondition(
                "registered device reads are unavailable",
            ));
        } else {
            let kernel = self.kernel.clone();
            run_blocking(move || kernel.sys_read(&rust_reqs, &ctx)).await?
        };

        let max_agg = self.kernel.read_batch_max_aggregate_bytes();
        let mut total = 0usize;
        for r in results.iter().filter_map(|r| r.as_ref().ok()) {
            total = total.saturating_add(r.data.as_ref().map(|b| b.len()).unwrap_or(0));
            if total > max_agg {
                return Err(Status::resource_exhausted(format!(
                    "batch read response {} bytes exceeds {} MB",
                    total,
                    max_agg / (1024 * 1024)
                )));
            }
        }

        let mapped: Vec<BatchReadItemResponse> = results
            .into_iter()
            .map(|r| match r {
                Ok(r) => BatchReadItemResponse {
                    content: r.data.unwrap_or_default(),
                    is_error: false,
                    error_payload: Vec::new(),
                    content_id: r.content_id.unwrap_or_default(),
                    gen: r.gen,
                },
                Err(e) => BatchReadItemResponse {
                    content: Vec::new(),
                    is_error: true,
                    error_payload: encode_kernel_error(&e),
                    content_id: String::new(),
                    gen: 0,
                },
            })
            .collect();

        Ok(Response::new(BatchReadResponse { results: mapped }))
    }

    /// A `service.method` call names a service plugin. One that the runtime
    /// reserves for its own credential is refused to every other caller, as it
    /// is on the plugin's own gRPC service.
    fn admit_service_call(&self, req: &Request<CallRequest>) -> Result<(), Status> {
        let Some(scope) = &self.runtime_scope else {
            return Ok(());
        };
        match crate::call_dispatch::service_call(&req.get_ref().method) {
            Some((service, _)) if scope.reserves(service) => scope.admit_service(
                service,
                request_peer(&self.foreign_ca_verifier, req.extensions())?.as_ref(),
            ),
            _ => Ok(()),
        }
    }

    /// Authenticate a request and unwrap it.
    ///
    /// The peer certificate must be read off the `Request` envelope
    /// *before* `into_inner()` drops it — that ordering is the whole
    /// reason this helper exists rather than each handler unwrapping
    /// first and resolving a bare token. A caller reaching a handler
    /// over mTLS has already had its chain verified against the cluster
    /// CA by rustls, and [`AuthCredentials::peer`] is how a provider
    /// gets to use that fact.
    ///
    /// This is also where the boot-window gate lives ([`DataPlaneReady`]):
    /// EVERY handler's first act is `authenticate`, so gating here makes "a
    /// request reached the kernel before the kernel was wired" unrepresentable
    /// — a new RPC cannot reintroduce the hole by forgetting a check.
    pub(crate) async fn authenticate<T: AuthedRequest>(
        &self,
        req: Request<T>,
    ) -> Result<(OperationContext, T), Status> {
        let ctx = self.request_context(&req).await?;
        Ok((ctx, req.into_inner()))
    }

    pub(crate) async fn request_context<T: AuthedRequest>(
        &self,
        req: &Request<T>,
    ) -> Result<OperationContext, Status> {
        resolve_request_context(
            &self.auth,
            &self.ready,
            &self.foreign_ca_verifier,
            self.runtime_scope.as_ref(),
            req,
        )
        .await
    }

    /// Construct the requested backend through the registered provider, then
    /// install it through the kernel. Provider capabilities follow the binary's
    /// compiled drivers; an unavailable driver cannot acknowledge a mount.
    /// Construction and the kernel syscall run on the blocking pool.
    fn setattr_mount(&self, req: SetattrRequest, ctx: &OperationContext) -> SetattrResponse {
        // DT_MOUNT mutates mount/zone state — gate it admin-only like the
        // Python primitive. The cluster's NoAuth resolves to an admin+system
        // context so this is transparent there; a real AuthProvider issuing a
        // non-privileged context is rejected before any state change.
        if !(ctx.is_admin || ctx.is_system) {
            return error_setattr(Status::permission_denied(
                "DT_MOUNT requires an admin or system context",
            ));
        }

        // Empty backend_type — federation / metadata-only DT_MOUNT. This is a
        // no-op ack over gRPC (the pre-#4262 behavior, deliberately retained).
        // Federation zone mounts are created via `share --mount-at` / `join`
        // (a raft-replicated DT_MOUNT through the parent zone's state machine),
        // NOT via a client's gRPC `sys_setattr`. Routing this zoned mount into
        // `Kernel::sys_setattr` would, with a join `source` (which the proto
        // does not carry), install a successful-looking route without actually
        // joining — risking a split-brain zone; and the raft JoinZone path
        // `block_on`s, which must not run inline on a tonic worker. So bridging
        // federation over gRPC is a separate effort, out of scope for #4262.
        // Acking installs nothing and is safe.
        if req.backend_type.is_empty() {
            // Fail closed if construction params were supplied without the
            // dispatch key. A malformed / partially-upgraded client that set
            // s3_bucket/aws_region/etc. but dropped `backend_type` would
            // otherwise get a phantom-mount ack — and the client-side
            // version-skew guard only fires for known provider-built
            // backend_types, so it can't catch this. A genuine metadata-only /
            // federation mount carries none of these fields.
            let has_backend_params = !req.backend_params.is_empty();
            if has_backend_params {
                return error_setattr(Status::invalid_argument(
                    "DT_MOUNT carries backend-construction params but no \
                     backend_type; refusing to install a phantom mount",
                ));
            }
            return synthetic_setattr_ack(&req);
        }
        let Some(provider) = get_provider() else {
            return error_setattr(Status::failed_precondition(
                "no ObjectStoreProvider registered; cannot build DT_MOUNT backend",
            ));
        };

        // Anything this build cannot construct fails closed (typo /
        // version-skewed / a driver compiled out of this binary). Asked of the
        // provider, so a slim build refuses `s3` and a `driver-ai` build
        // accepts `openai`, with no list here to keep in step.
        if !provider.can_build(&req.backend_type) {
            return error_setattr(Status::unimplemented(format!(
                "DT_MOUNT backend_type {:?} is not supported by this server;                  no mount was installed",
                req.backend_type
            )));
        }

        // Build the opaque params map from the proto's `backend_params`.
        // The proto map is already `HashMap<String, String>` — pass
        // it directly. Empty values are handled by the provider's
        // `param()` helper (coerces empty to None).
        let peer_client = self.kernel.peer_client_arc();
        let self_address = self.kernel.self_address_string();
        let args = ObjectStoreProviderArgs {
            backend_type: req.backend_type.as_str(),
            backend_name: req.backend_name.as_str(),
            mount_path: Some(req.path.as_str()),
            backend_params: &req.backend_params,
            peer_client: &peer_client,
            self_address: self_address.as_deref(),
            runtime: self.kernel.runtime(),
        };
        let built = match provider.build(&args) {
            Ok(b) => b,
            Err(e) => {
                return error_setattr(Status::internal(format!(
                    "ObjectStoreProvider failed to build '{}' backend for {}: {e}",
                    req.backend_type, req.path,
                )));
            }
        };

        // Mount the freshly-built backend (and any remote metastore the
        // provider produced) through the kernel.
        self.mount_via_kernel(&req, ctx, built.backend, built.pending_remote_meta_store)
    }

    /// Issue the DT_MOUNT `Kernel::sys_setattr` from a `SetattrRequest` with a
    /// caller-supplied backend and optional remote metastore. Maps the kernel
    /// result onto the typed `SetattrResponse`.
    fn mount_via_kernel(
        &self,
        req: &SetattrRequest,
        ctx: &OperationContext,
        backend: Option<Arc<dyn kernel::abc::object_store::ObjectStore>>,
        remote_metastore: Option<Arc<dyn kernel::meta_store::MetaStore>>,
    ) -> SetattrResponse {
        let zone_id = if req.zone_id.is_empty() {
            kernel::ROOT_ZONE_ID
        } else {
            req.zone_id.as_str()
        };
        match self.kernel.sys_setattr(
            &req.path,
            ctx,
            req.entry_type,
            &req.backend_name,
            backend,
            None, // metastore
            None, // raft_backend
            &req.io_profile,
            zone_id,
            req.is_external,
            req.capacity as usize,
            None, // read_fd
            None, // write_fd
            req.mime_type.as_deref(),
            req.modified_at_ms,
            req.content_id.as_deref(),
            req.size,
            req.version,
            req.created_at_ms,
            req.link_target.as_deref(),
            None, // source — federation joins are not bridged over gRPC (see setattr_mount)
            remote_metastore, // remote arm installs a metastore
        ) {
            Ok(r) => SetattrResponse {
                path: r.path,
                created: r.created,
                entry_type: r.entry_type,
                is_error: false,
                error_payload: Vec::new(),
            },
            Err(err) => SetattrResponse {
                path: String::new(),
                created: false,
                entry_type: 0,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            },
        }
    }

    /// Non-mount typed setattr — create a dir / stream / pipe / link, or apply
    /// a metadata update. Sibling of [`Self::setattr_mount`]: both run a gRPC
    /// setattr through the §13 permission gate before mutating kernel state.
    /// A namespace-mutating create/update is gated exactly like a write
    /// (`Permission::Write`), so a foreign agent confined by
    /// `ForeignAgentMailboxOnly` can create only inside its mailbox — the same
    /// boundary the write seam enforces on stream/pipe appends.
    fn setattr_typed(&self, req: SetattrRequest, ctx: &OperationContext) -> SetattrResponse {
        // The kernel owns zone selection and authorization for native and RPC
        // metadata operations through the same entry point.
        let result = self.kernel.sys_setattr(
            &req.path,
            ctx,
            req.entry_type,
            &req.backend_name,
            None, // backend (non-mount entry types don't need one)
            None, // metastore
            None, // raft_backend
            &req.io_profile,
            &req.zone_id,
            req.is_external,
            req.capacity as usize,
            None, // read_fd  — DT_PIPE stdio uses the in-process AcpSubprocess path
            None, // write_fd
            req.mime_type.as_deref(),
            req.modified_at_ms,
            req.content_id.as_deref(),
            req.size,
            req.version,
            req.created_at_ms,
            req.link_target.as_deref(),
            None, // source
            None, // remote_metastore
        );

        match result {
            Ok(r) => SetattrResponse {
                path: r.path,
                created: r.created,
                entry_type: r.entry_type,
                is_error: false,
                error_payload: Vec::new(),
            },
            Err(err) => SetattrResponse {
                path: String::new(),
                created: false,
                entry_type: 0,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            },
        }
    }

    /// Test-only constructor. The gate is OPEN — a test kernel is wired before
    /// the test calls anything. [`Self::for_test_pending`] is the variant that
    /// exercises the boot window itself.
    #[cfg(test)]
    pub(crate) fn for_test(kernel: Arc<Kernel>) -> Self {
        Self::for_test_gated(kernel, DataPlaneReady::open())
    }

    /// Test-only: a service whose data-plane gate is still CLOSED.
    #[cfg(test)]
    pub(crate) fn for_test_gated(kernel: Arc<Kernel>, ready: Arc<DataPlaneReady>) -> Self {
        build_vfs_service(
            kernel,
            Arc::new(crate::auth::NoAuth),
            Default::default(),
            ready,
            "test",
            contracts::MAX_GRPC_MESSAGE_BYTES,
            None,
        )
    }
}

/// Run a blocking kernel operation off the async runtime.
///
/// VFS handlers are co-hosted on the `ZoneManager` tokio runtime that also
/// drives raft consensus. Several kernel syscalls block (DT_PIPE/DT_STREAM
/// reads, VFS write lock waits, sys_watch up to 30s). Running those inline
/// parks a worker, and enough concurrent blocking calls starve the raft-
/// shared runtime. Offloading to the blocking pool keeps async workers free.
pub(crate) async fn run_blocking<F, T>(f: F) -> Result<T, Status>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Status::internal(format!("kernel blocking task join error: {e}")))
}

#[tonic::async_trait]
impl NexusVfsService for VfsServiceImpl {
    async fn write_stream_once(
        &self,
        req: Request<WriteStreamOnceRequest>,
    ) -> Result<Response<WriteStreamOnceResponse>, Status> {
        self.append_stream_once(req).await
    }

    async fn read_guarded(
        &self,
        req: Request<ReadGuardedRequest>,
    ) -> Result<Response<ReadVersionedResponse>, Status> {
        self.read_guarded_content(req).await
    }

    async fn write_guarded(
        &self,
        req: Request<WriteGuardedRequest>,
    ) -> Result<Response<WriteIfVersionResponse>, Status> {
        self.write_guarded_content(req).await
    }

    async fn read_versioned(
        &self,
        req: Request<ReadVersionedRequest>,
    ) -> Result<Response<ReadVersionedResponse>, Status> {
        self.read_versioned_content(req).await
    }

    async fn write_if_version(
        &self,
        req: Request<WriteIfVersionRequest>,
    ) -> Result<Response<WriteIfVersionResponse>, Status> {
        self.write_content_if_version(req).await
    }

    async fn chmod(&self, req: Request<ChmodRequest>) -> Result<Response<ChmodResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(value) => value,
            Err(status) => return Ok(Response::new(error_chmod(status))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Write, &ctx) {
            return Ok(Response::new(error_chmod(status)));
        }
        let kernel = self.kernel.clone();
        let result = run_blocking(move || kernel.set_file_mode(&req.path, &ctx, req.mode)).await?;
        Ok(Response::new(match result {
            Ok(()) => ChmodResponse {
                is_error: false,
                error_payload: Vec::new(),
            },
            Err(error) => ChmodResponse {
                is_error: true,
                error_payload: encode_kernel_error(&error),
            },
        }))
    }

    async fn read(&self, req: Request<ReadRequest>) -> Result<Response<ReadResponse>, Status> {
        let ctx = match self.request_context(&req).await {
            Ok(ctx) => ctx,
            Err(s) => return Ok(Response::new(error_read(s))),
        };
        let body = req.get_ref();
        let (timeout_ms, offset) = (body.timeout_ms, body.offset);
        let read_res = if self.peer_mounts.get().is_some() {
            self.shared_file_read(
                &req,
                &body.path,
                &ctx,
                timeout_ms,
                contracts::FileRange {
                    offset,
                    length: None,
                },
            )
            .await
        } else {
            let kernel = self.kernel.clone();
            let path = req.into_inner().path;
            run_blocking(move || KernelSyscall::sys_read(&*kernel, &path, &ctx, timeout_ms, offset))
                .await?
        };
        match read_res {
            Ok(result) => Ok(Response::new(read_response(result))),
            Err(err) => Ok(Response::new(ReadResponse {
                content: Vec::new(),
                content_id: String::new(),
                size: 0,
                gen: 0,
                is_error: true,
                error_payload: encode_kernel_error(&err),
                entry_type: 0,
                stream_next_offset: None,
                post_hook_needed: false,
            })),
        }
    }

    async fn write(&self, req: Request<WriteRequest>) -> Result<Response<WriteResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_write(s))),
        };
        // No federation guard: ctx.zone_perms is enforced inside sys_write's
        // permission gate (kernel::dispatch.rs:101) — same SSOT as Call.
        // Offload: sys_write waits on VFS write lock
        let kernel = self.kernel.clone();
        let path = req.path;
        let content = req.content;
        let write_res =
            run_blocking(move || KernelSyscall::sys_write(&*kernel, &path, &ctx, &content, 0))
                .await?;
        match write_res {
            Ok(result) => Ok(Response::new(WriteResponse {
                content_id: result.content_id.unwrap_or_default(),
                size: result.size as i64,
                gen: result.gen,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(WriteResponse {
                content_id: String::new(),
                size: 0,
                gen: 0,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn delete(
        &self,
        req: Request<DeleteRequest>,
    ) -> Result<Response<DeleteResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_delete(s))),
        };
        // No federation guard: ctx.zone_perms is enforced inside sys_unlink's
        // permission gate (kernel::dispatch.rs:101) — same SSOT as Call.
        // Offload: sys_unlink waits on VFS write lock
        let kernel = self.kernel.clone();
        let path = req.path;
        let recursive = req.recursive;
        let del_res =
            run_blocking(move || KernelSyscall::sys_unlink(&*kernel, &path, &ctx, recursive))
                .await?;
        match del_res {
            // `success: Some(result.hit)` — the wire distinguishes
            // "deleted" (`Some(true)`) from "not-found idempotent
            // no-op" (`Some(false)`) from "error" (`is_error=true`,
            // success left unset by proto3 default).  See issue #8
            // for the ambiguity this optional replaces.
            Ok(result) => Ok(Response::new(DeleteResponse {
                success: Some(result.hit),
                is_error: false,
                error_payload: Vec::new(),
                entry_type: result.entry_type as u32,
                path: result.path,
                content_id: result.content_id.unwrap_or_default(),
                size: result.size,
            })),
            Err(err) => {
                Ok(Response::new(DeleteResponse {
                    // Definite non-success on kernel error: emit
                    // `Some(false)` so the wire tells the client
                    // "we tried and it definitely did not succeed"
                    // — distinct from "field never populated".
                    success: Some(false),
                    is_error: true,
                    error_payload: encode_kernel_error(&err),
                    entry_type: 0,
                    path: String::new(),
                    content_id: String::new(),
                    size: 0,
                }))
            }
        }
    }

    async fn mkdir(&self, req: Request<MkdirRequest>) -> Result<Response<MkdirResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_mkdir(s))),
        };
        match KernelConvenience::mkdir(&*self.kernel, &req.path, &ctx, req.parents, req.exist_ok) {
            Ok(r) => Ok(Response::new(MkdirResponse {
                hit: r.hit,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(MkdirResponse {
                hit: false,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn stat(&self, req: Request<StatRequest>) -> Result<Response<StatResponse>, Status> {
        let peer_probe = req.metadata().contains_key(PEER_STAT);
        let mut ctx = match self.request_context(&req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_stat(s))),
        };
        let body = req.get_ref();
        if !body.zone_id.is_empty() {
            ctx.zone_id.clone_from(&body.zone_id);
        }
        if peer_probe || self.peer_mounts.get().is_none() {
            if let Err(status) = self.authorize_path(&body.path, Permission::Read, &ctx) {
                return Ok(Response::new(error_stat(status)));
            }
        }
        let observation = if peer_probe {
            if ctx.subject_type != "node" && !ctx.is_system {
                return Err(Status::permission_denied(
                    "peer Stat requires a node identity",
                ));
            }
            self.kernel
                .stat_for_peer(&body.path, &ctx.zone_id)
                .map(stat_response)
        } else if self.peer_mounts.get().is_some() {
            self.shared_stats(&req, std::slice::from_ref(&body.path), &ctx)
                .await
                .and_then(|mut stats| {
                    stats
                        .pop()
                        .ok_or_else(|| KernelError::IOError("missing Stat response".into()))
                })
        } else {
            self.kernel
                .try_stat(&body.path, &ctx.zone_id)
                .map(stat_response)
        };
        let stat = match observation {
            Ok(stat) => stat,
            Err(error @ (KernelError::WouldBlock(_) | KernelError::MetadataVisibility(_))) => {
                return Err(stat_status(error))
            }
            Err(error) => {
                return Ok(Response::new(StatResponse {
                    is_error: true,
                    error_payload: encode_kernel_error(&error),
                    ..Default::default()
                }));
            }
        };
        Ok(Response::new(stat))
    }

    async fn inspect_target(
        &self,
        req: Request<InspectTargetRequest>,
    ) -> Result<Response<InspectTargetResponse>, Status> {
        use kernel::kernel::vfs_proto::inspect_target_request::Access;
        let (mut ctx, req) = self.authenticate(req).await?;
        if !req.zone_id.is_empty() {
            ctx.zone_id = req.zone_id;
        }
        let permission = match Access::try_from(req.access) {
            Ok(Access::Read) => Permission::Read,
            Ok(Access::Write) => Permission::Write,
            _ => {
                return Err(Status::invalid_argument(
                    "target access must be READ or WRITE",
                ))
            }
        };
        self.authorize_path(&req.path, permission, &ctx)?;
        Ok(Response::new(
            match self.kernel.inspect_target(&req.path, permission, &ctx) {
                Ok(target) => InspectTargetResponse {
                    path: target.path,
                    entry_type: target.entry_type.map(i32::from),
                    ..Default::default()
                },
                Err(error) => InspectTargetResponse {
                    is_error: true,
                    error_payload: encode_kernel_error(&error),
                    ..Default::default()
                },
            },
        ))
    }

    async fn observe_native_directory(
        &self,
        req: Request<NativeSourceRequest>,
    ) -> Result<Response<ReaddirResponse>, Status> {
        self.observe_agent_source(req, Kernel::selected_native_directory)
            .await
            .map(|result| Response::new(crate::grpc_native::directory_response(result)))
    }

    async fn read_native_file(
        &self,
        req: Request<NativeFileReadRequest>,
    ) -> Result<Response<NativeFileReadResponse>, Status> {
        let (metadata, extensions, read) = req.into_parts();
        let source = read
            .source
            .ok_or_else(|| Status::invalid_argument("native source is required"))?;
        if read.length as usize > self.max_message_bytes {
            return Err(Status::resource_exhausted(
                "file range exceeds the transport limit",
            ));
        }
        let req = Request::from_parts(metadata, extensions, source);
        let read = self
            .observe_agent_source(req, move |kernel, source, ctx| {
                kernel.read_selected_native_file(source, ctx, read.offset, read.length)
            })
            .await?
            .ok_or_else(|| Status::not_found("file is absent on the selected disk"))?;
        let response = NativeFileReadResponse {
            content: read.bytes,
            file_size: read.size,
        };
        if prost::Message::encoded_len(&response) > self.max_message_bytes {
            return Err(Status::resource_exhausted(
                "file response exceeds the transport limit",
            ));
        }
        Ok(Response::new(response))
    }

    async fn resolve_mounted_file_owner(
        &self,
        req: Request<MountedPathRequest>,
    ) -> Result<Response<MountedFileOwner>, Status> {
        self.published_file_owner(req).await.map(Response::new)
    }

    async fn read_mounted_file(
        &self,
        req: Request<MountedFileReadRequest>,
    ) -> Result<Response<MountedFileReadResponse>, Status> {
        self.read_published_mount(req).await.map(Response::new)
    }

    async fn stat_mounted_file(
        &self,
        req: Request<MountedPathRequest>,
    ) -> Result<Response<StatResponse>, Status> {
        self.stat_published_mount(req).await.map(Response::new)
    }

    async fn stat_native_file(
        &self,
        req: Request<NativeSourceRequest>,
    ) -> Result<Response<StatResponse>, Status> {
        self.observe_agent_source(req, Kernel::stat_selected_native_file)
            .await
            .map(|stat| Response::new(stat_response(stat)))
    }

    async fn readdir(
        &self,
        req: Request<ReaddirRequest>,
    ) -> Result<Response<ReaddirResponse>, Status> {
        let mut ctx = match self.request_context(&req).await {
            Ok(ctx) => ctx,
            Err(s) => return Ok(Response::new(error_readdir(s))),
        };
        if !req.get_ref().zone_id.is_empty() {
            ctx.zone_id.clone_from(&req.get_ref().zone_id);
        }
        if !req.get_ref().from_peer
            && req.get_ref().native_relative_path.is_none()
            && self.peer_mounts.get().is_some()
        {
            let listing = self
                .shared_native_directory(&req, &ctx)
                .await
                .unwrap_or_else(|error| ReaddirResponse {
                    is_error: true,
                    error_payload: encode_kernel_error(&error),
                    ..Default::default()
                });
            return Ok(Response::new(listing));
        }
        let req = req.into_inner();
        let zone_id = ctx.zone_id.as_str();
        let expected = req.native_relative_path.as_deref();
        if expected.is_some() && !req.from_peer {
            return Ok(Response::new(error_readdir(Status::invalid_argument(
                "native directory observation requires a peer listing",
            ))));
        }
        let scan = if let Some(relative) = expected {
            self.kernel
                .peer_directory(&req.path, relative, &ctx)
                .map(|scan| (scan.entries, Some(scan.native)))
        } else {
            if let Err(status) = self.authorize_path(&req.path, Permission::Read, &ctx) {
                return Ok(Response::new(error_readdir(status)));
            }
            if req.from_peer {
                self.kernel
                    .sys_readdir_peer_dispatch(&req.path, zone_id, ctx.is_admin)
            } else {
                let opts = kernel::kernel::syscall::ReaddirOpts {
                    recursive: req.recursive,
                    // Apply the cap after authorization so hidden names cannot fill a page.
                    limit: None,
                };
                self.kernel
                    .sys_readdir_checked(&req.path, zone_id, ctx.is_admin, opts)
            }
            .map(|entries| (entries, None))
        };
        let (entries, native) = match scan {
            Ok(entries) => entries,
            Err(err) => {
                return Ok(Response::new(ReaddirResponse {
                    native_directory: None,
                    entries: Vec::new(),
                    is_error: true,
                    error_payload: encode_kernel_error(&err),
                }))
            }
        };
        let mut mapped = Vec::new();
        for (name, dt) in entries {
            if expected.is_none() {
                match self.authorize_path(&name, Permission::Read, &ctx) {
                    Ok(()) => {}
                    Err(status) if status.code() == tonic::Code::PermissionDenied => continue,
                    Err(status) => return Ok(Response::new(error_readdir(status))),
                }
            }
            mapped.push(ReaddirEntry {
                name,
                entry_type: dt as u32,
            });
            if !req.from_peer && req.limit != 0 && mapped.len() >= req.limit as usize {
                break;
            }
        }
        Ok(Response::new(ReaddirResponse {
            native_directory: native.map(|dir| {
                kernel::kernel::vfs_proto::NativeDirectoryObservation {
                    installation: dir.receipt.installation.to_vec(),
                    revision: dir.receipt.revision.get(),
                    present: dir.present,
                }
            }),
            entries: mapped,
            is_error: false,
            error_payload: Vec::new(),
        }))
    }

    async fn setattr(
        &self,
        req: Request<SetattrRequest>,
    ) -> Result<Response<SetattrResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_setattr(s))),
        };
        let service = self.clone();
        let response = run_blocking(move || {
            if req.entry_type == 2 {
                service.setattr_mount(req, &ctx)
            } else {
                service.setattr_typed(req, &ctx)
            }
        })
        .await?;
        Ok(Response::new(response))
    }

    async fn rename(
        &self,
        req: Request<RenameRequest>,
    ) -> Result<Response<RenameResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_rename(s))),
        };
        // Offload: sys_rename waits on VFS write lock
        let kernel = self.kernel.clone();
        let path = req.path;
        let new_path = req.new_path;
        let rename_res =
            run_blocking(move || KernelSyscall::sys_rename(&*kernel, &path, &new_path, &ctx))
                .await?;
        match rename_res {
            Ok(r) => Ok(Response::new(RenameResponse {
                hit: r.hit,
                success: r.success,
                is_directory: r.is_directory,
                old_content_id: r.old_content_id,
                old_size: r.old_size,
                old_version: r.old_version,
                old_modified_at_ms: r.old_modified_at_ms,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(RenameResponse {
                hit: false,
                success: false,
                is_directory: false,
                old_content_id: None,
                old_size: None,
                old_version: None,
                old_modified_at_ms: None,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn copy(&self, req: Request<CopyRequest>) -> Result<Response<CopyResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_copy(s))),
        };
        // Offload: sys_copy waits on VFS write lock
        let kernel = self.kernel.clone();
        let src = req.src;
        let dst = req.dst;
        let copy_res =
            run_blocking(move || KernelSyscall::sys_copy(&*kernel, &src, &dst, &ctx)).await?;
        match copy_res {
            Ok(r) => Ok(Response::new(CopyResponse {
                hit: r.hit,
                dst_path: r.dst_path,
                content_id: r.content_id,
                size: r.size,
                version: r.version,
                gen: r.gen,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(CopyResponse {
                hit: false,
                dst_path: String::new(),
                content_id: None,
                size: 0,
                version: 0,
                gen: 0,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn lock(&self, req: Request<LockRequest>) -> Result<Response<LockResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_lock(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Write, &ctx) {
            return Ok(Response::new(error_lock(status)));
        }
        // Match the Call wire surface (mode / max_holders / ttl_secs are
        // hardcoded on the JSON path; expose only when there's a caller
        // that needs to vary them).
        let ttl_secs = req.timeout_ms / 1000 + 1;
        // Offload: sys_lock may contend on lock table
        let kernel = self.kernel.clone();
        let path = req.path;
        let lock_id_req = req.lock_id;
        let lock_res =
            run_blocking(move || kernel.sys_lock(&path, &lock_id_req, 1, ttl_secs, "")).await?;
        match lock_res {
            Ok(Some(id)) => Ok(Response::new(LockResponse {
                acquired: true,
                lock_id: id,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Ok(None) => Ok(Response::new(LockResponse {
                acquired: false,
                lock_id: String::new(),
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(LockResponse {
                acquired: false,
                lock_id: String::new(),
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn unlock(
        &self,
        req: Request<UnlockRequest>,
    ) -> Result<Response<UnlockResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_unlock(s))),
        };
        if req.force && !ctx.is_admin && !ctx.is_system {
            return Ok(Response::new(error_unlock(Status::permission_denied(
                "force unlock requires an administrator",
            ))));
        }
        if let Err(status) = self.authorize_path(&req.path, Permission::Write, &ctx) {
            return Ok(Response::new(error_unlock(status)));
        }
        // Distributed locks synchronously propose through the Raft runtime,
        // just like acquisition. Keep both operations off async workers.
        let kernel = self.kernel.clone();
        let unlocked =
            run_blocking(move || kernel.sys_unlock(&req.path, &req.lock_id, req.force)).await?;
        match unlocked {
            Ok(released) => Ok(Response::new(UnlockResponse {
                released,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(UnlockResponse {
                released: false,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn watch(&self, req: Request<WatchRequest>) -> Result<Response<WatchResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_watch(s))),
        };
        if let Err(status) =
            self.authorize_path(Self::watch_scope(&req.path), Permission::Read, &ctx)
        {
            return Ok(Response::new(error_watch(status)));
        }
        // Offload: sys_watch blocks up to 30s waiting for events
        let kernel = self.kernel.clone();
        let path = req.path;
        let timeout_ms = req.timeout_ms;
        let matched = run_blocking(move || {
            kernel
                .sys_watch(&path, timeout_ms)
                .map(|evt| (evt.path().to_string(), format!("{:?}", evt.event_type)))
        })
        .await?;
        if let Some((path, _)) = &matched {
            if let Err(status) = self.authorize_path(path, Permission::Read, &ctx) {
                return Ok(Response::new(error_watch(status)));
            }
        }
        match matched {
            Some((path, event_type)) => Ok(Response::new(WatchResponse {
                matched: true,
                path,
                event_type,
                is_error: false,
                error_payload: Vec::new(),
            })),
            None => Ok(Response::new(WatchResponse {
                matched: false,
                path: String::new(),
                event_type: String::new(),
                is_error: false,
                error_payload: Vec::new(),
            })),
        }
    }

    async fn get_xattr(
        &self,
        req: Request<GetXattrRequest>,
    ) -> Result<Response<GetXattrResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_get_xattr(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Read, &ctx) {
            return Ok(Response::new(error_get_xattr(status)));
        }
        match KernelConvenience::get_xattr(&*self.kernel, &req.path, &req.key, &ctx.zone_id) {
            Ok(Some(value)) => Ok(Response::new(GetXattrResponse {
                found: true,
                value,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Ok(None) => Ok(Response::new(GetXattrResponse {
                found: false,
                value: String::new(),
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(GetXattrResponse {
                found: false,
                value: String::new(),
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn set_xattr(
        &self,
        req: Request<SetXattrRequest>,
    ) -> Result<Response<SetXattrResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_set_xattr(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Write, &ctx) {
            return Ok(Response::new(error_set_xattr(status)));
        }
        match KernelConvenience::set_xattr(
            &*self.kernel,
            &req.path,
            &req.key,
            req.value,
            &ctx.zone_id,
        ) {
            Ok(()) => Ok(Response::new(SetXattrResponse {
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(SetXattrResponse {
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn get_xattr_bulk(
        &self,
        req: Request<GetXattrBulkRequest>,
    ) -> Result<Response<GetXattrBulkResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_get_xattr_bulk(s))),
        };
        for path in &req.paths {
            if let Err(status) = self.authorize_path(path, Permission::Read, &ctx) {
                return Ok(Response::new(error_get_xattr_bulk(status)));
            }
        }
        match KernelConvenience::get_xattr_bulk(&*self.kernel, &req.paths, &req.key, &ctx.zone_id) {
            Ok(rows) => Ok(Response::new(GetXattrBulkResponse {
                items: rows
                    .into_iter()
                    .map(|(p, v)| GetXattrBulkItem {
                        path: p,
                        found: v.is_some(),
                        value: v.unwrap_or_default(),
                    })
                    .collect(),
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(GetXattrBulkResponse {
                items: Vec::new(),
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn close_pipe(&self, req: Request<IpcPathRequest>) -> Result<Response<IpcAck>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_ipc_ack(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Write, &ctx) {
            return Ok(Response::new(error_ipc_ack(status)));
        }
        match self.kernel.close_pipe(&req.path) {
            Ok(()) => Ok(Response::new(IpcAck {
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(IpcAck {
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn has_pipe(
        &self,
        req: Request<IpcPathRequest>,
    ) -> Result<Response<IpcHasResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_ipc_has(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Read, &ctx) {
            return Ok(Response::new(error_ipc_has(status)));
        }
        Ok(Response::new(IpcHasResponse {
            present: self.kernel.has_pipe(&req.path),
            is_error: false,
            error_payload: Vec::new(),
        }))
    }

    async fn close_all_pipes(&self, req: Request<IpcEmpty>) -> Result<Response<IpcAck>, Status> {
        let (ctx, _req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_ipc_ack(s))),
        };
        if !ctx.is_admin && !ctx.is_system {
            return Ok(Response::new(error_ipc_ack(Status::permission_denied(
                "closing all pipes requires an administrator",
            ))));
        }
        self.kernel.close_all_pipes();
        Ok(Response::new(IpcAck {
            is_error: false,
            error_payload: Vec::new(),
        }))
    }

    async fn close_stream(&self, req: Request<IpcPathRequest>) -> Result<Response<IpcAck>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_ipc_ack(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Write, &ctx) {
            return Ok(Response::new(error_ipc_ack(status)));
        }
        match self.kernel.close_stream(&req.path) {
            Ok(()) => Ok(Response::new(IpcAck {
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(IpcAck {
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn has_stream(
        &self,
        req: Request<IpcPathRequest>,
    ) -> Result<Response<IpcHasResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_ipc_has(s))),
        };
        if let Err(status) = self.authorize_path(&req.path, Permission::Read, &ctx) {
            return Ok(Response::new(error_ipc_has(status)));
        }
        Ok(Response::new(IpcHasResponse {
            present: self.kernel.has_stream(&req.path),
            is_error: false,
            error_payload: Vec::new(),
        }))
    }

    async fn stream_write_nowait(
        &self,
        req: Request<StreamWriteRequest>,
    ) -> Result<Response<StreamWriteResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_stream_write(s))),
        };
        // Go through the `sys_write` SYSCALL — a service must not reach past it
        // into a lower-level kernel method (`stream_write_nowait`). `sys_write`
        // runs the SAME §13 write gate + from-stamp hooks and, on the DT_STREAM
        // branch, appends via `StreamManager::write_nowait` (push + wake tail
        // readers); `size` is the offset the frame landed at. Offload like the
        // Write RPC — `sys_write` may block on a lock.
        let kernel = self.kernel.clone();
        let path = req.path;
        let data = req.data;
        let write_res =
            run_blocking(move || KernelSyscall::sys_write(&*kernel, &path, &ctx, &data, 0)).await?;
        match write_res {
            Ok(result) => Ok(Response::new(StreamWriteResponse {
                offset: result.size,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(StreamWriteResponse {
                offset: 0,
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn stream_read_at(
        &self,
        req: Request<StreamReadAtRequest>,
    ) -> Result<Response<StreamReadAtResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_stream_read(s))),
        };
        // The kernel wrapper `sys_stream_read_at` runs the §13 gate then
        // delegates to the pure ipc read; the transport only marshals + (for
        // blocking) offloads to a blocking thread. Authz stays in the kernel.
        let offset = req.offset as usize;
        let result = if req.blocking {
            let kernel = self.kernel.clone();
            let path = req.path.clone();
            let timeout_ms = req.timeout_ms;
            let ctx = ctx.clone();
            run_blocking(move || kernel.sys_stream_read_at(&path, offset, timeout_ms, &ctx)).await?
        } else {
            self.kernel.sys_stream_read_at(&req.path, offset, 0, &ctx)
        };
        match result {
            Ok(Some((data, next))) => Ok(Response::new(StreamReadAtResponse {
                data,
                next_offset: next as u64,
                eof: false,
                is_error: false,
                error_payload: Vec::new(),
                timed_out: false,
            })),
            Ok(None) => Ok(Response::new(StreamReadAtResponse {
                data: Vec::new(),
                next_offset: req.offset,
                eof: true,
                is_error: false,
                error_payload: Vec::new(),
                timed_out: false,
            })),
            // A BLOCKING read that reaches its timeout with no frame is NOT a wire
            // error — it is a normal long-poll expiry, semantically identical to the
            // non-blocking `Ok(None)` "nothing ready" case above. Collapse it to the
            // same `eof` (same cursor) so a tail-follow client (`watch`) re-polls
            // instead of tearing the tail down; without this, a mailbox tail idle
            // longer than one timeout window dies on its first quiet period. The
            // kernel syscall deliberately keeps returning `Err(WouldBlock)` (its Rust
            // contract is unchanged); only this wire boundary unifies timeout+empty
            // into one "no frame yet" signal. `WouldBlock` can only arise from the
            // blocking path here; a closed stream is a distinct `Closed` error and
            // still surfaces as `is_error`.
            Err(KernelError::WouldBlock(_)) => Ok(Response::new(StreamReadAtResponse {
                data: Vec::new(),
                next_offset: req.offset,
                eof: true,
                is_error: false,
                error_payload: Vec::new(),
                timed_out: true,
            })),
            Err(err) => Ok(Response::new(StreamReadAtResponse {
                data: Vec::new(),
                next_offset: 0,
                eof: false,
                is_error: true,
                error_payload: encode_kernel_error(&err),
                timed_out: false,
            })),
        }
    }

    async fn stream_collect_all(
        &self,
        req: Request<IpcPathRequest>,
    ) -> Result<Response<StreamCollectAllResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Ok(Response::new(error_stream_collect(s))),
        };
        // The kernel wrapper `sys_stream_collect_all` runs the §13 gate then
        // delegates to the pure ipc drain; authz stays in the kernel.
        match self.kernel.sys_stream_collect_all(&req.path, &ctx) {
            Ok(data) => Ok(Response::new(StreamCollectAllResponse {
                data,
                is_error: false,
                error_payload: Vec::new(),
            })),
            Err(err) => Ok(Response::new(StreamCollectAllResponse {
                data: Vec::new(),
                is_error: true,
                error_payload: encode_kernel_error(&err),
            })),
        }
    }

    async fn ping(&self, req: Request<PingRequest>) -> Result<Response<PingResponse>, Status> {
        let (ctx, _req) = self.authenticate(req).await?;
        let uptime = self.server_started_at.elapsed().as_secs() as i64;
        self.started_secs.store(uptime as u64, Ordering::Relaxed);
        Ok(Response::new(PingResponse {
            version: self.server_version.to_string(),
            zone_id: ctx.zone_id,
            uptime_seconds: uptime,
            conditional_content_version: 1,
        }))
    }

    async fn batch_read(
        &self,
        req: Request<BatchReadRequest>,
    ) -> Result<Response<BatchReadResponse>, Status> {
        self.read_batch_for(req, None).await
    }

    async fn read_from_device(
        &self,
        req: Request<ReadFromDeviceRequest>,
    ) -> Result<Response<BatchReadResponse>, Status> {
        let device = std::num::NonZeroU64::new(req.get_ref().device_id)
            .ok_or_else(|| Status::invalid_argument("device ID must be nonzero"))?;
        let req = req.map(|body| BatchReadRequest {
            auth_token: body.auth_token,
            items: body.items,
        });
        self.read_batch_for(req, Some(device)).await
    }

    async fn batch_stat(
        &self,
        req: Request<BatchStatRequest>,
    ) -> Result<Response<BatchStatResponse>, Status> {
        let mut ctx = self.request_context(&req).await?;
        let body = req.get_ref();
        if !body.zone_id.is_empty() {
            ctx.zone_id.clone_from(&body.zone_id);
        }
        let results = if self.peer_mounts.get().is_some() {
            self.shared_stats(&req, &body.paths, &ctx)
                .await
                .map_err(stat_status)?
        } else {
            for path in &body.paths {
                self.authorize_path(path, Permission::Read, &ctx)?;
            }
            self.kernel
                .try_stat_batch(&body.paths, &ctx.zone_id)
                .map_err(stat_status)?
                .into_iter()
                .map(stat_response)
                .collect()
        };
        let mapped = results
            .into_iter()
            .map(|s| BatchStatItem {
                found: s.found,
                path: s.path,
                size: s.size,
                content_id: s.content_id,
                mime_type: s.mime_type,
                is_directory: s.is_directory,
                entry_type: s.entry_type,
                mode: s.mode,
                version: s.version,
                gen: s.gen,
                zone_id: s.zone_id,
                created_at_ms: s.created_at_ms,
                modified_at_ms: s.modified_at_ms,
                last_writer_address: s.last_writer_address,
                link_target: s.link_target,
                owner_id: s.owner_id,
            })
            .collect();
        Ok(Response::new(BatchStatResponse { results: mapped }))
    }

    async fn batch_write(
        &self,
        req: Request<BatchWriteRequest>,
    ) -> Result<Response<BatchWriteResponse>, Status> {
        let (ctx, req) = match self.authenticate(req).await {
            Ok(v) => v,
            Err(s) => return Err(s),
        };
        // Each item uses the ordinary completed write and retains its own outcome.
        let items: Vec<(String, Vec<u8>)> = req
            .items
            .into_iter()
            .map(|it| (it.path, it.content))
            .collect();

        // Offload: batch write waits on VFS write lock per item
        let kernel = self.kernel.clone();
        let results =
            run_blocking(move || KernelConvenience::write_batch(&*kernel, &items, &ctx)).await?;

        let mapped: Vec<BatchWriteItemResponse> = results
            .into_iter()
            .map(|r| match r {
                Ok(r) => BatchWriteItemResponse {
                    content_id: r.content_id.unwrap_or_default(),
                    size: r.size as i64,
                    gen: r.gen,
                    version: r.version,
                    is_error: false,
                    error_payload: Vec::new(),
                },
                Err(e) => BatchWriteItemResponse {
                    content_id: String::new(),
                    size: 0,
                    gen: 0,
                    version: 0,
                    is_error: true,
                    error_payload: encode_kernel_error(&e),
                },
            })
            .collect();

        Ok(Response::new(BatchWriteResponse { results: mapped }))
    }

    async fn call(&self, req: Request<CallRequest>) -> Result<Response<CallResponse>, Status> {
        let ctx = self.request_context(&req).await?;
        self.admit_service_call(&req)?;
        let req = req.into_inner();
        // Offload: call dispatch may invoke blocking kernel ops
        let kernel = self.kernel.clone();
        let method = req.method;
        let payload = req.payload;
        // A dot-notation service call ("svc.method") arriving before boot
        // enlisted the services used to get a lying terminal "service not
        // found", and was held here by a private wait. That wait is gone:
        // `authenticate` above now holds EVERY request until the data plane is
        // open, and a gate is only opened by a boot that has already enlisted
        // its services — so by the time dispatch runs, "not found" means it.
        let limit = self.max_message_bytes;
        run_blocking(move || {
            crate::call_dispatch::dispatch_with_limit(&kernel, &ctx, &method, &payload, limit)
        })
        .await?
    }
}

/// Spawn the VFS gRPC server on a dedicated tokio runtime and return a
/// shutdown handle.
pub fn spawn(
    kernel: Arc<Kernel>,
    cfg: VfsGrpcConfig,
    auth: Arc<dyn AuthProvider>,
) -> Result<VfsGrpcHandle, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("nexus-vfs-grpc")
        .enable_all()
        .build()
        .map_err(|e| format!("vfs-grpc runtime: {e}"))?;

    // The standalone spawn() path has no cross-org trust plane (it's the
    // single-node/dev server); an empty slot ⇒ local-only resolution.
    // Standalone server: the caller wired the kernel it hands us BEFORE
    // calling `spawn`, so there is no boot window to gate — the gate opens
    // immediately. (The cluster daemon is the opposite case; see
    // `DataPlaneReady`.)
    let routes = build_vfs_routes(
        kernel,
        auth,
        Arc::new(std::sync::OnceLock::new()),
        DataPlaneReady::open(),
        cfg.max_message_bytes,
        &cfg.server_version,
    );

    let mut server_builder = lib::transport_primitives::apply_server_limits(Server::builder())
        .timeout(std::time::Duration::from_secs(60));

    if let Some(tls) = cfg.tls {
        // Pin the rustls provider before tonic builds the VFS server TLS
        // config (see `ensure_crypto_provider` — rustls 0.23 panics on an
        // ambiguous provider set, which the Linux graph produces).
        lib::transport_primitives::ensure_crypto_provider();
        let identity = tonic::transport::Identity::from_pem(&tls.cert_pem, &tls.key_pem);
        let ca = tonic::transport::Certificate::from_pem(&tls.ca_pem);
        let tls_cfg = tonic::transport::ServerTlsConfig::new()
            .identity(identity)
            .client_ca_root(ca);
        server_builder = server_builder
            .tls_config(tls_cfg)
            .map_err(|e| format!("TLS config: {e}"))?;
    }

    let router = server_builder.add_routes(routes);

    let (tx, rx) = oneshot::channel::<()>();
    let bind = cfg.bind_addr;
    runtime.spawn(async move {
        let result = router
            .serve_with_shutdown(bind, async move {
                let _ = rx.await;
            })
            .await;
        if let Err(e) = result {
            tracing::error!("VFS gRPC server stopped: {e}");
        }
    });

    Ok(VfsGrpcHandle {
        shutdown_tx: Some(tx),
        runtime: Some(runtime),
    })
}

/// Build the VFS gRPC service as type-erased `tonic::service::Routes`.
///
/// Returns `Routes` (not a concrete generic type) so callers don't
/// need to name `VfsServiceImpl`, keeping it `pub(crate)`.
///
/// Used by:
/// - `nexusd-cluster`: passes the Routes to `ZoneManager` for shared-port co-hosting.
/// - `spawn()`: wraps the Routes in a standalone tonic server.
pub fn build_vfs_routes(
    kernel: Arc<Kernel>,
    auth: Arc<dyn AuthProvider>,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    ready: Arc<DataPlaneReady>,
    max_message_bytes: usize,
    server_version: &str,
) -> tonic::service::Routes {
    build_cluster_vfs_routes(
        kernel,
        auth,
        foreign_ca_verifier,
        ready,
        max_message_bytes,
        server_version,
    )
    .0
}

/// Build a VFS endpoint whose native mounts can use the live cluster transport at boot.
pub fn build_cluster_vfs_routes(
    kernel: Arc<Kernel>,
    auth: Arc<dyn AuthProvider>,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    ready: Arc<DataPlaneReady>,
    max_message_bytes: usize,
    server_version: &str,
) -> (tonic::service::Routes, PeerMountSlot) {
    let service = build_vfs_service(
        kernel,
        auth,
        foreign_ca_verifier,
        ready,
        server_version,
        max_message_bytes,
        None,
    );
    let mounts = service.peer_mounts.clone();
    (vfs_routes(service, max_message_bytes), mounts)
}

/// Build the same typed VFS surface with confinement to one user runtime.
pub fn build_user_runtime_routes(
    kernel: Arc<Kernel>,
    auth: Arc<dyn AuthProvider>,
    scope: RuntimeScope,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    ready: Arc<DataPlaneReady>,
    max_message_bytes: usize,
    server_version: &str,
) -> tonic::service::Routes {
    vfs_routes(
        build_vfs_service(
            kernel,
            auth,
            foreign_ca_verifier,
            ready,
            server_version,
            max_message_bytes,
            Some(Arc::new(scope)),
        ),
        max_message_bytes,
    )
}

/// Build a root gateway whose session-agent requests use deployment placement.
pub fn build_runtime_gateway_routes(
    kernel: Arc<Kernel>,
    auth: Arc<dyn AuthProvider>,
    resolver: Arc<dyn UserRuntimeResolver>,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    ready: Arc<DataPlaneReady>,
    max_message_bytes: usize,
    server_version: &str,
) -> tonic::service::Routes {
    let local = build_vfs_service(
        kernel,
        auth,
        foreign_ca_verifier,
        ready,
        server_version,
        max_message_bytes,
        None,
    );
    vfs_routes(
        UserRuntimeGateway {
            local,
            resolver,
            max_message_bytes,
        },
        max_message_bytes,
    )
}

pub(crate) fn build_vfs_service(
    kernel: Arc<Kernel>,
    auth: Arc<dyn AuthProvider>,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    ready: Arc<DataPlaneReady>,
    server_version: &str,
    max_message_bytes: usize,
    runtime_scope: Option<Arc<RuntimeScope>>,
) -> VfsServiceImpl {
    VfsServiceImpl {
        max_message_bytes,
        peer_mounts: Default::default(),
        kernel,
        auth,
        runtime_scope,
        foreign_ca_verifier,
        ready,
        server_started_at: Instant::now(),
        server_version: Arc::from(server_version),
        started_secs: Arc::new(AtomicU64::new(0)),
    }
}

fn vfs_routes<T: NexusVfsService>(svc: T, max_message_bytes: usize) -> tonic::service::Routes {
    let server = NexusVfsServiceServer::new(svc)
        .max_decoding_message_size(max_message_bytes)
        .max_encoding_message_size(max_message_bytes);
    tonic::service::Routes::new(server)
}

// ── Helpers ──────────────────────────────────────────────────────────

pub(crate) fn read_response(result: kernel::kernel::SysReadResult) -> ReadResponse {
    let bytes = result.data.unwrap_or_default();
    ReadResponse {
        size: bytes.len() as i64,
        content: bytes,
        content_id: result.content_id.unwrap_or_default(),
        gen: result.gen,
        is_error: false,
        error_payload: Vec::new(),
        entry_type: result.entry_type as i32,
        stream_next_offset: result.stream_next_offset.map(|v| v as u64),
        post_hook_needed: result.post_hook_needed,
    }
}

pub(crate) fn stat_response(stat: Option<kernel::kernel::StatResult>) -> StatResponse {
    match stat {
        Some(s) => StatResponse {
            found: true,
            path: s.path,
            size: s.size as i64,
            content_id: s.content_id.unwrap_or_default(),
            mime_type: s.mime_type,
            is_directory: s.is_directory,
            entry_type: s.entry_type as i32,
            mode: s.mode,
            version: s.version,
            gen: s.gen,
            zone_id: s.zone_id.unwrap_or_default(),
            created_at_ms: s.created_at_ms,
            modified_at_ms: s.modified_at_ms,
            last_writer_address: s.last_writer_address.unwrap_or_default(),
            link_target: s.link_target.unwrap_or_default(),
            owner_id: s.owner_id.unwrap_or_default(),
            is_error: false,
            error_payload: Vec::new(),
        },
        None => StatResponse {
            found: false,
            ..Default::default()
        },
    }
}

pub(crate) fn stat_status(error: KernelError) -> Status {
    match error {
        KernelError::MetadataVisibility(error) => {
            let mut status = Status::unavailable(error.message);
            status.metadata_mut().insert_bin(
                contracts::metadata_visibility::GRPC_TRAILER,
                tonic::metadata::MetadataValue::from_bytes(
                    error.reason.wire_data().to_string().as_bytes(),
                ),
            );
            status
        }
        KernelError::WouldBlock(msg) => Status::unavailable(msg),
        KernelError::PermissionDenied(msg) => Status::permission_denied(msg),
        KernelError::InvalidPath(msg) => Status::invalid_argument(msg),
        error @ KernelError::AmbiguousPath(_) => Status::failed_precondition(error.to_string()),
        other => Status::internal(other.to_string()),
    }
}

/// The wire code for a kernel error. The text always comes from the error's
/// own `Display`; this picks only how specific a code the client gets.
fn kernel_err_code(err: &KernelError) -> RpcErrorCode {
    match err {
        KernelError::FileNotFound(_) => RpcErrorCode::FileNotFound,
        KernelError::PermissionDenied(_) => RpcErrorCode::PermissionError,
        KernelError::InvalidPath(_) => RpcErrorCode::InvalidPath,
        KernelError::AmbiguousPath(_) => RpcErrorCode::Conflict,
        // A backend's own refusal wording is the only signal available for
        // whether a storage failure was really an authorization one.
        KernelError::BackendError(m) => {
            let lower = m.to_ascii_lowercase();
            if lower.contains("permission")
                || lower.contains("denied")
                || lower.contains("read-only")
            {
                RpcErrorCode::PermissionError
            } else {
                RpcErrorCode::InternalError
            }
        }
        KernelError::StreamTruncated(..) => RpcErrorCode::OffsetOutOfRange,
        KernelError::OutcomeUnknown(_) => RpcErrorCode::OutcomeUnknown,
        KernelError::NotCommitted(_) => RpcErrorCode::NotCommitted,
        _ => RpcErrorCode::InternalError,
    }
}

fn encode_kernel_error(error: &KernelError) -> Vec<u8> {
    let data = match error {
        KernelError::MetadataVisibility(detail) => Some(detail.reason.wire_data()),
        _ => None,
    };
    rpc_error_payload(kernel_err_code(error), &error.to_string(), data)
}

pub(crate) fn encode_rpc_error(code: RpcErrorCode, message: &str) -> Vec<u8> {
    rpc_error_payload(code, message, None)
}

fn rpc_error_payload(
    code: RpcErrorCode,
    message: &str,
    data: Option<serde_json::Value>,
) -> Vec<u8> {
    let mut envelope = serde_json::json!({ "code": code as i64, "message": message });
    if let Some(data) = data {
        envelope["data"] = data;
    }
    envelope.to_string().into_bytes()
}

fn error_read(status: Status) -> ReadResponse {
    ReadResponse {
        content: Vec::new(),
        content_id: String::new(),
        size: 0,
        gen: 0,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
        entry_type: 0,
        stream_next_offset: None,
        post_hook_needed: false,
    }
}

fn error_write(status: Status) -> WriteResponse {
    WriteResponse {
        content_id: String::new(),
        size: 0,
        gen: 0,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_delete(status: Status) -> DeleteResponse {
    DeleteResponse {
        // Definite non-success — see delete handler for the tri-state
        // contract on `optional bool success`.
        success: Some(false),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
        entry_type: 0,
        path: String::new(),
        content_id: String::new(),
        size: 0,
    }
}

fn error_mkdir(status: Status) -> MkdirResponse {
    MkdirResponse {
        hit: false,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_readdir(status: Status) -> ReaddirResponse {
    ReaddirResponse {
        native_directory: None,
        entries: Vec::new(),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_ipc_ack(status: Status) -> IpcAck {
    IpcAck {
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_ipc_has(status: Status) -> IpcHasResponse {
    IpcHasResponse {
        present: false,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_stream_write(status: Status) -> StreamWriteResponse {
    StreamWriteResponse {
        offset: 0,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_stream_read(status: Status) -> StreamReadAtResponse {
    StreamReadAtResponse {
        data: Vec::new(),
        next_offset: 0,
        eof: false,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
        timed_out: false,
    }
}

fn error_stream_collect(status: Status) -> StreamCollectAllResponse {
    StreamCollectAllResponse {
        data: Vec::new(),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_get_xattr(status: Status) -> GetXattrResponse {
    GetXattrResponse {
        found: false,
        value: String::new(),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_set_xattr(status: Status) -> SetXattrResponse {
    SetXattrResponse {
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_get_xattr_bulk(status: Status) -> GetXattrBulkResponse {
    GetXattrBulkResponse {
        items: Vec::new(),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_lock(status: Status) -> LockResponse {
    LockResponse {
        acquired: false,
        lock_id: String::new(),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_unlock(status: Status) -> UnlockResponse {
    UnlockResponse {
        released: false,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_watch(status: Status) -> WatchResponse {
    WatchResponse {
        matched: false,
        path: String::new(),
        event_type: String::new(),
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_rename(status: Status) -> RenameResponse {
    RenameResponse {
        hit: false,
        success: false,
        is_directory: false,
        old_content_id: None,
        old_size: None,
        old_version: None,
        old_modified_at_ms: None,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_copy(status: Status) -> CopyResponse {
    CopyResponse {
        hit: false,
        dst_path: String::new(),
        content_id: None,
        size: 0,
        version: 0,
        gen: 0,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

/// Treat a present-but-empty wire string as absent. Proto3 `optional` fields
/// Historical synthetic ack for a DT_MOUNT the server intentionally does not
/// build (metadata-only / federation no-op, or the boot-owned root remount):
/// `created=false`, no error, no state change.
fn synthetic_setattr_ack(req: &SetattrRequest) -> SetattrResponse {
    SetattrResponse {
        path: req.path.clone(),
        created: false,
        entry_type: req.entry_type,
        is_error: false,
        error_payload: Vec::new(),
    }
}

fn error_setattr(status: Status) -> SetattrResponse {
    SetattrResponse {
        path: String::new(),
        created: false,
        entry_type: 0,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_chmod(status: Status) -> ChmodResponse {
    ChmodResponse {
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
    }
}

fn error_stat(status: Status) -> StatResponse {
    StatResponse {
        found: false,
        is_error: true,
        error_payload: encode_rpc_error(status_to_code(&status), status.message()),
        ..Default::default()
    }
}

fn status_to_code(s: &Status) -> RpcErrorCode {
    use tonic::Code;
    match s.code() {
        Code::Unauthenticated => RpcErrorCode::AccessDenied,
        Code::PermissionDenied => RpcErrorCode::PermissionError,
        Code::NotFound => RpcErrorCode::FileNotFound,
        Code::InvalidArgument => RpcErrorCode::InvalidPath,
        _ => RpcErrorCode::InternalError,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A client decides between a read-back and a retry from the code alone,
    /// so an unanswered append and a refused one must not share a code.
    #[test]
    fn append_failures_carry_whether_the_entry_may_have_committed() {
        let unknown = KernelError::OutcomeUnknown("timeout".into());
        let refused = KernelError::NotCommitted("not leader".into());
        assert_eq!(kernel_err_code(&unknown) as i64, -32020);
        assert_eq!(kernel_err_code(&refused) as i64, -32021);
        assert_eq!(
            kernel_err_code(&KernelError::IOError("disk".into())) as i64,
            RpcErrorCode::InternalError as i64
        );
    }

    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    use kernel::abc::object_store::{ObjectStore, StorageError, WriteResult};
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::vfs_proto::{
        nexus_vfs_service_server::NexusVfsService, BatchReadItemRequest, BatchReadRequest,
        BatchWriteItemRequest, BatchWriteRequest, ReadRequest, SetattrRequest, StatRequest,
    };
    use kernel::kernel::Kernel;

    #[derive(Default)]
    struct MemBackend {
        blobs: StdMutex<HashMap<String, Vec<u8>>>,
    }

    impl ObjectStore for MemBackend {
        fn name(&self) -> &str {
            "mem"
        }

        fn write_content(
            &self,
            content: &[u8],
            content_id: &str,
            _ctx: &kernel::kernel::OperationContext,
            offset: u64,
        ) -> Result<WriteResult, StorageError> {
            let mut map = self.blobs.lock().unwrap();
            let entry = map.entry(content_id.to_string()).or_default();
            let start = offset as usize;
            if start > entry.len() {
                entry.resize(start, 0);
            }
            let end = start + content.len();
            if end > entry.len() {
                entry.resize(end, 0);
            }
            entry[start..end].copy_from_slice(content);
            let size = entry.len() as u64;
            Ok(WriteResult {
                content_id: content_id.to_string(),
                version: content_id.to_string(),
                size,
            })
        }

        fn read_content(
            &self,
            content_id: &str,
            _ctx: &kernel::kernel::OperationContext,
        ) -> Result<Vec<u8>, StorageError> {
            self.blobs
                .lock()
                .unwrap()
                .get(content_id)
                .cloned()
                .ok_or_else(|| StorageError::NotFound(content_id.into()))
        }
    }

    pub(crate) fn kernel_with_mem_backend() -> Kernel {
        let k = Kernel::new();
        let backend: std::sync::Arc<dyn ObjectStore> = std::sync::Arc::new(MemBackend::default());
        k.mount(
            "/",
            MountOptions::new(
                &kernel::kernel::OperationContext::new("test", "root", true, None, true),
                "mem",
            )
            .with_backend(backend)
            .with_io_profile(""),
        )
        .expect("kernel_with_mem_backend: mount DT_MOUNT");
        k
    }

    // ── Issue #4273: sub-path remote mount path reconstruction (e2e) ──
    //
    // `RemoteBackend` is the cluster's CLIENT to a federation hub. In
    // production that hub is the Python Nexus server, which serves the
    // generic `Call` RPC (sys_write/sys_stat/sys_rename/mkdir/sys_rmdir) plus
    // typed Read/Delete. The native Rust `VfsServiceImpl` deliberately stubs
    // `Call`, so this test stands up a faithful hub stub that mirrors the
    // Python hub's contract (path-shaped, zone-prefixed content IDs) and drives
    // a real `RemoteBackend` against it over a real `RpcTransport` / gRPC.

    use kernel::kernel::vfs_proto::nexus_vfs_service_server::NexusVfsServiceServer;

    /// In-memory federation hub stub. Stores blobs keyed by the ABSOLUTE server
    /// path it receives, and records every write path so the test can assert
    /// what `RemoteBackend` reconstructed onto the wire.
    #[derive(Clone, Default)]
    struct HubStub {
        blobs: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
        writes: Arc<StdMutex<Vec<String>>>,
    }

    impl HubStub {
        fn write_paths(&self) -> Vec<String> {
            self.writes.lock().unwrap().clone()
        }
        fn ok(payload: serde_json::Value) -> Result<Response<CallResponse>, Status> {
            Ok(Response::new(CallResponse {
                payload: serde_json::to_vec(&payload).unwrap(),
                is_error: false,
            }))
        }
        fn call_err(msg: &str) -> Result<Response<CallResponse>, Status> {
            Ok(Response::new(CallResponse {
                payload: serde_json::to_vec(&serde_json::json!({"code": -32603, "message": msg}))
                    .unwrap(),
                is_error: true,
            }))
        }
    }

    #[tonic::async_trait]
    impl NexusVfsService for HubStub {
        async fn write_stream_once(
            &self,
            _: Request<WriteStreamOnceRequest>,
        ) -> Result<Response<WriteStreamOnceResponse>, Status> {
            Err(Status::unimplemented("legacy server"))
        }
        async fn read_native_file(
            &self,
            _: Request<NativeFileReadRequest>,
        ) -> Result<Response<NativeFileReadResponse>, Status> {
            Err(Status::unimplemented("test hub has no native mounts"))
        }

        async fn resolve_mounted_file_owner(
            &self,
            _: Request<MountedPathRequest>,
        ) -> Result<Response<MountedFileOwner>, Status> {
            Err(Status::unimplemented("test hub has no mounted files"))
        }

        async fn read_mounted_file(
            &self,
            _: Request<MountedFileReadRequest>,
        ) -> Result<Response<MountedFileReadResponse>, Status> {
            Err(Status::unimplemented("test hub has no mounted files"))
        }

        async fn stat_mounted_file(
            &self,
            _: Request<MountedPathRequest>,
        ) -> Result<Response<StatResponse>, Status> {
            Err(Status::unimplemented("test hub has no mounted files"))
        }

        async fn stat_native_file(
            &self,
            _: Request<NativeSourceRequest>,
        ) -> Result<Response<StatResponse>, Status> {
            Err(Status::unimplemented("test hub has no native mounts"))
        }

        async fn observe_native_directory(
            &self,
            _: Request<NativeSourceRequest>,
        ) -> Result<Response<ReaddirResponse>, Status> {
            Err(Status::unimplemented("test hub has no native mounts"))
        }

        async fn read_guarded(
            &self,
            _: Request<ReadGuardedRequest>,
        ) -> Result<Response<ReadVersionedResponse>, Status> {
            Err(Status::unimplemented("guarded content is unsupported"))
        }
        async fn write_guarded(
            &self,
            _: Request<WriteGuardedRequest>,
        ) -> Result<Response<WriteIfVersionResponse>, Status> {
            Err(Status::unimplemented("guarded content is unsupported"))
        }
        async fn read_versioned(
            &self,
            _: Request<ReadVersionedRequest>,
        ) -> Result<Response<ReadVersionedResponse>, Status> {
            Err(Status::unimplemented("conditional content is unsupported"))
        }
        async fn write_if_version(
            &self,
            _: Request<WriteIfVersionRequest>,
        ) -> Result<Response<WriteIfVersionResponse>, Status> {
            Err(Status::unimplemented("conditional content is unsupported"))
        }
        async fn chmod(&self, _: Request<ChmodRequest>) -> Result<Response<ChmodResponse>, Status> {
            Err(Status::unimplemented("test hub has no local files"))
        }

        async fn call(
            &self,
            request: Request<CallRequest>,
        ) -> Result<Response<CallResponse>, Status> {
            let req = request.into_inner();
            let v: serde_json::Value = serde_json::from_slice(&req.payload)
                .map_err(|e| Status::internal(e.to_string()))?;
            match req.method.as_str() {
                "sys_write" => {
                    let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("");
                    let b64 = v
                        .get("buf")
                        .and_then(|b| b.get("data"))
                        .and_then(|d| d.as_str())
                        .unwrap_or("");
                    use base64::Engine;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| Status::internal(e.to_string()))?;
                    let n = bytes.len() as u64;
                    self.writes.lock().unwrap().push(path.to_string());
                    self.blobs.lock().unwrap().insert(path.to_string(), bytes);
                    // Hub echoes a zone-prefixed (slash-stripped) path content id.
                    Self::ok(serde_json::json!({
                        "result": {
                            "content_id": path.trim_start_matches('/'),
                            "size": n,
                            "bytes_written": n,
                        }
                    }))
                }
                "sys_stat" => {
                    let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("");
                    match self.blobs.lock().unwrap().get(path) {
                        Some(b) => Self::ok(serde_json::json!({"result": {"size": b.len()}})),
                        None => Ok(Response::new(CallResponse {
                            payload: encode_rpc_error(RpcErrorCode::FileNotFound, "file not found"),
                            is_error: true,
                        })),
                    }
                }
                "sys_rename" => {
                    let old = v.get("old_path").and_then(|p| p.as_str()).unwrap_or("");
                    let new = v.get("new_path").and_then(|p| p.as_str()).unwrap_or("");
                    let mut blobs = self.blobs.lock().unwrap();
                    match blobs.remove(old) {
                        Some(data) => {
                            blobs.insert(new.to_string(), data);
                            Self::ok(serde_json::json!({"result": {}}))
                        }
                        None => {
                            drop(blobs);
                            Self::call_err(&format!("sys_rename({old}): not found"))
                        }
                    }
                }
                "mkdir" | "sys_rmdir" => Self::ok(serde_json::json!({"result": {}})),
                other => Self::call_err(&format!("unknown Call method: {other}")),
            }
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
        ) -> Result<Response<ReadResponse>, Status> {
            let path = request.into_inner().path;
            match self.blobs.lock().unwrap().get(&path) {
                Some(b) => Ok(Response::new(ReadResponse {
                    content: b.clone(),
                    content_id: path.trim_start_matches('/').to_string(),
                    size: b.len() as i64,
                    is_error: false,
                    ..Default::default()
                })),
                None => Ok(Response::new(ReadResponse {
                    is_error: true,
                    error_payload: br#"{"code":-32603,"message":"not found"}"#.to_vec(),
                    ..Default::default()
                })),
            }
        }

        async fn delete(
            &self,
            request: Request<DeleteRequest>,
        ) -> Result<Response<DeleteResponse>, Status> {
            let path = request.into_inner().path;
            let removed = self.blobs.lock().unwrap().remove(&path).is_some();
            Ok(Response::new(DeleteResponse {
                success: Some(removed),
                is_error: false,
                ..Default::default()
            }))
        }

        async fn ping(
            &self,
            _request: Request<PingRequest>,
        ) -> Result<Response<PingResponse>, Status> {
            Ok(Response::new(PingResponse {
                version: "hub-stub".into(),
                ..Default::default()
            }))
        }

        // RemoteBackend never invokes these against the hub; stub them out.
        async fn write(
            &self,
            request: Request<WriteRequest>,
        ) -> Result<Response<WriteResponse>, Status> {
            self.writes.lock().unwrap().push(request.into_inner().path);
            Err(Status::unimplemented("hub stub"))
        }
        async fn read_from_device(
            &self,
            _: Request<ReadFromDeviceRequest>,
        ) -> Result<Response<BatchReadResponse>, Status> {
            Err(Status::unimplemented("test hub has no native mounts"))
        }
        async fn batch_read(
            &self,
            _: Request<BatchReadRequest>,
        ) -> Result<Response<BatchReadResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn batch_write(
            &self,
            _: Request<BatchWriteRequest>,
        ) -> Result<Response<BatchWriteResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn stat(&self, _: Request<StatRequest>) -> Result<Response<StatResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn inspect_target(
            &self,
            _: Request<InspectTargetRequest>,
        ) -> Result<Response<InspectTargetResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn readdir(
            &self,
            _: Request<ReaddirRequest>,
        ) -> Result<Response<ReaddirResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn batch_stat(
            &self,
            _: Request<BatchStatRequest>,
        ) -> Result<Response<BatchStatResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn setattr(
            &self,
            _: Request<SetattrRequest>,
        ) -> Result<Response<SetattrResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn rename(
            &self,
            _: Request<RenameRequest>,
        ) -> Result<Response<RenameResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn copy(&self, _: Request<CopyRequest>) -> Result<Response<CopyResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn lock(&self, _: Request<LockRequest>) -> Result<Response<LockResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn unlock(
            &self,
            _: Request<UnlockRequest>,
        ) -> Result<Response<UnlockResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn watch(&self, _: Request<WatchRequest>) -> Result<Response<WatchResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn get_xattr(
            &self,
            _: Request<GetXattrRequest>,
        ) -> Result<Response<GetXattrResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn set_xattr(
            &self,
            _: Request<SetXattrRequest>,
        ) -> Result<Response<SetXattrResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn get_xattr_bulk(
            &self,
            _: Request<GetXattrBulkRequest>,
        ) -> Result<Response<GetXattrBulkResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn mkdir(&self, _: Request<MkdirRequest>) -> Result<Response<MkdirResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn close_pipe(&self, _: Request<IpcPathRequest>) -> Result<Response<IpcAck>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn has_pipe(
            &self,
            _: Request<IpcPathRequest>,
        ) -> Result<Response<IpcHasResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn close_all_pipes(&self, _: Request<IpcEmpty>) -> Result<Response<IpcAck>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn close_stream(
            &self,
            _: Request<IpcPathRequest>,
        ) -> Result<Response<IpcAck>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn has_stream(
            &self,
            _: Request<IpcPathRequest>,
        ) -> Result<Response<IpcHasResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn stream_write_nowait(
            &self,
            _: Request<StreamWriteRequest>,
        ) -> Result<Response<StreamWriteResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn stream_read_at(
            &self,
            _: Request<StreamReadAtRequest>,
        ) -> Result<Response<StreamReadAtResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
        async fn stream_collect_all(
            &self,
            _: Request<IpcPathRequest>,
        ) -> Result<Response<StreamCollectAllResponse>, Status> {
            Err(Status::unimplemented("hub stub"))
        }
    }

    fn stream_client_factory(
        service: impl NexusVfsService,
    ) -> impl Fn(&str) -> kernel::rpc_transport::RpcTransport {
        use kernel::rpc_transport::RpcTransport;
        use std::time::Duration;
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        );
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let address = listener.local_addr().unwrap().to_string();
        rt.spawn(async move {
            tonic::transport::Server::builder()
                .add_service(NexusVfsServiceServer::new(service))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        move |token| {
            RpcTransport::new(rt.clone(), &address, token, None, Duration::from_secs(10)).unwrap()
        }
    }

    #[test]
    fn receiver_service_over_rpc_fences_replaced_proofs_and_redelivers_uncommitted_input() {
        use a2a::{ReceiveError, RemoteReceiver};
        use kernel::kernel::OperationContext;
        use std::time::Duration;

        struct TestAuth;
        impl AuthProvider for TestAuth {
            fn resolve(&self, creds: &AuthCredentials<'_>) -> Result<OperationContext, Status> {
                let actor = match creds.token {
                    "a1" | "a2" => "alice",
                    "b" => "bob",
                    "c" => "carol",
                    "d" => "dave",
                    _ => return Err(Status::unauthenticated("not a test agent")),
                };
                let mut ctx = OperationContext::new("owner", "root", false, Some(actor), false);
                ctx.subject_type = "agent".into();
                ctx.subject_id = Some(actor.into());
                Ok(ctx)
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let manager =
            nexus_raft::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
        let zone = manager.create_zone("root").unwrap();
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
        manager.allow_storage_upgrade();
        let kernel = Arc::new(Kernel::new());
        let ops = Arc::new(crate::federation::FederationClient::new(
            kernel.runtime().handle().clone(),
            None,
        ));
        Arc::new(nexus_raft::distributed_coordinator::RaftDistributedCoordinator::new())
            .install_with_kernel(
                manager.clone(),
                manager.runtime_handle(),
                "127.0.0.1:0",
                &kernel,
                ops,
            );
        kernel.vfs_router_arc().add_mount("/", "root", None, false);
        // Reproduce historical incompatible records before installing the
        // authenticated service. Neither receiver may offer or skip them.
        use kernel::kernel::conditional_content::ConditionalContentError;
        let ctx = OperationContext::new("owner", "root", true, None, true);
        let historical = ["old-alice", "old-carol"];
        for (sender, to, kind) in [
            (historical[0], "bob", "session"),
            (historical[1], "eve", "message"),
        ] {
            a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, sender, "bob").unwrap();
            let log = a2a::conversation_transcript_path(&a2a::conversation_id(sender, "bob"));
            let writer = OperationContext::new("owner", "root", false, Some(sender), false);
            let bytes = serde_json::to_vec(&serde_json::json!({
                "from": sender, "to": to, "kind": kind, "body": "historical"
            }))
            .unwrap();
            let old = kernel.write_stream_once(&log, &writer, &bytes, b"old");
            assert_eq!(old.unwrap(), 0);
        }
        kernel
            .bring_up_services(vec![a2a::service_decl(true)])
            .unwrap();
        a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, "alice", "bob").unwrap();
        let path = a2a::conversation_transcript_path(&a2a::conversation_id("alice", "bob"));
        let mut svc = VfsServiceImpl::for_test(kernel.clone());
        svc.auth = Arc::new(TestAuth);
        let connect = stream_client_factory(svc);
        let a1 = connect("a1");
        let a2 = connect("a2");
        let b = connect("b");
        assert!(RemoteReceiver::claim(&connect("missing")).is_err());
        let mut seat = RemoteReceiver::claim(&a1).unwrap();
        assert!(matches!(
            RemoteReceiver::claim(&a2),
            Err(ReceiveError::Busy)
        ));
        assert_eq!(seat.peers(&[], 0).unwrap(), vec!["bob"]);
        assert!(seat.next("bob", 0).unwrap().is_none());
        assert!(seat.next("bob", 5).unwrap().is_none());
        assert!(matches!(seat.next("alice", 0), Err(ReceiveError::Refused)));
        assert!(matches!(seat.next("../bob", 0), Err(ReceiveError::Refused)));
        assert!(matches!(
            seat.next("bob", u64::MAX),
            Err(ReceiveError::Refused)
        ));
        let first = br#"{"from":"wrong","to":"alice","body":"one"}"#;
        let second = br#"{"from":"wrong","to":"alice","body":"two"}"#;
        let replaced = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| seat.next("bob", 5000).unwrap().unwrap());
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            while kernel.stream_parked_readers(&path, "root") == 0 {
                assert!(std::time::Instant::now() < deadline, "reader did not park");
                std::thread::yield_now();
            }
            assert_eq!(b.write_stream_once(&path, first, b"first").unwrap(), 0);
            waiting.join().unwrap()
        });
        let frame = seat.next("bob", 0).unwrap().unwrap();
        assert_eq!(frame.data(), replaced.data());
        assert_eq!(frame.offset(), 0);
        let envelope: serde_json::Value = serde_json::from_slice(frame.data()).unwrap();
        assert_eq!(envelope["from"], "bob");
        assert_eq!(envelope["body"], "one");
        assert_eq!(replaced.commit(), Err(ReceiveError::Lost));
        assert_eq!(b.write_stream_once(&path, second, b"second").unwrap(), 1);
        seat.renew().unwrap();
        frame.commit().unwrap();
        // Treat the first success response as lost. Even a retry after
        // reading the next record must not commit it by accident.
        let next = seat.next("bob", 0).unwrap().unwrap();
        assert_eq!(next.offset(), 1);
        frame.commit().unwrap();
        let expected = next.data().to_vec();
        seat.release().unwrap();
        let recovered = RemoteReceiver::claim(&a2).unwrap();
        let replay = recovered.next("bob", 0).unwrap().unwrap();
        assert_eq!(replay.offset(), 1);
        assert_eq!(replay.data(), expected);
        replay.commit().unwrap();
        assert!(recovered.next("bob", 0).unwrap().is_none());
        let independent = RemoteReceiver::claim(&b).unwrap();
        assert_eq!(independent.next("alice", 0).unwrap().unwrap().offset(), 0);
        independent.release().unwrap();
        recovered.release().unwrap();

        // Use a host's existing authenticated Call, and lose a successful
        // commit reply. Only the host can choose to retry that exact proof.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let host = RemoteReceiver::claim_with(|method, payload| -> std::io::Result<Vec<u8>> {
            assert_eq!(method, "a2a.receive_v1");
            let ordinal = calls.fetch_add(1, Ordering::SeqCst);
            let (data, failed) = b
                .call_once(method, payload)
                .map_err(std::io::Error::other)?;
            assert!(!failed);
            if ordinal == 2 {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(data)
        })
        .unwrap();
        assert!(matches!(RemoteReceiver::claim(&b), Err(ReceiveError::Busy)));
        let original = host.next("alice", 0).unwrap().unwrap();
        assert_eq!(original.offset(), 0);
        assert_eq!(original.commit(), Err(ReceiveError::Unknown));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        original.commit().unwrap();
        assert_eq!(host.next("alice", 0).unwrap().unwrap().offset(), 1);
        host.release().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 6);
        assert_eq!(kernel.stream_tail(&path).unwrap(), 2);
        // A host can retain evidence beyond the seat, but cannot submit it.
        assert_eq!(original.commit(), Err(ReceiveError::Lost));
        assert_eq!(calls.load(Ordering::SeqCst), 6);

        a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, "bob", "carol").unwrap();
        let other_path = a2a::conversation_transcript_path(&a2a::conversation_id("bob", "carol"));
        let c = connect("c");
        assert_eq!(
            c.write_stream_once(&other_path, br#"{"to":"bob","body":"three"}"#, b"third")
                .unwrap(),
            0
        );
        // Lose Alice's first commit response, commit Carol, then reconcile
        // with Alice's exact proof. Both durable positions must advance once.
        let attempts = AtomicUsize::new(0);
        let inbox = RemoteReceiver::claim_with(|method, payload| -> std::io::Result<Vec<u8>> {
            let (reply, failed) = b
                .call_once(method, payload)
                .map_err(std::io::Error::other)?;
            assert!(!failed);
            let request: serde_json::Value = serde_json::from_slice(payload).unwrap();
            if request.pointer("/use/action/commit").is_some()
                && attempts.fetch_add(1, Ordering::SeqCst) == 0
            {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(reply)
        })
        .unwrap();
        assert_eq!(inbox.actor(), "bob");
        let alice = inbox.next("alice", 0).unwrap().unwrap();
        let carol = inbox.next("carol", 0).unwrap().unwrap();
        assert_eq!((alice.offset(), carol.offset()), (1, 0));
        assert_eq!(alice.commit(), Err(ReceiveError::Unknown));
        carol.commit().unwrap();
        alice.commit().unwrap();
        carol.commit().unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        assert!(inbox.next("alice", 0).unwrap().is_none());
        assert!(inbox.next("carol", 0).unwrap().is_none());
        let (position, empty) = inbox.next_with_position("alice", 0).unwrap();
        assert!(empty.is_none());
        assert_eq!(position, 2);
        let (position, empty) = inbox.next_with_position("carol", 5).unwrap();
        assert!(empty.is_none());
        assert_eq!(position, 1);
        inbox.release().unwrap();
        assert_eq!(carol.commit(), Err(ReceiveError::Lost));
        assert_eq!(attempts.load(Ordering::SeqCst), 4);

        // Hints, windows and the commit pass share one head. A late reply
        // cannot spend the next proof, even when both messages read alike.
        let inbound = br#"{"to":"bob","body":"same"}"#;
        assert_eq!(b.write_stream_once(&path, second, b"echo").unwrap(), 2);
        assert_eq!(a1.write_stream_once(&path, inbound, b"fourth").unwrap(), 3);
        assert_eq!(a1.write_stream_once(&path, inbound, b"fifth").unwrap(), 4);
        assert_eq!(
            c.write_stream_once(&other_path, inbound, b"sixth").unwrap(),
            1
        );
        let reads = AtomicUsize::new(0);
        let commits = AtomicUsize::new(0);
        let mut held = RemoteReceiver::claim_with(|method, payload| -> std::io::Result<Vec<u8>> {
            let request: serde_json::Value = serde_json::from_slice(payload).unwrap();
            let (reply, failed) = b
                .call_once(method, payload)
                .map_err(std::io::Error::other)?;
            assert!(!failed);
            if request.pointer("/use/action/read").is_some() {
                reads.fetch_add(1, Ordering::SeqCst);
            }
            if request.pointer("/use/action/commit").is_some()
                && commits.fetch_add(1, Ordering::SeqCst) == 1
            {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(reply)
        })
        .unwrap()
        .into_inbox();
        assert!(!held.commit("alice", 2..3, None).unwrap());
        let idle = held.head("alice", 0).unwrap();
        assert_eq!(idle, (3..3, None));
        let empty = idle.0;
        let (offered, first) = held.head("alice", 0).unwrap();
        let first = first.unwrap();
        let body = first.bytes.to_vec();
        let fourth = first.record;
        let receipt = first.receipt;
        let proof = Some(&receipt);
        held.renew().unwrap();
        let (interval, again) = held.head("alice", 0).unwrap();
        let again = again.unwrap();
        assert_eq!((interval, again.bytes), (3..4, body.as_slice()));
        assert_eq!(again.record, fourth);
        assert_eq!(again.receipt, receipt);
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        // A preceding empty scan, a widened interval with either bound
        // correct and a future record must all leave this proof intact.
        assert!(!held.commit("alice", empty, proof).unwrap());
        assert!(!held.commit("alice", 3..5, proof).unwrap());
        assert!(!held.commit("alice", 2..4, proof).unwrap());
        assert!(!held.commit("alice", 4..5, proof).unwrap());
        assert_eq!(commits.load(Ordering::SeqCst), 1);
        let result = held.commit("alice", offered, proof);
        assert_eq!(result, Err(ReceiveError::Unknown));
        let (other, carol) = held.head("carol", 0).unwrap();
        let carol = carol.unwrap().receipt;
        assert_eq!(other, 1..2);
        assert!(held.commit("carol", other, Some(&carol)).unwrap());
        let (interval, next) = held.head("alice", 0).unwrap();
        let next = next.unwrap();
        assert_eq!((interval, next.bytes), (4..5, body.as_slice()));
        let fifth = next.record;
        let old = next.receipt;
        assert_eq!(fourth.envelope(), fifth.envelope());
        assert_ne!(fourth.delivery_id(), fifth.delivery_id());
        assert_eq!(commits.load(Ordering::SeqCst), 4);
        assert!(!held.commit("alice", 3..4, proof).unwrap());
        assert!(!held.commit("alice", 4..5, proof).unwrap());
        let (interval, again) = held.head("alice", 0).unwrap();
        let again = again.unwrap();
        assert_eq!((interval, again.bytes), (4..5, body.as_slice()));
        assert_eq!(again.record, fifth);
        assert_eq!(again.receipt, old);
        assert_eq!(reads.load(Ordering::SeqCst), 4);
        held.release().unwrap();
        let mut replacement = RemoteReceiver::claim(&b).unwrap().into_inbox();
        assert!(!replacement.commit("alice", 4..5, Some(&old)).unwrap());
        let (interval, after) = replacement.head("alice", 0).unwrap();
        let after = after.unwrap();
        assert_eq!((interval, after.bytes), (4..5, body.as_slice()));
        assert_eq!(after.record, fifth);
        let fresh = after.receipt;
        assert_ne!(fresh, old);
        assert!(!replacement.commit("alice", 4..5, Some(&old)).unwrap());
        assert!(!replacement.commit("alice", 4..5, None).unwrap());
        assert!(replacement.commit("alice", 4..5, Some(&fresh)).unwrap());
        assert_eq!(replacement.head("alice", 0).unwrap(), (5..5, None));

        // A refused append cannot obstruct the next legitimate delivery.
        assert!(matches!(
            a1.write_stream_once(
                &path,
                br#"{"to":"bob","kind":"session","body":"control"}"#,
                b"control"
            ),
            Err(ConditionalContentError::Failed(_))
        ));
        assert!(matches!(
            c.write_stream_once(
                &other_path,
                br#"{"to":"eve","body":"wrong"}"#,
                b"misaddressed"
            ),
            Err(ConditionalContentError::Failed(_))
        ));
        for (sender, position) in [("alice", 5), ("carol", 2)] {
            let empty = (position..position, None);
            assert_eq!(replacement.head(sender, 0).unwrap(), empty);
            let future = position..position + 1;
            assert!(!replacement.commit(sender, future, None).unwrap());
        }
        for sender in historical {
            assert_eq!(
                replacement.head(sender, 0),
                Err(ReceiveError::IncompatibleFrame)
            );
            assert!(!replacement.commit(sender, 0..1, None).unwrap());
        }
        // A newly indexed contact and invalid frames in other conversations
        // do not invalidate the receiver or hold up a valid third peer.
        assert_eq!(
            replacement.head("dave", 0),
            Err(ReceiveError::MissingTranscript)
        );
        a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, "bob", "dave").unwrap();
        let third_path = a2a::conversation_transcript_path(&a2a::conversation_id("bob", "dave"));
        assert_eq!(
            connect("d")
                .write_stream_once(&third_path, inbound, b"seventh")
                .unwrap(),
            0
        );
        let dave = replacement.head("dave", 0).unwrap().1.unwrap().receipt;
        assert!(replacement.commit("dave", 0..1, Some(&dave)).unwrap());
        replacement.release().unwrap();

        let remote = RemoteReceiver::claim(&b).unwrap();
        for sender in historical {
            assert!(matches!(
                remote.next(sender, 0),
                Err(ReceiveError::IncompatibleFrame)
            ));
        }
        remote.release().unwrap();
        // Check the original positions independently through the embedded
        // API. No rejected record was retired by either remote reader.
        let bob = TestAuth.resolve(&AuthCredentials::from_token("b")).unwrap();
        let raw = a2a::Receiver::claim(&kernel, &bob, 60).unwrap().unwrap();
        for sender in historical {
            assert_eq!(raw.next(sender, 0).unwrap().unwrap().offset(), 0);
        }
        assert!(raw.next("alice", 0).unwrap().is_none());
        assert!(raw.next("carol", 0).unwrap().is_none());
        assert_eq!(kernel.stream_tail(&path).unwrap(), 5);
        assert_eq!(kernel.stream_tail(&other_path).unwrap(), 2);
        assert!(raw.next("dave", 0).unwrap().is_none());
        assert!(raw.release().unwrap());

        // The server did renew, but the host cannot establish that result.
        // No cached input or subsequent commit may survive this ambiguity.
        let offered = AtomicUsize::new(0);
        let claim_without_renewal_reply = || {
            RemoteReceiver::claim_with(|method, payload| -> std::io::Result<Vec<u8>> {
                offered.fetch_add(1, Ordering::SeqCst);
                let request: serde_json::Value = serde_json::from_slice(payload).unwrap();
                let (reply, failed) = a1
                    .call_once(method, payload)
                    .map_err(std::io::Error::other)?;
                assert!(!failed);
                if request.pointer("/use/action/renew").is_some() {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Ok(reply)
            })
            .unwrap()
        };
        let mut uncertain = claim_without_renewal_reply().into_inbox();
        let (before, frame) = uncertain.head("bob", 0).unwrap();
        assert_eq!(before, 2..3);
        assert!(frame.is_some());
        let stale = frame.unwrap().receipt;
        assert_eq!(uncertain.renew(), Err(ReceiveError::Unknown));
        assert_eq!(uncertain.head("bob", 0), Err(ReceiveError::Lost));
        let attempt = uncertain.commit("bob", before.clone(), Some(&stale));
        assert_eq!(attempt, Err(ReceiveError::Lost));
        assert_eq!(offered.load(Ordering::SeqCst), 3);
        uncertain.release().unwrap();
        assert_eq!(offered.load(Ordering::SeqCst), 4);

        // Keep the raw proof while the service renews the actual lease.
        // The lost response must prevent dispatch even though that service
        // would still accept the proof. Cleanup can release the old handle.
        let mut uncertain = claim_without_renewal_reply();
        let original = uncertain.next("bob", 0).unwrap().unwrap();
        assert_eq!(original.offset(), before.start);
        assert_eq!(uncertain.renew(), Err(ReceiveError::Unknown));
        assert_eq!(original.commit(), Err(ReceiveError::Lost));
        assert!(matches!(uncertain.next("bob", 0), Err(ReceiveError::Lost)));
        assert_eq!(uncertain.peers(&[], 0), Err(ReceiveError::Lost));
        assert_eq!(offered.load(Ordering::SeqCst), 7);
        uncertain.release().unwrap();
        assert_eq!(offered.load(Ordering::SeqCst), 8);

        // The successor sees the exact same frame. Giving the seat to
        // its inbox retires the earlier raw proof before the first rescan.
        let successor = RemoteReceiver::claim(&a2).unwrap();
        let raw = successor.next("bob", 0).unwrap().unwrap();
        assert_eq!(raw.offset(), before.start);
        assert_eq!(raw.data(), original.data());
        let mut retry = successor.into_inbox();
        assert_eq!(raw.commit(), Err(ReceiveError::Lost));
        let proof = Some(&stale);
        assert!(!retry.commit("bob", before.clone(), proof).unwrap());
        assert_eq!(retry.head("bob", 0).unwrap().0, before);
        let again = retry.head("bob", 0).unwrap().1.unwrap();
        assert_eq!(again.bytes, original.data());
        let fresh = again.receipt;
        assert!(!retry.commit("bob", before.clone(), proof).unwrap());
        let end = before.end;
        assert!(retry.commit("bob", before, Some(&fresh)).unwrap());
        retry.release().unwrap();
        let observer = RemoteReceiver::claim(&a1).unwrap();
        assert_eq!(observer.next_with_position("bob", 0).unwrap().0, end);
        observer.release().unwrap();
    }

    #[test]
    fn stream_delivery_rpc_replays_zero_and_never_falls_back_to_an_unkeyed_write() {
        use kernel::kernel::conditional_content::ConditionalContentError;
        use kernel::rpc_transport::RpcTransport;
        use std::sync::Arc;
        use std::time::Duration;

        fn connect(service: impl NexusVfsService) -> RpcTransport {
            stream_client_factory(service)("")
        }
        let directory = tempfile::tempdir().unwrap();
        let manager =
            nexus_raft::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
        let zone = manager.create_zone("root").unwrap();
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
        manager.allow_storage_upgrade();
        let kernel = Arc::new(Kernel::new());
        let ops = Arc::new(crate::federation::FederationClient::new(
            kernel.runtime().handle().clone(),
            None,
        ));
        Arc::new(nexus_raft::distributed_coordinator::RaftDistributedCoordinator::new())
            .install_with_kernel(
                manager.clone(),
                manager.runtime_handle(),
                "127.0.0.1:0",
                &kernel,
                ops,
            );
        kernel
            .vfs_router_arc()
            .add_mount("/logs", "root", None, false);
        let path = "/logs/events";
        let ctx = kernel::kernel::OperationContext::new("owner", "root", true, None, true);
        let old = "/logs/pre-selection";
        for path in [path, old] {
            kernel
                .sys_setattr(
                    path,
                    &ctx,
                    kernel::meta_store::DT_STREAM as i32,
                    "",
                    None,
                    None,
                    None,
                    "wal",
                    "root",
                    false,
                    65_536,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        // Make the old WAL nonempty before any stream reader selection.
        // Its missing receipt index must travel as terminal unknown through
        // the real Raft store, kernel, server and synchronous RPC decoder.
        kernel.stream_write_nowait(old, b"old", &ctx).unwrap();
        let client = connect(VfsServiceImpl::for_test(kernel.clone()));
        let stale = kernel::kernel::stream_delivery::stream_ticket(0, 83);
        for _ in 0..2 {
            let verdict = client.write_stream_once(old, b"retry", stale.as_bytes());
            assert!(
                matches!(
                    verdict,
                    Err(ConditionalContentError::Failed(
                        kernel::kernel::KernelError::StreamReceiptExpired
                    ))
                ),
                "{verdict:?}"
            );
        }
        assert_eq!(kernel.stream_tail(old).unwrap(), 1);
        assert!(client.write_stream_once(path, b"frame", b"").is_err());
        assert!(client
            .write_stream_once("/logs/missing", b"frame", b"k")
            .is_err());
        assert!(kernel.try_stat("/logs/missing", "root").unwrap().is_none());
        assert_eq!(client.write_stream_once(path, b"frame", b"k").unwrap(), 0);
        drop(client);
        let new_client = connect(VfsServiceImpl::for_test(kernel.clone()));
        assert_eq!(
            new_client
                .write_stream_once(path, b"next", b"another")
                .unwrap(),
            1
        );
        assert_eq!(
            new_client.write_stream_once(path, b"frame", b"k").unwrap(),
            0
        );
        assert!(matches!(
            new_client.write_stream_once(path, b"changed", b"k"),
            Err(ConditionalContentError::Failed(_))
        ));
        assert_eq!(kernel.stream_tail(path).unwrap(), 2);
        let ticket = kernel::kernel::stream_delivery::stream_ticket(2, 37);
        let future = kernel::kernel::stream_delivery::stream_ticket(100, 37);
        for refused in [future.as_bytes(), b"nxw1-short"] {
            assert!(matches!(
                new_client.write_stream_once(path, b"ticket", refused),
                Err(ConditionalContentError::Failed(_))
            ));
        }
        for _ in 0..2 {
            assert_eq!(
                new_client
                    .write_stream_once(path, b"ticket", ticket.as_bytes())
                    .unwrap(),
                2
            );
        }
        assert_eq!(
            new_client.write_stream_once(path, b"frame", b"k").unwrap(),
            0
        );
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        let hub = HubStub::default();
        let legacy = connect(hub.clone());
        assert!(matches!(
            legacy.write_stream_once(path, b"frame", b"k"),
            Err(ConditionalContentError::Unsupported)
        ));
        assert!(hub.write_paths().is_empty());
    }

    /// Compare a server-received path ignoring an optional leading slash.
    fn path_eq(got: &str, want: &str) -> bool {
        got.trim_start_matches('/') == want.trim_start_matches('/')
    }

    /// Full end-to-end: a `RemoteBackend` mounted at the sub-path `/zone/acme`
    /// drives a faithful federation hub stub over a real `RpcTransport` / gRPC.
    /// Validates Issue #4273 path reconstruction on the wire: writes land at
    /// `/zone/acme/...`, write→read/stat/rename/delete all round-trip, the
    /// stored content id is mount-relative, and a crafted relative path stays
    /// inside the subtree.
    #[test]
    fn remote_subpath_mount_e2e_over_grpc() {
        use backends::storage::remote::RemoteBackend;
        use kernel::rpc_transport::RpcTransport;
        use std::net::TcpListener;
        use std::time::Duration;

        let hub = HubStub::default();

        // Ephemeral port + a real tonic server hosting the hub stub.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let bind: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        {
            let svc = NexusVfsServiceServer::new(hub.clone());
            server_rt.spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(svc)
                    .serve(bind)
                    .await
                    .ok();
            });
        }

        // Client: RpcTransport → RemoteBackend at sub-path /zone/acme.
        let client_rt = std::sync::Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
        );
        let addr = format!("127.0.0.1:{port}");
        let transport = std::sync::Arc::new(
            RpcTransport::new(client_rt, &addr, "", None, Duration::from_secs(10))
                .expect("rpc transport"),
        );

        // The channel is lazy and the server binds asynchronously — wait until
        // it actually answers before asserting.
        let mut ready = false;
        for _ in 0..50 {
            if transport.ping().is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(ready, "server did not become reachable");

        let backend =
            RemoteBackend::with_zone_path(std::sync::Arc::clone(&transport), "/zone/acme");
        let ctx = kernel::kernel::OperationContext::new("test", "root", false, None, false);

        // 1. write → hub must receive the reconstructed absolute path. The
        //    content id is persisted VERBATIM (the hub's own zone-prefixed id)
        //    so the remote metastore writes the correct id back to the hub
        //    (Issue #4273 — do NOT rewrite it to a mount-relative value).
        let wr = backend
            .write_content(b"hello sub-path", "file.txt", &ctx, 0)
            .expect("write_content");
        assert_eq!(
            wr.content_id, "zone/acme/file.txt",
            "stored content_id must be the hub's verbatim zone-prefixed id (Issue #4273)"
        );
        assert!(
            hub.write_paths()
                .iter()
                .any(|p| path_eq(p, "zone/acme/file.txt")),
            "hub should receive /zone/acme/file.txt; saw {:?}",
            hub.write_paths()
        );

        // 2. read back through the stored (mount-relative) content_id round-trips.
        let data = backend
            .read_content(&wr.content_id, &ctx)
            .expect("read_content");
        assert_eq!(data, b"hello sub-path", "write->read round-trip failed");

        // 3. stat resolves on the hub (path reconstruction for sys_stat).
        let size = backend
            .get_content_size("file.txt")
            .expect("get_content_size");
        assert_eq!(size, b"hello sub-path".len() as u64);

        // 4. rename then read the new name (path reconstruction for sys_rename).
        backend.rename("file.txt", "renamed.txt").expect("rename");
        let after = backend
            .read_content("renamed.txt", &ctx)
            .expect("read renamed");
        assert_eq!(after, b"hello sub-path");

        // 5. delete then confirm gone (path reconstruction for sys_unlink).
        backend.delete_file("renamed.txt").expect("delete_file");
        assert!(
            backend.read_content("renamed.txt", &ctx).is_err(),
            "file should be gone after delete"
        );

        // 6. a crafted relative path cannot escape the mounted subtree.
        let _ = backend.write_content(b"x", "zone/acme2/secret", &ctx, 0);
        let writes = hub.write_paths();
        assert!(
            writes
                .iter()
                .any(|p| path_eq(p, "zone/acme/zone/acme2/secret")),
            "crafted path should be contained under the mount; saw {writes:?}"
        );
        assert!(
            !writes.iter().any(|p| path_eq(p, "zone/acme2/secret")),
            "crafted path ESCAPED to a sibling subtree: {writes:?}"
        );

        // 7. Federation read-repair correctness (round-3 review case): the
        //    kernel cache-write passes a stored content id (e.g.
        //    "zone/acme/file.txt") through write_content. It is already
        //    zone-prefixed, so it must map to "/zone/acme/file.txt" — NOT be
        //    re-prefixed to "/zone/acme/zone/acme/file.txt" (which would orphan
        //    or corrupt hub data on a failover read miss).
        let wr2 = backend
            .write_content(b"repair", "zone/acme/repair.txt", &ctx, 0)
            .expect("write content-id");
        let writes2 = hub.write_paths();
        assert!(
            writes2.iter().any(|p| path_eq(p, "zone/acme/repair.txt")),
            "zone-prefixed write must pass through, not double; saw {writes2:?}"
        );
        assert!(
            !writes2
                .iter()
                .any(|p| path_eq(p, "zone/acme/zone/acme/repair.txt")),
            "zone-prefixed write was double-prefixed (read-repair misroute): {writes2:?}"
        );
        // Readback round-trips through the same pass-through reconstruction.
        assert_eq!(
            backend
                .read_content(&wr2.content_id, &ctx)
                .expect("read content-id"),
            b"repair"
        );
        // NOTE: a real route path that literally re-uses the mount prefix
        // (`/zone/acme/zone/acme/...`) is indistinguishable from a content id
        // and is consistently aliased to the collapsed path — the documented
        // kernel-API limitation (see RemoteBackend::to_server_path).

        drop(server_rt);
    }

    // ── bridge-2 (#4262): DT_MOUNT builds a live backend via the provider ──

    use kernel::hal::object_store_provider::{
        set_provider, ObjectStoreBuildResult, ObjectStoreProviderArgs,
    };

    /// Use the local path driver and an in-memory S3 stand-in so both bridges
    /// can be tested without the AWS SDK or external credentials.
    struct TestBackendProvider;

    impl kernel::hal::object_store_provider::ObjectStoreProvider for TestBackendProvider {
        /// Refuses exactly what `build` refuses. A double that claimed to
        /// build everything would let the handler's gate pass anything and
        /// these tests would stop proving the gate exists.
        fn can_build(&self, backend_type: &str) -> bool {
            matches!(backend_type, "s3" | "path_local")
        }

        fn build(
            &self,
            args: &ObjectStoreProviderArgs<'_>,
        ) -> Result<ObjectStoreBuildResult, String> {
            match args.backend_type {
                "s3" => {
                    // The handler must thread the request's S3 params through.
                    let _bucket = args
                        .backend_params
                        .get("s3_bucket")
                        .filter(|v| !v.is_empty())
                        .ok_or("fake s3: missing s3_bucket")?;
                    let _region = args
                        .backend_params
                        .get("aws_region")
                        .filter(|v| !v.is_empty())
                        .ok_or("fake s3: missing aws_region")?;
                    Ok(ObjectStoreBuildResult {
                        backend: Some(std::sync::Arc::new(MemBackend::default())),
                        pending_remote_meta_store: None,
                    })
                }
                "path_local" => backends::provider::DefaultObjectStoreProvider.build(args),
                other => Err(format!("test provider: unsupported backend_type '{other}'")),
            }
        }
    }

    /// The boot-window gate ([`DataPlaneReady`], #276), as a contract: a
    /// pending gate does NOT open on its own, an open one never blocks, and
    /// `mark_ready` is what opens it.
    #[tokio::test]
    async fn data_plane_gate_opens_only_on_mark_ready() {
        let gate = DataPlaneReady::pending();
        assert!(!gate.is_ready());
        assert!(
            !gate.wait(std::time::Duration::from_millis(50)).await,
            "a pending gate must not open by itself"
        );

        gate.mark_ready();
        assert!(gate.is_ready());
        assert!(
            gate.wait(std::time::Duration::from_millis(50)).await,
            "mark_ready opens the gate"
        );
        // Idempotent — boot may mark ready more than once.
        gate.mark_ready();
        assert!(gate.is_ready());

        assert!(
            DataPlaneReady::open()
                .wait(std::time::Duration::from_millis(0))
                .await,
            "an open gate never waits"
        );
    }

    /// THE #276 invariant, deterministically: a VFS request issued while the
    /// kernel is still being wired is HELD at the door — it does not reach the
    /// kernel — and completes only once boot marks the data plane ready.
    ///
    /// Before the gate, this same request was served by a kernel with no
    /// distributed coordinator: a `wal` mailbox fell through to a node-local
    /// capacity-0 memory ring and the message was lost behind two successful
    /// RPCs. Held-then-served is the only answer that cannot lie.
    #[tokio::test]
    async fn a_request_in_the_boot_window_is_held_until_the_kernel_is_wired() {
        use kernel::kernel::vfs_proto::PingRequest;

        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let gate = DataPlaneReady::pending();
        let svc = VfsServiceImpl::for_test_gated(kernel, Arc::clone(&gate));

        let call = tokio::spawn({
            let svc = svc.clone();
            async move { svc.ping(tonic::Request::new(PingRequest::default())).await }
        });

        // Give it every chance to be served early. It must not be.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !call.is_finished(),
            "a request must NOT be served while the data plane is unwired"
        );

        gate.mark_ready();
        let served = tokio::time::timeout(std::time::Duration::from_secs(5), call)
            .await
            .expect("the held request must be released by mark_ready")
            .expect("ping task");
        assert!(
            served.is_ok(),
            "once ready, the held request is served normally: {served:?}"
        );
    }

    /// S3 DT_MOUNT over the wire builds a live backend via the provider and a
    /// subsequent read/write through the new mount round-trips. (S3-compatible
    /// Cloudflare R2 / MinIO ride the same arm via `s3_endpoint`.)
    #[tokio::test]
    async fn setattr_dt_mount_s3_builds_backend_and_serves_io() {
        // Provider slot is process-global + set-once; tolerate a prior set.
        let _ = set_provider(std::sync::Arc::new(TestBackendProvider));

        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());

        let resp = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/r2".into(),
                auth_token: "test-key".into(),
                entry_type: 2,
                backend_name: "r2".into(),
                backend_type: "s3".into(),
                backend_params: HashMap::from([
                    ("s3_bucket".into(), "nexus-test".into()),
                    ("aws_region".into(), "auto".into()),
                    ("aws_access_key".into(), "AKID".into()),
                    ("aws_secret_key".into(), "SECRET".into()),
                    (
                        "s3_endpoint".into(),
                        "https://acct.r2.cloudflarestorage.com".into(),
                    ),
                ]),
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(!resp.is_error, "s3 mount should not error: {resp:?}");
        assert!(
            resp.created,
            "s3 mount must report a live build (created=true), not a synthetic ack"
        );

        // I/O through the freshly-built mount must round-trip.
        let ctx = OperationContext::new("test", "root", true, None, true);
        KernelSyscall::sys_write(&*kernel, "/r2/hello.txt", &ctx, b"r2 bytes", 0)
            .expect("write into s3 mount");
        let read = svc
            .read(tonic::Request::new(ReadRequest {
                path: "/r2/hello.txt".into(),
                auth_token: "test-key".into(),
                timeout_ms: 0,
                ..Default::default()
            }))
            .await
            .expect("read rpc ok")
            .into_inner();
        assert!(!read.is_error, "read through s3 mount errored: {read:?}");
        assert_eq!(read.content, b"r2 bytes");
    }

    /// A provider-built DT_MOUNT with a present-but-EMPTY required param
    /// (`s3_bucket = ""`) must fail the build (fail-loud), not coerce to a
    /// degenerate backend that reports created=true and breaks later at I/O.
    /// The handler normalizes empty wire strings to absent so the provider's
    /// required-arg check rejects them.
    #[tokio::test]
    async fn setattr_dt_mount_s3_empty_required_param_errors() {
        let _ = set_provider(std::sync::Arc::new(TestBackendProvider));
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let resp = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/r2".into(),
                auth_token: "test-key".into(),
                entry_type: 2,
                backend_type: "s3".into(),
                backend_params: HashMap::from([
                    ("s3_bucket".into(), String::new()), // present-but-empty → treated as absent
                    ("aws_region".into(), "auto".into()),
                    ("aws_access_key".into(), "k".into()),
                    ("aws_secret_key".into(), "s".into()),
                ]),
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(
            resp.is_error,
            "empty required s3 param must fail the build, not create a degenerate mount: {resp:?}"
        );
        assert!(!resp.created);
    }

    #[tokio::test]
    async fn setattr_dt_mount_local_missing_root_preserves_existing_root() {
        let _ = set_provider(Arc::new(TestBackendProvider));
        let kernel = Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());
        let ctx = OperationContext::new("test", "root", true, None, true);
        KernelSyscall::sys_write(&*kernel, "/seed.txt", &ctx, b"alive", 0).unwrap();

        for path in ["/", "/files"] {
            for backend_type in ["path_local", "cas-local", "local_connector"] {
                let response = svc
                    .setattr(Request::new(SetattrRequest {
                        path: path.into(),
                        entry_type: 2,
                        backend_type: backend_type.into(),
                        ..Default::default()
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                assert!(
                    response.is_error,
                    "missing local_root must fail: {response:?}"
                );
                assert!(!response.created);
            }
        }
        let read = svc
            .read(Request::new(ReadRequest {
                path: "/seed.txt".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!read.is_error);
        assert_eq!(read.content, b"alive");
    }

    #[tokio::test]
    async fn setattr_dt_mount_local_writes_requested_directory() {
        let _ = set_provider(Arc::new(TestBackendProvider));
        let directory = tempfile::tempdir().unwrap();
        let kernel = Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());
        let response = svc
            .setattr(Request::new(SetattrRequest {
                path: "/workspace".into(),
                entry_type: 2,
                backend_type: "path_local".into(),
                backend_name: "local".into(),
                backend_params: HashMap::from([
                    (
                        "local_root".into(),
                        directory.path().to_str().unwrap().into(),
                    ),
                    ("fsync".into(), "true".into()),
                ]),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!response.is_error, "mount failed: {response:?}");
        assert!(response.created);

        let ctx = OperationContext::new("test", "root", true, None, true);
        let bytes: Vec<u8> = (0..=255).collect();
        KernelSyscall::sys_write(&*kernel, "/workspace/binary.bin", &ctx, &bytes, 0).unwrap();
        assert_eq!(
            std::fs::read(directory.path().join("binary.bin")).unwrap(),
            bytes
        );
        let read = svc
            .read(Request::new(ReadRequest {
                path: "/workspace/binary.bin".into(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!read.is_error);
        assert_eq!(read.content, bytes);
    }

    /// metadata-only / federation DT_MOUNTs (empty `backend_type`) keep the
    /// synthetic ack and never consult the provider.
    #[tokio::test]
    async fn setattr_dt_mount_empty_backend_type_synthetic_acks() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let resp = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/__fed_zones__/z".into(),
                auth_token: "test-key".into(),
                entry_type: 2,
                // backend_type defaults to "" → synthetic ack.
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(
            !resp.is_error,
            "empty-backend DT_MOUNT must not error: {resp:?}"
        );
        assert!(
            !resp.created,
            "empty backend_type DT_MOUNT (no zone) must synthetic-ack (created=false)"
        );
    }

    /// Empty backend_type WITH backend-construction params (a malformed /
    /// partially-upgraded client that dropped the dispatch key) must fail
    /// closed, not phantom-ack a mount that installs nothing. The client-side
    /// version-skew guard can't catch this (it only fires for known
    /// backend_types), so the server must.
    #[tokio::test]
    async fn setattr_dt_mount_empty_backend_type_with_params_errors() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let resp = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/mnt".into(),
                auth_token: "test-key".into(),
                entry_type: 2,
                // backend_type omitted (empty) but S3 params present → malformed.
                backend_params: HashMap::from([
                    ("s3_bucket".into(), "b".into()),
                    ("aws_region".into(), "auto".into()),
                ]),
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(
            resp.is_error,
            "empty backend_type WITH backend params must fail closed: {resp:?}"
        );
        assert!(!resp.created);
    }

    /// A zoned empty-backend DT_MOUNT (federation: empty backend_type + a
    /// zone_id) is a no-op ack over gRPC for now — federation zone create/join
    /// is not bridged through a Python gRPC DT_MOUNT (the cluster Kernel isn't
    /// wired to the raft coordinator, and JoinZone must not run inline on the
    /// tonic runtime — see `setattr_mount`). It acks (created=false, no error)
    /// installing nothing, rather than routing and risking a split-brain zone.
    #[tokio::test]
    async fn setattr_dt_mount_federation_zoned_is_noop_ack() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let resp = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/data".into(),
                auth_token: "test-key".into(),
                entry_type: 2,
                zone_id: "shared-zone".into(),
                // empty backend_type + zone_id → federation; deferred → ack.
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(
            !resp.is_error,
            "zoned empty-backend DT_MOUNT must not error: {resp:?}"
        );
        assert!(
            !resp.created,
            "zoned empty-backend DT_MOUNT is a deferred-federation no-op ack: {resp:?}"
        );
    }

    /// An unrecognized non-empty backend_type fails closed (error), never a
    /// silent ack — so a typo / legacy name can't masquerade as a mount that
    /// was never installed (writes would otherwise land on the parent mount).
    #[tokio::test]
    async fn setattr_dt_mount_unknown_backend_type_errors() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let resp = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/typo".into(),
                auth_token: "test-key".into(),
                entry_type: 2,
                backend_type: "path_s3".into(), // typo / unknown driver
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(
            resp.is_error,
            "unknown backend_type must fail closed, not synthetic-ack: {resp:?}"
        );
        assert!(!resp.created);
    }

    /// A connector / LLM backend_type this server cannot build also fails
    /// closed (it is NOT in the synthetic-ack set), rather than acking a
    /// mount that was never installed.
    #[tokio::test]
    async fn setattr_dt_mount_connector_backend_type_errors() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        for bt in ["gdrive", "cli", "openai"] {
            let resp = svc
                .setattr(tonic::Request::new(SetattrRequest {
                    path: format!("/conn/{bt}"),
                    auth_token: "test-key".into(),
                    entry_type: 2,
                    backend_type: bt.into(),
                    ..Default::default()
                }))
                .await
                .expect("setattr rpc ok")
                .into_inner();
            assert!(
                resp.is_error,
                "connector backend_type {bt:?} must fail closed, not ack: {resp:?}"
            );
            assert!(!resp.created);
        }
    }

    /// DT_MOUNT is admin-gated: a non-privileged context is rejected before
    /// any provider build / mount state change. (Called directly with a
    /// non-admin context — the gRPC `for_test` path uses NoAuth, which is
    /// admin+system.)
    #[test]
    fn setattr_mount_requires_admin_context() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);
        // Non-admin, non-system context.
        let ctx = OperationContext::new("intruder", "root", false, None, false);

        let resp = svc.setattr_mount(
            SetattrRequest {
                path: "/r2".into(),
                entry_type: 2,
                backend_type: "s3".into(),
                backend_params: HashMap::from([
                    ("s3_bucket".into(), "b".into()),
                    ("aws_region".into(), "auto".into()),
                ]),
                ..Default::default()
            },
            &ctx,
        );
        assert!(resp.is_error, "non-admin DT_MOUNT must be rejected");
        assert!(!resp.created);
    }

    #[test]
    fn setattr_typed_create_is_permission_gated() {
        use kernel::PermissionProvider;

        // Mailbox-only stub: deny every mutating op (Write) outside a
        // conversation transcript — the boundary `ForeignAgentMailboxOnly`
        // enforces, mirrored here so the gate is exercised without pulling the
        // a2a provider across the crate-dependency boundary into a
        // transport-tier test.
        //
        // Mirrored, so it must stay a mirror: `a2a::is_conversation_transcript_path`
        // tests for the `/conversations/` SEGMENT and not the `/transcript`
        // leaf alone, because a bare leaf would admit a session transcript or
        // anything else a user names that way. A stub looser than the real gate
        // would let this test pass on a path production refuses.
        struct MailboxOnlyStub;
        impl PermissionProvider for MailboxOnlyStub {
            fn check(
                &self,
                path: &str,
                _route: Option<&kernel::vfs_router::RouteResult>,
                permission: Permission,
                _ctx: &OperationContext,
            ) -> Result<(), KernelError> {
                let is_transcript =
                    path.contains("/conversations/") && path.ends_with("/transcript");
                if matches!(permission, Permission::Write) && !is_transcript {
                    return Err(KernelError::PermissionDenied(format!("contained: {path}")));
                }
                Ok(())
            }
        }

        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        kernel.set_permission_provider(std::sync::Arc::new(
            Box::new(MailboxOnlyStub) as Box<dyn PermissionProvider>
        ));
        let svc = VfsServiceImpl::for_test(kernel);
        // Non-admin, non-system context (an admin/system ctx short-circuits the gate).
        let ctx = OperationContext::new("foreign", "root", false, None, false);

        // Create a DT_STREAM OUTSIDE the mailbox → the gate denies it.
        let denied = svc.setattr_typed(
            SetattrRequest {
                path: "/evil-inbox".into(),
                entry_type: 4,
                capacity: 16,
                ..Default::default()
            },
            &ctx,
        );
        assert!(
            denied.is_error,
            "foreign create outside mailbox must be denied"
        );
        assert!(!denied.created);

        // Create a DT_STREAM INSIDE the mailbox → the gate lets it through.
        let allowed = svc.setattr_typed(
            SetattrRequest {
                path: "/conversations/deadbeef/transcript".into(),
                entry_type: 4,
                capacity: 16,
                ..Default::default()
            },
            &ctx,
        );
        assert!(
            !allowed.is_error,
            "create inside mailbox must pass the gate: {allowed:?}"
        );
        assert!(allowed.created);
    }

    #[tokio::test]
    async fn batch_read_returns_per_item_results_in_order() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let ctx = OperationContext::new("test", "root", true, None, true);
        KernelSyscall::sys_write(&*kernel, "/x.txt", &ctx, b"hello", 0).expect("write");

        let svc = VfsServiceImpl::for_test(kernel.clone());

        let req = tonic::Request::new(BatchReadRequest {
            auth_token: "test-key".into(),
            items: vec![
                BatchReadItemRequest {
                    path: "/x.txt".into(),
                    offset: 0,
                    length: None,
                },
                BatchReadItemRequest {
                    path: "/missing.txt".into(),
                    offset: 0,
                    length: None,
                },
                BatchReadItemRequest {
                    path: "/x.txt".into(),
                    offset: 1,
                    length: Some(3),
                },
            ],
        });

        let resp = svc.batch_read(req).await.expect("rpc ok").into_inner();
        assert_eq!(resp.results.len(), 3);
        assert!(!resp.results[0].is_error);
        assert_eq!(resp.results[0].content, b"hello");
        assert!(resp.results[1].is_error);
        assert!(!resp.results[2].is_error);
        assert_eq!(resp.results[2].content, b"ell");
    }

    #[tokio::test]
    async fn batch_read_empty_items_returns_empty_results() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let req = tonic::Request::new(BatchReadRequest {
            auth_token: "test-key".into(),
            items: vec![],
        });

        let resp = svc.batch_read(req).await.expect("rpc ok").into_inner();
        assert_eq!(resp.results.len(), 0);
    }

    /// Regression: a pipe read with `timeout_ms == 0` must be O_NONBLOCK —
    /// return immediately, never block. A prior bug overrode 0 to 5000ms.
    #[tokio::test]
    async fn read_empty_pipe_with_zero_timeout_is_nonblocking() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        // Create an empty DT_PIPE (entry_type 3).
        let created = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/nexus/pipes/regression-test".into(),
                auth_token: "test-key".into(),
                entry_type: 3,
                capacity: 65_536,
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(!created.is_error, "pipe create failed: {created:?}");

        let start = std::time::Instant::now();
        let resp = svc
            .read(tonic::Request::new(ReadRequest {
                path: "/nexus/pipes/regression-test".into(),
                auth_token: "test-key".into(),
                timeout_ms: 0,
                ..Default::default()
            }))
            .await
            .expect("read rpc ok")
            .into_inner();
        let elapsed = start.elapsed();

        assert!(!resp.is_error, "non-blocking pipe read should not error");
        assert!(resp.content.is_empty(), "empty pipe should yield no bytes");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "timeout_ms=0 pipe read must be non-blocking; took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn blocking_stream_read_timeout_is_eof_not_wire_error() {
        // A tail-follow (`watch`) blocks on an empty DT_STREAM. When the timeout
        // expires with no frame it must come back as `eof` (retry from the same
        // cursor), NOT a wire error — otherwise a mailbox tail idle past one window
        // tears itself down and misses every later message. The kernel syscall
        // still returns `Err(WouldBlock)`; this asserts the transport collapses that
        // into the same "no frame yet" signal as the non-blocking empty read.
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        // Create an empty DT_STREAM (entry_type 4).
        let created = svc
            .setattr(tonic::Request::new(SetattrRequest {
                path: "/nexus/streams/idle-tail".into(),
                auth_token: "test-key".into(),
                entry_type: 4,
                capacity: 65_536,
                ..Default::default()
            }))
            .await
            .expect("setattr rpc ok")
            .into_inner();
        assert!(!created.is_error, "stream create failed: {created:?}");

        let resp = svc
            .stream_read_at(tonic::Request::new(StreamReadAtRequest {
                path: "/nexus/streams/idle-tail".into(),
                auth_token: "test-key".into(),
                offset: 0,
                blocking: true,
                timeout_ms: 300,
            }))
            .await
            .expect("stream_read_at rpc ok")
            .into_inner();

        assert!(
            !resp.is_error,
            "a blocking-read timeout must NOT be a wire error"
        );
        assert!(
            resp.eof,
            "a blocking-read timeout must surface as eof (no frame yet)"
        );
        assert!(resp.data.is_empty(), "a timeout yields no bytes");
        assert_eq!(
            resp.next_offset, 0,
            "cursor unchanged so the client re-polls from the same offset"
        );
        assert!(
            resp.timed_out,
            "a blocking-read timeout sets timed_out (distinct from a non-blocking empty read)"
        );

        // Contrast: a NON-blocking empty read on the same idle stream is also eof
        // (no frame) but must NOT set timed_out — that bit is reserved for a
        // blocking long-poll expiry, so a blocking reader tells the two apart.
        let nb = svc
            .stream_read_at(tonic::Request::new(StreamReadAtRequest {
                path: "/nexus/streams/idle-tail".into(),
                auth_token: "test-key".into(),
                offset: 0,
                blocking: false,
                timeout_ms: 0,
            }))
            .await
            .expect("stream_read_at rpc ok")
            .into_inner();
        assert!(
            nb.eof && !nb.is_error,
            "non-blocking empty read is eof, not error"
        );
        assert!(
            !nb.timed_out,
            "a non-blocking empty read must NOT set timed_out"
        );
    }

    #[tokio::test]
    async fn a_stream_read_on_an_unselected_route_is_a_wire_error_not_an_idle_tail() {
        // The reply for an expired wait tells a tail-follow to poll again from
        // the same cursor. A stream below a mount this node has not selected is
        // not an idle stream: answered that way, a reader spins on it and never
        // learns why nothing arrives.
        use kernel::meta_store::MetaStoreError;
        use kernel::vfs_router::{AppliedMount, MountDeclarations, MountNamespace, ZoneImage};

        let kernel = kernel_with_mem_backend();
        let root = std::sync::Arc::new(MountDeclarations::default());
        root.replace(std::collections::BTreeMap::from([(
            "/agents".to_owned(),
            AppliedMount::from_row("library".into(), "/agents".into()),
        )]));
        let namespace = MountNamespace::new(
            Default::default(),
            Box::new(move |zone, _| {
                if zone == contracts::ROOT_ZONE_ID {
                    return Ok(ZoneImage::Ready(root.clone()));
                }
                Err(MetaStoreError::Unavailable(format!(
                    "zone {zone} is opening"
                )))
            }),
        );
        assert!(kernel
            .vfs_router_arc()
            .mount_namespace
            .set(std::sync::Arc::new(namespace))
            .is_ok());
        let svc = VfsServiceImpl::for_test(std::sync::Arc::new(kernel));

        for blocking in [false, true] {
            let resp = svc
                .stream_read_at(tonic::Request::new(StreamReadAtRequest {
                    path: "/agents/inbox".into(),
                    auth_token: "test-key".into(),
                    offset: 0,
                    blocking,
                    timeout_ms: if blocking { 300 } else { 0 },
                }))
                .await
                .expect("stream_read_at rpc ok")
                .into_inner();
            assert!(
                resp.is_error && !resp.timed_out && !resp.eof,
                "blocking={blocking}: {resp:?}"
            );
            assert!(
                String::from_utf8_lossy(&resp.error_payload).contains("is opening"),
                "blocking={blocking}: {resp:?}"
            );
        }
    }

    #[tokio::test]
    async fn write_acknowledgements_distinguish_empty_files_from_unhandled_writes() {
        use kernel::kernel::vfs_proto::BatchWriteItemRequest;
        use kernel::lock_manager::LockMode;

        let root = tempfile::tempdir().unwrap();
        let store =
            backends::storage::path_local::PathLocalBackend::new(root.path(), false).unwrap();
        let ctx = OperationContext::new("test", "root", true, None, true);
        let kernel = Arc::new(Kernel::new());
        kernel
            .mount(
                "/",
                MountOptions::new(&ctx, "local").with_backend(Arc::new(store)),
            )
            .unwrap();
        kernel.set_vfs_lock_timeout(0);
        kernel.trie_register("/virtual", 1).unwrap();
        let (mut client, stop, server) =
            crate::grpc_metadata_access_tests::serve(VfsServiceImpl::for_test(Arc::clone(&kernel)))
                .await;
        let write = |path: &str, content: &[u8]| WriteRequest {
            path: path.into(),
            content: content.into(),
            auth_token: "test-key".into(),
        };
        let first = client
            .write(write("/busy", b"original"))
            .await
            .unwrap()
            .into_inner();
        assert!(!first.is_error);
        let locks = kernel.lock_manager_arc();
        let handle = locks.blocking_acquire("/busy", LockMode::Write, 0);
        assert_ne!(handle, 0);

        let busy = client
            .write(write("/busy", b"replacement"))
            .await
            .unwrap()
            .into_inner();
        assert!(busy.is_error);
        assert!(String::from_utf8_lossy(&busy.error_payload).contains("write lock timed out"));
        let unhandled = client
            .write(write("/virtual", b""))
            .await
            .unwrap()
            .into_inner();
        assert!(unhandled.is_error);
        let empty = client
            .write(write("/empty", b""))
            .await
            .unwrap()
            .into_inner();
        assert!(!empty.is_error);
        assert_eq!(empty.size, 0);

        let results = client
            .batch_write(BatchWriteRequest {
                auth_token: "test-key".into(),
                items: [
                    ("/busy", b"second".as_slice()),
                    ("/virtual", b"miss"),
                    ("/created", b""),
                ]
                .into_iter()
                .map(|(path, bytes)| BatchWriteItemRequest {
                    path: path.into(),
                    content: bytes.into(),
                })
                .collect(),
            })
            .await
            .unwrap()
            .into_inner()
            .results;
        assert_eq!(
            results.iter().map(|r| r.is_error).collect::<Vec<_>>(),
            [true, true, false]
        );
        assert!(locks.do_release(handle));
        assert!(kernel.trie_unregister(1));
        assert_eq!(
            std::fs::read(root.path().join("busy")).unwrap(),
            b"original"
        );
        let read = KernelSyscall::sys_read(&*kernel, "/busy", &ctx, 0, 0).unwrap();
        assert_eq!(read.data.unwrap(), b"original");
        assert_eq!(kernel.sys_stat("/busy", "root").unwrap().gen, first.gen);
        assert!(kernel.sys_stat("/virtual", "root").is_none());
        for path in ["/created", "/empty"] {
            assert_eq!(kernel.sys_stat(path, "root").unwrap().size, 0);
        }
        drop(client);
        stop.send(()).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn batch_write_creates_all_items_and_reports_per_item() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());

        let req = tonic::Request::new(BatchWriteRequest {
            auth_token: "test-key".into(),
            items: vec![
                BatchWriteItemRequest {
                    path: "/a.txt".into(),
                    content: b"alpha".to_vec(),
                },
                BatchWriteItemRequest {
                    path: "/b.txt".into(),
                    content: b"bravo!".to_vec(),
                },
            ],
        });

        let resp = svc.batch_write(req).await.expect("rpc ok").into_inner();
        assert_eq!(resp.results.len(), 2);
        assert!(!resp.results[0].is_error);
        assert_eq!(resp.results[0].size, 5);
        assert!(!resp.results[1].is_error);
        assert_eq!(resp.results[1].size, 6);

        // Tier 2 create-or-overwrite landed the bytes — read /a.txt back.
        let ctx = OperationContext::new("test", "root", true, None, true);
        let read = KernelSyscall::sys_read(&*kernel, "/a.txt", &ctx, 5000, 0).expect("read");
        assert_eq!(read.data.unwrap_or_default(), b"alpha");
    }

    #[tokio::test]
    async fn stat_reports_metadata_and_not_found() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let ctx = OperationContext::new("test", "root", true, None, true);
        // Create-or-overwrite so a metastore entry exists for stat.
        let _ = KernelConvenience::write_batch(
            &*kernel,
            &[("/s.txt".to_string(), b"stat-me".to_vec())],
            &ctx,
        );

        let svc = VfsServiceImpl::for_test(kernel);

        let found = svc
            .stat(tonic::Request::new(StatRequest {
                path: "/s.txt".into(),
                auth_token: "test-key".into(),
                zone_id: String::new(),
            }))
            .await
            .expect("rpc ok")
            .into_inner();
        assert!(found.found);
        assert!(!found.is_error);
        assert_eq!(found.path, "/s.txt");
        assert_eq!(found.size, 7);
        assert!(!found.is_directory);

        let missing = svc
            .stat(tonic::Request::new(StatRequest {
                path: "/nope.txt".into(),
                auth_token: "test-key".into(),
                zone_id: String::new(),
            }))
            .await
            .expect("rpc ok")
            .into_inner();
        assert!(!missing.found);
        assert!(!missing.is_error);
    }

    #[tokio::test]
    async fn readdir_distinguishes_missing_empty_and_file() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let ctx = OperationContext::new("test", "root", true, None, true);
        // A non-empty dir (/d holds a child) and an explicitly-created EMPTY dir.
        let _ = KernelConvenience::write_batch(
            &*kernel,
            &[("/d/a.txt".to_string(), b"x".to_vec())],
            &ctx,
        );
        KernelConvenience::mkdir(&*kernel, "/e", &ctx, true, true).expect("mkdir /e");

        let svc = VfsServiceImpl::for_test(kernel);
        let rd = |path: &str| {
            tonic::Request::new(ReaddirRequest {
                path: path.into(),
                auth_token: "test-key".into(),
                ..Default::default()
            })
        };

        // Non-empty existing dir → ok + lists the child.
        let d = svc.readdir(rd("/d")).await.expect("rpc ok").into_inner();
        assert!(!d.is_error);
        assert!(
            d.entries.iter().any(|e| e.name.ends_with("a.txt")),
            "should list a.txt: {:?}",
            d.entries
        );

        // EMPTY but existing dir → ok + empty (must NOT regress to NotFound).
        let e = svc.readdir(rd("/e")).await.expect("rpc ok").into_inner();
        assert!(
            !e.is_error,
            "an empty but existing directory must list as empty, not error"
        );
        assert!(e.entries.is_empty());

        // Missing path → error (NotFound), not a silent empty listing — the
        // whole point: readdir no longer reports "" for a path that isn't there.
        let missing = svc.readdir(rd("/nope")).await.expect("rpc ok").into_inner();
        assert!(
            missing.is_error,
            "readdir of a missing path must error, not report an empty listing"
        );

        // A file is not a directory → error (ENOTDIR).
        let notdir = svc
            .readdir(rd("/d/a.txt"))
            .await
            .expect("rpc ok")
            .into_inner();
        assert!(notdir.is_error, "readdir of a file must error");
    }

    #[tokio::test]
    async fn directory_probes_preserve_local_misses_and_authority_errors() {
        use kernel::meta_store::MetaStoreError;
        use kernel::vfs_router::MountNamespace;

        let kernel = Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());
        let request = |from_peer| {
            tonic::Request::new(ReaddirRequest {
                path: "/new-directory".into(),
                auth_token: "test-key".into(),
                from_peer,
                ..Default::default()
            })
        };
        let miss = svc.readdir(request(true)).await.unwrap().into_inner();
        assert!(miss.entries.is_empty() && !miss.is_error);
        let namespace = MountNamespace::new(
            Default::default(),
            Box::new(|_, _| {
                Err(MetaStoreError::Unavailable(
                    "directory authority offline".into(),
                ))
            }),
        );
        assert!(kernel
            .vfs_router_arc()
            .mount_namespace
            .set(Arc::new(namespace))
            .is_ok());
        for from_peer in [false, true] {
            let response = svc.readdir(request(from_peer)).await.unwrap().into_inner();
            assert!(response.is_error && response.entries.is_empty());
            let error: serde_json::Value = serde_json::from_slice(&response.error_payload).unwrap();
            assert!(error["message"]
                .as_str()
                .unwrap()
                .contains("directory authority offline"));
        }
    }

    #[tokio::test]
    async fn readdir_recursive_and_limit_over_grpc() {
        // The wire counterpart of the kernel's
        // `readdir_recursive_returns_whole_subtree_single_level_stays_shallow`:
        // a REMOTE client gets the same one-call whole-subtree scan an
        // in-process co-hosted agent gets via `KernelSyscall::sys_readdir`.
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let ctx = OperationContext::new("test", "root", true, None, true);
        // Explicit dirs (so `/d/sub` has its own row) + a grandchild file.
        KernelConvenience::mkdir(&*kernel, "/d", &ctx, true, true).expect("mkdir /d");
        KernelConvenience::mkdir(&*kernel, "/d/sub", &ctx, true, true).expect("mkdir /d/sub");
        let _ = KernelConvenience::write_batch(
            &*kernel,
            &[
                ("/d/a.txt".to_string(), b"a".to_vec()),
                ("/d/sub/b.txt".to_string(), b"b".to_vec()),
                ("/d/sub/c.txt".to_string(), b"c".to_vec()),
            ],
            &ctx,
        );

        let svc = VfsServiceImpl::for_test(kernel);
        let rd = |recursive: bool, limit: u32| {
            tonic::Request::new(ReaddirRequest {
                path: "/d".into(),
                auth_token: "test-key".into(),
                recursive,
                limit,
                ..Default::default()
            })
        };

        // Single-level (default): direct children of /d only.
        let shallow = svc
            .readdir(rd(false, 0))
            .await
            .expect("rpc ok")
            .into_inner();
        assert!(!shallow.is_error);
        let shallow_names: Vec<&str> = shallow.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            shallow_names.contains(&"/d/a.txt") && shallow_names.contains(&"/d/sub"),
            "single-level lists direct children: {shallow_names:?}"
        );
        assert!(
            !shallow_names.iter().any(|n| n.starts_with("/d/sub/")),
            "single-level must NOT descend into /d/sub: {shallow_names:?}"
        );

        // Recursive: the whole subtree in ONE call — grandchildren present.
        let deep = svc.readdir(rd(true, 0)).await.expect("rpc ok").into_inner();
        assert!(!deep.is_error);
        let deep_names: Vec<&str> = deep.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(
            deep_names.contains(&"/d/sub/b.txt") && deep_names.contains(&"/d/sub/c.txt"),
            "recursive includes grandchildren: {deep_names:?}"
        );
        assert!(
            deep.entries.len() > shallow.entries.len(),
            "recursive returns more than single-level"
        );

        // Limit caps the (path-sorted) recursive result deterministically.
        let capped = svc.readdir(rd(true, 2)).await.expect("rpc ok").into_inner();
        assert!(!capped.is_error);
        assert_eq!(
            capped.entries.len(),
            2,
            "limit caps entry count: {:?}",
            capped.entries
        );
    }

    #[tokio::test]
    async fn batch_write_empty_items_returns_empty_results() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel);

        let req = tonic::Request::new(BatchWriteRequest {
            auth_token: "test-key".into(),
            items: vec![],
        });

        let resp = svc.batch_write(req).await.expect("rpc ok").into_inner();
        assert_eq!(resp.results.len(), 0);
    }

    /// #8 regression: `DeleteResponse.success` is `optional bool`, so
    /// the wire distinguishes the three outcomes of Delete:
    ///   * `Some(true)`  — target existed, was removed
    ///   * `Some(false)` — target did not exist (idempotent no-op)
    ///     OR kernel error (differentiated by `is_error`)
    ///   * `None`        — must never occur post-fix; defensive callers
    ///     treat as "server does not understand the request"
    ///
    /// Prior to #8's `bool → optional bool` change, the not-found and
    /// server-broken outcomes both serialized as `{}` under proto3's
    /// default-omit rule — identical wire shape for two very different
    /// operational states.
    #[tokio::test]
    async fn delete_success_optional_disambiguates_hit_from_not_found() {
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());

        // Seed a file so the first Delete hits.
        let ctx = OperationContext::new("test", "root", true, None, true);
        KernelSyscall::sys_write(&*kernel, "/gone.txt", &ctx, b"bye", 0).expect("seed write");

        // Delete existing → Some(true) + is_error=false.
        let hit = svc
            .delete(tonic::Request::new(DeleteRequest {
                path: "/gone.txt".into(),
                auth_token: "test-key".into(),
                recursive: false,
            }))
            .await
            .expect("delete rpc ok")
            .into_inner();
        assert!(!hit.is_error, "existing delete must not error: {hit:?}");
        assert_eq!(
            hit.success,
            Some(true),
            "existing delete must serialize Some(true), not the ambiguous bare bool"
        );

        // Second Delete on the same path → Some(false), is_error=false
        // (idempotent no-op).  Distinguishable from the initial hit
        // AND from a kernel error via the presence of the field +
        // is_error flag.
        let idem = svc
            .delete(tonic::Request::new(DeleteRequest {
                path: "/gone.txt".into(),
                auth_token: "test-key".into(),
                recursive: false,
            }))
            .await
            .expect("second delete rpc ok")
            .into_inner();
        assert!(
            !idem.is_error,
            "idempotent no-op delete must not surface as an error: {idem:?}"
        );
        assert_eq!(
            idem.success,
            Some(false),
            "not-found delete must serialize Some(false), not None — that's the whole point of #8"
        );
        assert!(
            idem.success.is_some(),
            "success must be explicitly present on the wire (Some) so a client can gate on it"
        );
    }

    /// #8 error-case: `DeleteResponse.success` must be `Some(false)`
    /// even on the failure paths — not `None`.  Two failure sites feed
    /// this contract; the test walks both.
    ///
    /// * The pre-dispatch `error_delete(status)` helper (invoked when
    ///   `authenticate` rejects the request).
    /// * The post-kernel `Err(err)` branch inside the handler (invoked
    ///   when `sys_unlink` returns a real kernel error).
    ///
    /// Both must emit `Some(false) + is_error=true` so a client's
    /// tri-state gate stays correct: `Some(true)` = deleted,
    /// `Some(false)` = did not delete (idempotent OR failed —
    /// disambiguate via `is_error`), `None` = server contract
    /// violation.
    ///
    /// Wire-level assertion: a prost round-trip of `success = None`
    /// vs `success = Some(false)` produces distinct bytes, proving
    /// the proto3 optional presence bit crosses the wire and a
    /// downstream client can actually observe the difference.  This
    /// closes the "did the proto change take effect on the wire" gap
    /// that a struct-level equality check alone would not catch.
    #[tokio::test]
    async fn delete_error_paths_emit_some_false_and_wire_distinguishes_from_none() {
        use prost::Message;

        // (a) Pre-dispatch auth-failure helper.
        let auth_fail = error_delete(Status::unauthenticated("no token"));
        assert_eq!(
            auth_fail.success,
            Some(false),
            "auth-failure delete must serialize Some(false), not None — clients rely on the \
             presence bit to distinguish 'server rejected the request' from 'server did not \
             understand the field'"
        );
        assert!(
            auth_fail.is_error,
            "auth-failure is a real error path — is_error must be set so the client's tri-state \
             gate disambiguates Some(false)+error from Some(false)+idempotent-no-op"
        );

        // (b) Post-kernel error branch — exercise via a delete of a
        // path that trips `sys_unlink` into `Err`.  Deleting a
        // non-empty directory without `recursive: true` is one of the
        // stock kernel errors and works through the real handler.
        let kernel = std::sync::Arc::new(kernel_with_mem_backend());
        let svc = VfsServiceImpl::for_test(kernel.clone());
        let ctx = OperationContext::new("test", "root", true, None, true);
        KernelConvenience::mkdir(&*kernel, "/populated", &ctx, false, false)
            .expect("mkdir /populated");
        KernelSyscall::sys_write(&*kernel, "/populated/inside.txt", &ctx, b"x", 0)
            .expect("seed child so sys_unlink hits ENOTEMPTY");
        let kernel_fail = svc
            .delete(tonic::Request::new(DeleteRequest {
                path: "/populated".into(),
                auth_token: "test-key".into(),
                recursive: false,
            }))
            .await
            .expect("rpc call itself must succeed — the failure is in-band")
            .into_inner();
        assert!(
            kernel_fail.is_error,
            "non-recursive delete of a populated directory must surface is_error=true"
        );
        assert_eq!(
            kernel_fail.success,
            Some(false),
            "kernel-error delete must emit Some(false), matching the auth-failure contract"
        );

        // (c) Wire-level presence: prost round-trip Some(false) vs
        // None (default-constructed).  The two must produce distinct
        // encodings, proving the proto3 optional presence bit is what
        // crosses the wire — the entire justification for the #8
        // proto change.
        let with_flag = DeleteResponse {
            success: Some(false),
            ..Default::default()
        };
        let without_flag = DeleteResponse {
            success: None,
            ..Default::default()
        };
        let bytes_with = with_flag.encode_to_vec();
        let bytes_without = without_flag.encode_to_vec();
        assert_ne!(
            bytes_with, bytes_without,
            "Some(false) and None MUST encode to different bytes — otherwise the wire cannot \
             carry the presence bit and the whole optional-bool change is a no-op"
        );
        // Belt-and-suspenders: the decoded value round-trips.
        let decoded = DeleteResponse::decode(bytes_with.as_slice())
            .expect("Some(false) round-trip must decode cleanly");
        assert_eq!(
            decoded.success,
            Some(false),
            "prost must preserve Some(false) across encode → decode — pinning the guarantee \
             the whole tri-state contract depends on"
        );
        let decoded_none = DeleteResponse::decode(bytes_without.as_slice())
            .expect("None round-trip must decode cleanly");
        assert_eq!(
            decoded_none.success, None,
            "default-constructed DeleteResponse must decode with success = None"
        );
    }
}
