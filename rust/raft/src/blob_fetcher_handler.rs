//! KernelBlobFetcher — server-side handler for the driver-to-driver
//! `ReadBlob` RPC, co-located with `ZoneApiService` on the raft port.
//!
//! Lives in the raft crate alongside the `BlobFetcher` trait + the
//! gRPC server: raft owns the wire-format and dispatch fabric, kernel
//! owns the data plane (mount backends). This handler bridges the two
//! by reaching kernel-side state (`VFSRouter`) through the kernel's
//! syscall surface — no ``MetaStore`` Arc leaks across the crate
//! boundary.
//!
//! Absolute ``content_id`` values name global VFS paths. The fetcher resolves
//! those via the local ``VFSRouter``; the router picks the matching mount, and the
//! mount's backend interprets the locally-stored
//! ``FileMetadata.content_id`` (hash for CAS, backend_path for PAS).
//! Other values address stored objects directly. CAS serves the raw object
//! whose hash was requested, including a manifest before chunk assembly.
//!
//! Installation: [`install`] is called from
//! `RaftDistributedCoordinator::install_with_kernel` once the
//! ZoneManager is up — it drains the slot stashed via
//! `Kernel::stash_blob_fetcher_slot` and writes `Arc<KernelBlobFetcher>`
//! into the `BlobFetcherSlot` handed back by
//! `ZoneManager::blob_fetcher_slot()`.  From then on, peer `ReadBlob`
//! requests resolve against the local data plane.

use std::sync::Arc;

use crate::blob_fetcher::BlobFetcher;

use kernel::abc::object_store::{ObjectStore, StorageError};
use kernel::kernel::{Kernel, OperationContext};

/// Read an addressed object. CAS manifests are objects in their own right;
/// assembling their chunks belongs to a logical file read.
fn read_backend_object(
    backend: &dyn ObjectStore,
    content_id: &str,
    ctx: &OperationContext,
) -> Result<Vec<u8>, StorageError> {
    match backend.as_cas() {
        Some(cas) => cas
            .transport()
            .read_blob(content_id)
            .map_err(|error| StorageError::from(kernel::cas_engine::CASError::from(error))),
        None => backend.read_content(content_id, ctx),
    }
}

/// Serve peer requests using the kernel that owns the mounted backends.
pub struct KernelBlobFetcher {
    kernel: FetcherKernel,
}

enum FetcherKernel {
    Owned(Arc<Kernel>),
    Mounted(std::sync::Weak<Kernel>),
}

impl KernelBlobFetcher {
    pub fn new(kernel: Arc<Kernel>) -> Self {
        Self {
            kernel: FetcherKernel::Owned(kernel),
        }
    }

    fn kernel(&self) -> Result<Arc<Kernel>, String> {
        match &self.kernel {
            FetcherKernel::Owned(kernel) => Ok(Arc::clone(kernel)),
            FetcherKernel::Mounted(kernel) => kernel
                .upgrade()
                .ok_or_else(|| "serving kernel retired".into()),
        }
    }
}

#[tonic::async_trait]
impl BlobFetcher for KernelBlobFetcher {
    async fn read_in_zone(&self, zone_id: &str, content_id: &str) -> Result<Vec<u8>, String> {
        let kernel = self.kernel()?;
        let zone = zone_id.to_owned();
        let content = content_id.to_owned();
        tokio::task::spawn_blocking(move || kernel.read_local_zone_content(&zone, &content))
            .await
            .map_err(|error| format!("zone content worker: {error}"))?
    }

    /// Resolve ``content_id`` against the local data plane.
    ///
    /// Absolute paths request logical files; other addresses request objects.
    ///
    /// 1. **Path-style local read** — if ``vfs_router.try_route()`` resolves
    ///    ``content_id`` to a mount, try reading from that mount with
    ///    the local ``FileMetadata.content_id`` (or the route's
    ///    ``backend_path`` as a cold-cache fallback). This handles
    ///    federation reads where the peer asked for a VFS path.
    ///
    /// 2. **Addressed-object fan-out** — try each backend for its
    ///    locally stored object. CAS serves the exact immutable blob,
    ///    including manifests; other backends use their content reader.
    ///    This serves:
    ///      * CAS chunk fetches whose ``content_id`` is a raw hash
    ///        with no mount path
    ///      * Federation reads where the peer's local routing of the
    ///        path doesn't reach the same mount as the writer (e.g.
    ///        the writer published into a federation_share zone whose
    ///        mount only exists on the joining node, or a crosslink
    ///        alias whose target zone's storage lives elsewhere on
    ///        the peer)
    ///
    /// Either path the file ends at the same shared storage Arc, so
    /// fall-through is a thin extra try, not a heavy fan-out.
    async fn read(&self, content_id: &str) -> Result<Vec<u8>, String> {
        let kernel = self.kernel()?;
        if content_id.is_empty() {
            return Err("empty content_id".to_string());
        }
        let mut ctx = OperationContext::new("system", contracts::ROOT_ZONE_ID, true, None, true);
        ctx.propagates_cross_node = true;
        if content_id.starts_with('/') {
            if let Some(bytes) = kernel.read_local_path_content(content_id, &ctx)? {
                return Ok(bytes);
            }
        }

        // Step 2: hash-style fan-out across every local backend. CAS
        // backends will recognise a hash; PAS / connector backends will
        // reject and we keep walking. This is also the recovery path
        // for federation-share / crosslink reads where the writer's
        // local routing doesn't carry over verbatim to the peer's
        // mount table.
        let backends = kernel.vfs_router_arc().backends();
        if backends.is_empty() {
            return Err(format!("read_content({content_id}): no local backends"));
        }
        let mut last_err: Option<String> = None;
        for backend in backends {
            match read_backend_object(backend.as_ref(), content_id, &ctx) {
                Ok(bytes) => return Ok(bytes),
                Err(e) => last_err = Some(format!("{:?}", e)),
            }
        }
        Err(last_err.unwrap_or_else(|| format!("read_content({content_id}): not found")))
    }
}

/// Install hook called during kernel process boot after
/// `kernel::python::register` so the raft server's `BlobFetcherSlot`
/// carries a kernel-backed fetcher before the first federation read.
///
/// No-op when `Kernel::pending_blob_fetcher_slot` is empty (federation
/// disabled — `NEXUS_HOSTNAME` was unset).
///
/// Kernel hands back the slot as `Box<dyn Any + Send + Sync>`; this
/// handler downcasts to the concrete `BlobFetcherSlot` here, which
/// is fine because the handler lives in raft alongside the type.
pub fn install(kernel: &Arc<kernel::kernel::Kernel>) {
    let Some(any_slot) = kernel.take_pending_blob_fetcher_slot() else {
        return;
    };
    let slot = match any_slot.downcast::<crate::blob_fetcher::BlobFetcherSlot>() {
        Ok(boxed) => *boxed,
        Err(_) => {
            tracing::error!(
                "blob_fetcher_handler::install: pending slot type mismatch \
                 (expected nexus_raft::blob_fetcher::BlobFetcherSlot)"
            );
            return;
        }
    };
    // The kernel owns its coordinator and server slot. Pin it only for a live read.
    let fetcher = Arc::new(KernelBlobFetcher {
        kernel: FetcherKernel::Mounted(Arc::downgrade(kernel)),
    });
    *slot.write() = Some(fetcher as Arc<dyn BlobFetcher>);
}
