//! An embedded stream receipt owns one exact read. The durable revision is
//! the next record offset, independent of the tail and every other reader.
//! The lease is an opaque handle issued by this kernel, never reconstructed
//! from lock listings or request fields.

use super::{stream_mgr_err, Kernel, KernelError, OperationContext};
use crate::stream::StreamBackend;
use crate::Permission;
use contracts::lock_state::Locks;
use std::sync::Arc;

const TICKET_PREFIX: &str = "nxw1-";

/// Maximum number of cursor checks under one applied-state guard.
pub const STREAM_INSPECTION_BATCH: usize = 256;

/// Issue once, before the first append. Persist and retry the entire id.
/// The observed next offset is a lower bound, never the assigned position.
/// A stale replica may issue a ticket too old for admission, never one that
/// can revive a retired write. The nonce must be fresh for the writer.
pub fn stream_ticket(observed_tail: u64, nonce: u128) -> String {
    format!("{TICKET_PREFIX}{observed_tail:016x}-{nonce:032x}")
}

/// Classify a request exactly as a keyed write would. Only opaque IDs
/// return `None`. A malformed ID in the reserved ticket namespace fails.
/// The encoded tail is an issuance bound, never evidence of a past write.
pub fn ticket_tail(id: &[u8]) -> Result<Option<u64>, KernelError> {
    let Some(body) = id.strip_prefix(TICKET_PREFIX.as_bytes()) else {
        return Ok(None);
    };
    let invalid = || KernelError::NotCommitted("invalid stream ticket".into());
    let (tail, nonce) = std::str::from_utf8(body)
        .ok()
        .and_then(|s| s.split_once('-'))
        .ok_or_else(invalid)?;
    let tail = u64::from_str_radix(tail, 16).map_err(|_| invalid())?;
    let nonce = u128::from_str_radix(nonce, 16).map_err(|_| invalid())?;
    if id != stream_ticket(tail, nonce).as_bytes() {
        return Err(invalid());
    }
    Ok(Some(tail))
}

struct LeaseTarget {
    backend: Arc<dyn Locks>,
    zone: String,
    key: String,
}

/// An authority resource can cover many streams in the same zone. An
/// application chooses its canonical resource once, before it has any peers.
#[derive(Clone)]
pub struct StreamLease {
    resource: String,
    target: Arc<LeaseTarget>,
    id: String,
    consumer: [u8; 32],
}

impl StreamLease {
    /// Bind a subsequent authenticated request to this same consumer.
    pub fn belongs_to(&self, ctx: &OperationContext) -> bool {
        self.consumer == principal(ctx)
    }

    pub fn key(&self) -> &str {
        &self.target.key
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn consumer(&self) -> [u8; 32] {
        self.consumer
    }

    /// Also checked by the state machine. The tag alone grants no authority.
    pub fn tag(consumer: &[u8; 32]) -> String {
        format!(
            "stream-consumer-v1:{}",
            blake3::Hash::from(*consumer).to_hex()
        )
    }

    /// Recheck the original resource separately from the data path. A
    /// coordinator may create a fresh wrapper on each lookup. Only the
    /// underlying lock table, zone and routed key identify the same seat.
    fn authorize(
        &self,
        kernel: &Kernel,
        ctx: &OperationContext,
    ) -> Result<LeaseTarget, KernelError> {
        if !self.belongs_to(ctx) {
            return Err(KernelError::PermissionDenied(
                "different stream consumer".into(),
            ));
        }
        let current = kernel.lease_target(&self.resource, ctx)?;
        if self.target.zone != current.zone
            || self.target.key != current.key
            || !Arc::ptr_eq(
                &self.target.backend.shared_state_arc(),
                &current.backend.shared_state_arc(),
            )
        {
            return Err(KernelError::NotCommitted(
                "consumer resource changed since claim".into(),
            ));
        }
        Ok(current)
    }

    pub fn renew(
        &self,
        kernel: &Kernel,
        ctx: &OperationContext,
        ttl_secs: u32,
    ) -> Result<bool, KernelError> {
        if ttl_secs == 0 {
            return Err(KernelError::NotCommitted(
                "a lease requires a positive TTL".into(),
            ));
        }
        self.authorize(kernel, ctx)?
            .backend
            .renew_exclusive_lease(self.key(), &self.id, ttl_secs, &Self::tag(&self.consumer))
            .map_err(KernelError::IOError)
    }

    /// Cleanup can only relinquish the original grant, even after remount.
    pub fn release(self) -> Result<bool, KernelError> {
        self.target
            .backend
            .release(self.key(), &self.id)
            .map_err(KernelError::IOError)
    }
}

fn principal(ctx: &OperationContext) -> [u8; 32] {
    *super::syscall::stream_identity(ctx, "nexus-vfs stream consumer v1")
        .finalize()
        .as_bytes()
}

/// No caller-supplied position. The only commit allowed by this receipt is
/// the single frame actually read, at the same routed target with a live lease.
pub struct StreamReceipt {
    path: String,
    lease: StreamLease,
    key: String,
    stream: Arc<dyn StreamBackend>,
    offset: u64,
}

pub struct ConsumerFrame<'a> {
    kernel: &'a Kernel,
    ctx: &'a OperationContext,
    data: Vec<u8>,
    receipt: StreamReceipt,
}

impl ConsumerFrame<'_> {
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn offset(&self) -> u64 {
        self.receipt.offset
    }

    /// Only after the consumer has durably accepted the complete frame.
    /// A lost response may be retried with this same evidence.
    pub fn commit(&self) -> Result<(), KernelError> {
        self.receipt.commit(self.kernel, self.ctx)
    }

    /// Hand the bytes to a host while keeping the non-serializable proof
    /// in the service. Neither the original request nor its context is kept.
    pub fn into_parts(self) -> (Vec<u8>, StreamReceipt) {
        (self.data, self.receipt)
    }
}

impl StreamReceipt {
    /// Resolve permissions and the original backend again under the current
    /// authenticated caller. No raw path, cursor or lease is accepted here.
    pub fn commit(&self, kernel: &Kernel, ctx: &OperationContext) -> Result<(), KernelError> {
        kernel.validate_stream_receipt(ctx, self)?;
        self.stream
            .progress(&self.lease, Some(self.offset))
            .map(|_| ())
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))
    }
}

impl Kernel {
    /// Claim a named exclusive lease through the same routing and lock backend
    /// as sys_lock. The resource name is a service decision, never an RPC
    /// parameter supplied by a message sender.
    pub fn claim_stream_consumer(
        &self,
        path: &str,
        ctx: &OperationContext,
        ttl_secs: u32,
    ) -> Result<Option<StreamLease>, KernelError> {
        if ttl_secs == 0 || ctx.user_id.is_empty() {
            return Err(KernelError::NotCommitted(
                "a lease requires an identity and positive TTL".into(),
            ));
        }
        super::validate_path_fast(path)?;
        // Authorize exactly the spelling used to resolve the named lock.
        let resource = crate::core::lock::normalize_path(path).into_owned();
        let target = self.lease_target(&resource, ctx)?;
        let consumer = principal(ctx);
        let id = uuid::Uuid::new_v4().to_string();
        if !target
            .backend
            .acquire_exclusive_lease(&target.key, &id, ttl_secs, &StreamLease::tag(&consumer))
            .map_err(KernelError::IOError)?
        {
            return Ok(None);
        }
        Ok(Some(StreamLease {
            resource,
            target: Arc::new(target),
            id,
            consumer,
        }))
    }

    fn lease_target(&self, path: &str, ctx: &OperationContext) -> Result<LeaseTarget, KernelError> {
        let route = self
            .vfs_router
            .try_route(path, &ctx.zone_id)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?
            .ok_or_else(|| KernelError::NotCommitted("consumer resource is not mounted".into()))?;
        // The lease and cursor mutate the consumer's authority, never the
        // source log. Check both rights on one route and one policy snapshot.
        self.with_permission_provider(path, ctx, |provider| {
            provider.check(path, Some(&route), Permission::Read, ctx)?;
            provider.check(path, Some(&route), Permission::Write, ctx)
        })?;
        let (backend, key) = self.advisory_lock_target(path, &ctx.zone_id, Some(&route))?;
        Ok(LeaseTarget {
            backend,
            zone: route.zone_id,
            key,
        })
    }

    fn consumer_stream(
        &self,
        path: &str,
        ctx: &OperationContext,
        lease: &StreamLease,
    ) -> Result<(String, Arc<dyn StreamBackend>), KernelError> {
        let target = lease.authorize(self, ctx)?;
        let address = self.resolve_consumer_address(path, ctx)?;
        if address.zone != target.zone {
            return Err(KernelError::NotCommitted(
                "progress and authority require one zone".into(),
            ));
        }
        let key = address.key();
        let stream = self
            .stream_manager
            .resolve(&key)
            .map_err(stream_mgr_err)?
            .ok_or_else(|| KernelError::FileNotFound(path.into()))?;
        Ok((key, stream))
    }

    /// Look up only this writer's committed request. This is a read-only
    /// reconciliation aid, never permission to retry with a new identity.
    pub fn stream_append_offset(
        &self,
        path: &str,
        ctx: &OperationContext,
        request: &[u8],
    ) -> Result<Option<u64>, KernelError> {
        let request = super::syscall::WriteMode::StreamOnce(request)
            .scoped_request(ctx)?
            .expect("keyed mode");
        let address = self.resolve_consumer_address(path, ctx)?;
        let stream = self
            .stream_manager
            .resolve(&address.key())
            .map_err(stream_mgr_err)?
            .ok_or_else(|| KernelError::FileNotFound(path.into()))?;
        stream
            .append_offset(request.storage.digest)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))
    }

    /// Recheck idle streams after arming a watch. Bound the work under one
    /// applied-state read guard without limiting the number of watched paths.
    /// A ready prefix must never mask a refused path later in the list.
    pub fn streams_ready(
        &self,
        paths: &[String],
        ctx: &OperationContext,
        lease: &StreamLease,
    ) -> Result<bool, KernelError> {
        let idle = self.stream_idle_positions(paths, ctx, lease)?;
        Ok(idle.iter().any(Option::is_none))
    }

    /// Report empty positions in input order. A nonempty range needs a
    /// real read. No frame is fetched, reserved or acknowledged here.
    pub fn stream_idle_positions(
        &self,
        paths: &[String],
        ctx: &OperationContext,
        lease: &StreamLease,
    ) -> Result<Vec<Option<u64>>, KernelError> {
        let mut idle = Vec::with_capacity(paths.len());
        for batch in paths.chunks(STREAM_INSPECTION_BATCH) {
            let streams = batch
                .iter()
                .map(|path| self.consumer_stream(path, ctx, lease).map(|(_, s)| s))
                .collect::<Result<Vec<_>, _>>()?;
            let logs = streams
                .iter()
                .map(|stream| stream.consumer_log())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
            for group in logs.chunk_by(|a, b| a.shares_store(b)) {
                let prefixes: Vec<_> = group.iter().map(|log| log.prefix).collect();
                let positions = group[0]
                    .store
                    .stream_idle_positions(&prefixes, lease)
                    .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
                if positions.len() != group.len() {
                    return Err(KernelError::IOError("bad stream batch length".into()));
                }
                idle.extend(positions);
            }
        }
        Ok(idle)
    }

    /// The current revision cannot be changed by a client-provided position.
    pub fn stream_consumer_position(
        &self,
        path: &str,
        ctx: &OperationContext,
        lease: &StreamLease,
    ) -> Result<u64, KernelError> {
        let (_, stream) = self.consumer_stream(path, ctx, lease)?;
        stream
            .progress(lease, None)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))
    }

    /// Read at the authoritative position with the ordinary blocking-read
    /// machinery. Revalidate after waiting, before exposing the input.
    pub fn read_next<'a>(
        &'a self,
        path: &str,
        ctx: &'a OperationContext,
        lease: &StreamLease,
        timeout_ms: u64,
    ) -> Result<Option<ConsumerFrame<'a>>, KernelError> {
        self.read_next_with_position(path, ctx, lease, timeout_ms)
            .map(|(_, frame)| frame)
    }

    /// Return the observed position even when the log has no next frame.
    /// An empty result confers no authority to move the position.
    pub fn read_next_with_position<'a>(
        &'a self,
        path: &str,
        ctx: &'a OperationContext,
        lease: &StreamLease,
        timeout_ms: u64,
    ) -> Result<(u64, Option<ConsumerFrame<'a>>), KernelError> {
        let (key, stream) = self.consumer_stream(path, ctx, lease)?;
        let offset = stream
            .progress(lease, None)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
        let start = usize::try_from(offset)
            .map_err(|_| KernelError::IOError("stream position exceeds platform limit".into()))?;
        let read = self.read_stream_at_key(&key, start, timeout_ms)?;
        if read.is_none() && timeout_ms == 0 {
            // A nonblocking poll reports its original, already fenced snapshot.
            return Ok((offset, None));
        }
        let receipt = StreamReceipt {
            path: path.to_owned(),
            lease: lease.clone(),
            key,
            stream,
            offset,
        };
        self.validate_stream_receipt(ctx, &receipt)?;
        if receipt
            .stream
            .progress(lease, None)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?
            != offset
        {
            return Err(KernelError::WouldBlock(
                "stream position changed during read".into(),
            ));
        }
        let Some((data, next)) = read else {
            return Ok((offset, None));
        };
        if start.checked_add(1) != Some(next) {
            return Err(KernelError::IOError(
                "expected a single durable stream frame".into(),
            ));
        }
        Ok((
            offset,
            Some(ConsumerFrame {
                kernel: self,
                ctx,
                data,
                receipt,
            }),
        ))
    }

    fn validate_stream_receipt(
        &self,
        ctx: &OperationContext,
        receipt: &StreamReceipt,
    ) -> Result<(), KernelError> {
        let (key, stream) = self.consumer_stream(&receipt.path, ctx, &receipt.lease)?;
        if receipt.key != key || !Arc::ptr_eq(&receipt.stream, &stream) {
            return Err(KernelError::NotCommitted(
                "stream changed since read".into(),
            ));
        }
        Ok(())
    }
}
