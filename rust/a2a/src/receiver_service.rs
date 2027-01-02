//! Authenticated service for host adapters. Durable state stays in the VFS.
//! The service retains only bounded, short-lived capabilities. A service
//! restart loses the capabilities, never a durable consumer position.

use super::{PeerEnvelope, PeerRecord, Receiver};
use contracts::lock_state::LeaseWindow;
use contracts::{RustCallError, RustService};
use kernel::kernel::stream_delivery::{StreamLease, StreamReceipt, STREAM_INSPECTION_BATCH};
use kernel::kernel::{Kernel, KernelError, OperationContext};
use kernel::rpc_transport::RpcTransport;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

const SERVICE: &str = "a2a";
const METHOD: &str = "receive_v1";
// The host renews at half this interval. Reject callers with a different
// cached lifetime before acquiring the agent's only seat.
const TTL: u32 = 30;
const CLAIM: Request = Request::Claim { lease_seconds: TTL };
const MAX_WAIT_MS: u64 = 10_000;
const MAX_SEATS: usize = 4096;
const MAX_PENDING: usize = 128;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Request {
    Claim { lease_seconds: u32 },
    Use { handle: String, action: Action },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Action {
    Renew {},
    Release {},
    Peers {
        previous: Vec<String>,
        timeout_ms: u64,
    },
    Idle {
        peers: Vec<String>,
    },
    Wait {
        previous: Vec<String>,
        idle: Vec<String>,
        timeout_ms: u64,
    },
    Read {
        peer: String,
        timeout_ms: u64,
    },
    Commit {
        receipt: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Reply {
    Claimed {
        zone: String,
        actor: String,
        handle: String,
    },
    Renewed {},
    Released {},
    Peers {
        peers: Vec<String>,
    },
    Idle {
        positions: Vec<(String, u64)>,
    },
    Hint {
        changed: bool,
    },
    Frame {
        receipt: String,
        offset: u64,
        body: String,
    },
    Committed {
        receipt: String,
    },
    Empty {
        position: u64,
    },
    // Only the authenticated seat's proof table is full. A lock conflict
    // or a wait that would outlast the lease is still a transient Busy.
    PendingLimit {},
}

impl From<KernelError> for ReceiveError {
    fn from(error: KernelError) -> Self {
        match error {
            KernelError::PermissionDenied(_) | KernelError::InvalidPath(_) => ReceiveError::Refused,
            _ => ReceiveError::Unknown,
        }
    }
}

struct Proof {
    token: String,
    receipt: StreamReceipt,
}

struct Seat {
    zone: String,
    lease: StreamLease,
    window: LeaseWindow,
    pending: HashMap<String, Proof>,
    // One retry per recently committed contact. A commit for a different
    // peer must not immediately invalidate a reply still in flight.
    committed: VecDeque<(String, Proof)>,
}

fn token() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn has_room<T>(pending: &HashMap<String, T>, peer: &str) -> bool {
    pending.len() < MAX_PENDING || pending.contains_key(peer)
}

fn require_live(window: &mut LeaseWindow) -> Result<Duration, ReceiveError> {
    let remaining = window.remaining();
    if remaining.is_zero() {
        return Err(ReceiveError::Lost);
    }
    Ok(remaining)
}

fn check_wait(remaining: Duration, timeout_ms: u64) -> Result<(), ReceiveError> {
    if timeout_ms > MAX_WAIT_MS {
        return Err(ReceiveError::Refused);
    }
    if Duration::from_millis(timeout_ms) >= remaining {
        return Err(ReceiveError::Busy);
    }
    Ok(())
}

fn renew_window(
    window: &mut LeaseWindow,
    renew: impl FnOnce() -> Result<(), ReceiveError>,
) -> Result<(), ReceiveError> {
    require_live(window)?;
    // A late or ambiguous renewal cannot extend the local cache.
    window.invalidate();
    let mut next = LeaseWindow::start(TTL);
    renew()?;
    require_live(&mut next)?;
    *window = next;
    Ok(())
}

impl Seat {
    fn receiver<'a>(
        &self,
        kernel: &'a Kernel,
        ctx: &'a OperationContext,
    ) -> Result<Receiver<'a>, ReceiveError> {
        if self.zone != ctx.zone_id {
            return Err(ReceiveError::Refused);
        }
        Ok(Receiver::resume(kernel, ctx, &self.lease)?)
    }

    fn apply(
        &mut self,
        kernel: &Kernel,
        ctx: &OperationContext,
        action: Action,
    ) -> Result<Reply, ReceiveError> {
        let receiver = self.receiver(kernel, ctx)?;
        match action {
            Action::Wait { .. } => Err(ReceiveError::Refused),
            Action::Release {} => {
                require_live(&mut self.window)?;
                self.window.invalidate();
                if !receiver.release()? {
                    return Err(ReceiveError::Lost);
                }
                Ok(Reply::Released {})
            }
            Action::Renew {} => {
                renew_window(&mut self.window, || {
                    if !receiver.renew(TTL)? {
                        return Err(ReceiveError::Lost);
                    }
                    Ok(())
                })?;
                Ok(Reply::Renewed {})
            }
            Action::Peers {
                previous,
                timeout_ms,
            } => {
                check_wait(require_live(&mut self.window)?, timeout_ms)?;
                let peers = receiver.peers(&previous, timeout_ms)?;
                require_live(&mut self.window)?;
                Ok(Reply::Peers { peers })
            }
            Action::Idle { peers } => {
                require_live(&mut self.window)?;
                if peers.is_empty() || peers.len() > STREAM_INSPECTION_BATCH {
                    return Err(ReceiveError::Refused);
                }
                let positions = receiver.idle_positions(peers)?;
                require_live(&mut self.window)?;
                Ok(Reply::Idle { positions })
            }
            Action::Read { peer, timeout_ms } => {
                check_wait(require_live(&mut self.window)?, timeout_ms)?;
                if !has_room(&self.pending, &peer) {
                    return Ok(Reply::PendingLimit {});
                }
                let (position, frame) = match receiver.next_with_position(&peer, timeout_ms) {
                    // An index can be visible before its transcript. Only the
                    // absence of this exact transcript is a contact-local gap.
                    Err(KernelError::FileNotFound(path))
                        if path
                            == crate::conversation_transcript_path(&crate::conversation_id(
                                receiver.actor(),
                                &peer,
                            )) =>
                    {
                        return Err(ReceiveError::MissingTranscript)
                    }
                    result => result?,
                };
                let Some(frame) = frame else {
                    require_live(&mut self.window)?;
                    // A successful reread supersedes even a proof whose VFS
                    // commit took effect but whose result was uncertain.
                    self.pending.remove(&peer);
                    return Ok(Reply::Empty { position });
                };
                // A non-peer record must not consume a pending slot or
                // authorize progress. A raw RPC caller gets no commit proof
                // for it either. Preserve the input for offline recovery.
                super::receiver::ordinary_record([receiver.actor(), &peer], frame.data())
                    .map_err(|_| ReceiveError::IncompatibleFrame)?;
                let offset = frame.offset();
                let (data, receipt) = frame.into_parts();
                let body = String::from_utf8(data).map_err(|_| ReceiveError::Refused)?;
                // Rereading rotates the token. A delayed commit for an older
                // delivery must never acknowledge its replacement.
                let id = token();
                require_live(&mut self.window)?;
                self.pending.insert(
                    peer,
                    Proof {
                        token: id.clone(),
                        receipt,
                    },
                );
                Ok(Reply::Frame {
                    receipt: id,
                    offset,
                    body,
                })
            }
            Action::Commit { receipt } => {
                require_live(&mut self.window)?;
                if let Some((_, proof)) = self.committed.iter().find(|(_, p)| p.token == receipt) {
                    // Even a retry must pass live VFS fencing and permission checks.
                    proof.receipt.commit(kernel, ctx)?;
                } else {
                    let Some((peer, proof)) = self.pending.iter().find(|(_, p)| p.token == receipt)
                    else {
                        return Err(ReceiveError::Lost);
                    };
                    proof.receipt.commit(kernel, ctx)?;
                    let (peer, proof) = self
                        .pending
                        .remove_entry(&peer.clone())
                        .ok_or(ReceiveError::Lost)?;
                    self.committed.retain(|(other, _)| other != &peer);
                    if self.committed.len() == MAX_PENDING {
                        self.committed.pop_front();
                    }
                    self.committed.push_back((peer, proof));
                }
                Ok(Reply::Committed { receipt })
            }
        }
    }
}

// Serialize stateful calls as before, but let one passive waiter take a
// short snapshot. A concurrent renewal never gets Busy from that snapshot.
struct Slot {
    seat: Mutex<Seat>,
    dispatch: Mutex<()>,
    waiter: Mutex<()>,
}

fn enter<T>(gate: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, ReceiveError> {
    gate.try_lock().map_err(|e| match e {
        std::sync::TryLockError::WouldBlock => ReceiveError::Busy,
        std::sync::TryLockError::Poisoned(_) => ReceiveError::Unknown,
    })
}

impl Slot {
    fn execute(
        &self,
        kernel: &Kernel,
        ctx: &OperationContext,
        action: Action,
    ) -> Result<Reply, ReceiveError> {
        if let Action::Wait {
            previous,
            idle,
            timeout_ms,
        } = action
        {
            let _wait = enter(&self.waiter)?;
            let receiver = {
                let mut seat = enter(&self.seat)?;
                let receiver = seat.receiver(kernel, ctx)?;
                check_wait(require_live(&mut seat.window)?, timeout_ms)?;
                receiver
            };
            let changed = receiver.wait(&previous, &idle, timeout_ms)?;
            // Release, expiration or handover invalidates even this hint.
            require_live(&mut enter(&self.seat)?.window)?;
            return Ok(Reply::Hint { changed });
        }
        let _call = enter(&self.dispatch)?;
        self.seat
            .lock()
            .map_err(|_| ReceiveError::Unknown)?
            .apply(kernel, ctx, action)
    }
}

struct Service {
    kernel: Weak<Kernel>,
    seats: Mutex<HashMap<String, Arc<Slot>>>,
}

impl Service {
    fn execute(
        &self,
        kernel: &Kernel,
        ctx: &OperationContext,
        request: Request,
    ) -> Result<Reply, ReceiveError> {
        match request {
            Request::Claim { lease_seconds } => {
                if lease_seconds != TTL {
                    return Err(ReceiveError::Refused);
                }
                let mut window = LeaseWindow::start(TTL);
                let Some(receiver) = Receiver::claim(kernel, ctx, TTL)? else {
                    return Err(ReceiveError::Busy);
                };
                let mut seats = self.seats.lock().map_err(|_| ReceiveError::Unknown)?;
                seats.retain(|_, slot| match slot.seat.try_lock() {
                    Ok(mut s) => !s.window.remaining().is_zero(),
                    Err(std::sync::TryLockError::WouldBlock) => true,
                    Err(_) => false,
                });
                if seats.len() >= MAX_SEATS || window.remaining().is_zero() {
                    drop(seats);
                    receiver.release()?;
                    return Err(ReceiveError::Busy);
                }
                let actor = receiver.actor().to_owned();
                let handle = token();
                seats.insert(
                    handle.clone(),
                    Arc::new(Slot {
                        seat: Mutex::new(Seat {
                            zone: ctx.zone_id.clone(),
                            lease: receiver.into_lease(),
                            window,
                            pending: HashMap::new(),
                            committed: VecDeque::new(),
                        }),
                        waiter: Mutex::new(()),
                        dispatch: Mutex::new(()),
                    }),
                );
                Ok(Reply::Claimed {
                    actor,
                    handle,
                    zone: ctx.zone_id.clone(),
                })
            }
            Request::Use { handle, action } => {
                // Neither blocking reads nor Raft operations hold the table lock.
                let seat = self
                    .seats
                    .lock()
                    .map_err(|_| ReceiveError::Unknown)?
                    .get(&handle)
                    .cloned()
                    .ok_or(ReceiveError::Lost)?;
                seat.execute(kernel, ctx, action)
            }
        }
    }
}

impl RustService for Service {
    fn name(&self) -> &str {
        SERVICE
    }
    fn exports(&self) -> Vec<String> {
        vec![METHOD.to_owned()]
    }

    fn dispatch_with_context(
        &self,
        ctx: &OperationContext,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, RustCallError> {
        if method != METHOD {
            return Err(RustCallError::NotFound);
        }
        if super::receiver::authenticated_agent(ctx).is_none() {
            return Err(RustCallError::PermissionDenied(
                "authenticated local agent required".into(),
            ));
        }
        let request = serde_json::from_slice(payload)
            .map_err(|_| RustCallError::InvalidArgument("invalid receive operation".into()))?;
        let kernel = self
            .kernel
            .upgrade()
            .ok_or_else(|| RustCallError::Internal("receiver offline".into()))?;
        let result = self.execute(&kernel, ctx, request);
        serde_json::to_vec(&result).map_err(|e| RustCallError::Internal(e.to_string()))
    }
}

pub(super) fn install(kernel: &Arc<Kernel>) -> Result<(), String> {
    let service = Arc::new(Service {
        kernel: Arc::downgrade(kernel),
        seats: Mutex::default(),
    });
    kernel.register_rust_service(SERVICE, service.clone(), service.exports())
}

/// Failure of this attempt. A lost proof does not decide a previous attempt.
/// Reconcile with durable host input before processing a redelivery.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveError {
    Busy,
    /// The index exists before its canonical transcript is available.
    MissingTranscript,
    /// This contact's head is outside the ordinary peer protocol.
    /// The service issued no receipt and did not move the position.
    IncompatibleFrame,
    Refused,
    Lost,
    Unknown,
}

/// Local cancellation for a passive hint. Never serialized or attached to
/// a read, mutation, receipt, lease renewal or release.
pub type WaitCancellation = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
type Invoke<'a> =
    dyn Fn(Action, Option<WaitCancellation>) -> Result<Reply, ReceiveError> + Send + Sync + 'a;

/// One local admission point for the receiver and every proof it issued.
/// An outstanding commit can outlive the borrow of the receiver. Serialize
/// that commit with renewal, release and transfer of the original grant.
struct Grant<'a> {
    window: LeaseWindow,
    invoke: Arc<Invoke<'a>>,
}

struct Authority<'a>(Mutex<Option<Grant<'a>>>);

impl<'a> Authority<'a> {
    fn new(grant: Option<Grant<'a>>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(grant)))
    }

    // Moving the grant, including its remaining time, leaves all old proofs
    // without a target. Only an already executing bounded call can delay it.
    fn take(&self) -> Option<Grant<'a>> {
        self.0.lock().ok()?.take()
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut Grant<'a>) -> Result<T, ReceiveError>,
    ) -> Result<T, ReceiveError> {
        let mut current = self.0.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => ReceiveError::Busy,
            std::sync::TryLockError::Poisoned(_) => ReceiveError::Lost,
        })?;
        f(current.as_mut().ok_or(ReceiveError::Lost)?)
    }

    fn read(
        &self,
        timeout_ms: u64,
        action: impl FnOnce() -> Action,
    ) -> Result<Reply, ReceiveError> {
        self.with(|grant| {
            check_wait(require_live(&mut grant.window)?, timeout_ms)?;
            let reply = (grant.invoke)(action(), None)?;
            require_live(&mut grant.window)?;
            Ok(reply)
        })
    }
}

/// Host-side adapter. Keep one connection to the issuing runtime. On failure
/// never fall back to legacy cursor files or an unconditional commit.
pub struct RemoteReceiver<'a> {
    zone: String,
    actor: String,
    authority: Arc<Authority<'a>>,
}

impl RemoteReceiver<'static> {
    /// Reuse the daemon's authenticated receiver service from its own host.
    /// The caller supplies the planted agent context, never a target actor.
    /// Missing service registration cannot fall back to a private receiver.
    pub fn claim_embedded(
        kernel: Arc<Kernel>,
        ctx: OperationContext,
    ) -> Result<Self, ReceiveError> {
        super::receiver::authenticated_agent(&ctx).ok_or(ReceiveError::Refused)?;
        Self::claim_with(move |_, payload| {
            kernel
                .dispatch_rust_call_ctx(&ctx, SERVICE, METHOD, payload)
                .ok_or(RustCallError::NotFound)?
        })
    }
}

impl<'a> RemoteReceiver<'a> {
    pub const LEASE_SECONDS: u32 = TTL;
    pub const MAX_WAIT_MS: u64 = MAX_WAIT_MS;

    pub fn claim(rpc: &'a RpcTransport) -> Result<Self, ReceiveError> {
        Self::claim_with(
            move |method, payload| match rpc.call_once(method, payload) {
                Ok((data, false)) => Ok(data),
                _ => Err(()),
            },
        )
    }

    /// Reuse an authenticated host connection. The callback must issue one
    /// bounded Call on the same runtime and principal, without transport
    /// retries. Pass through only successful payloads. A transport or service
    /// error is ambiguous, including when the server may have accepted a claim.
    /// Method selection, request encoding and receipts stay inside A2A.
    pub fn claim_with<E>(
        call_once: impl Fn(&str, &[u8]) -> Result<Vec<u8>, E> + Send + Sync + 'a,
    ) -> Result<Self, ReceiveError> {
        Self::claim_with_cancellation(move |method, payload, _| call_once(method, payload))
    }

    /// As in [`Self::claim_with`], with transport-side cancellation for
    /// [`RemoteWait::wait_until`]. Cancel only the local hint request.
    pub fn claim_with_cancellation<E, F>(call_once: F) -> Result<Self, ReceiveError>
    where
        F: Fn(&str, &[u8], Option<WaitCancellation>) -> Result<Vec<u8>, E> + Send + Sync + 'a,
    {
        let method = format!("{SERVICE}.{METHOD}");
        let call = move |request: Request, cancel| -> Result<Reply, ReceiveError> {
            let bytes = serde_json::to_vec(&request).map_err(|_| ReceiveError::Refused)?;
            let data = call_once(&method, &bytes, cancel).map_err(|_| ReceiveError::Unknown)?;
            serde_json::from_slice(&data).map_err(|_| ReceiveError::Unknown)?
        };
        let mut window = LeaseWindow::start(TTL);
        let Reply::Claimed {
            zone,
            actor,
            handle,
        } = call(CLAIM, None)?
        else {
            return Err(ReceiveError::Unknown);
        };
        if zone.is_empty()
            || !crate::addresses::valid_agent_segment(&actor)
            || uuid::Uuid::parse_str(&handle).is_err()
        {
            return Err(ReceiveError::Unknown);
        }
        require_live(&mut window)?;
        Ok(Self {
            actor,
            zone,
            authority: Authority::new(Some(Grant {
                window,
                invoke: Arc::new(move |action, cancel| {
                    let request = Request::Use {
                        handle: handle.clone(),
                        action,
                    };
                    call(request, cancel)
                }),
            })),
        })
    }

    /// Choose the ordinary peer policy immediately after checking the claim
    /// binding. A dispatcher and a raw reader cannot share one seat. Any
    /// retained raw frames lose commit authority, even before the next read.
    pub fn into_inbox(mut self) -> RemoteInbox<'a> {
        self.authority = Authority::new(self.authority.take());
        RemoteInbox {
            seat: self,
            pending: HashMap::new(),
            wait_permit: Some(Arc::new(())),
        }
    }

    /// Actor derived from the authenticated grant, never from a request field.
    /// Compare with the destination binding before reading or offering input.
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// The authenticated caller's zone on the issuing runtime.
    pub fn zone(&self) -> &str {
        &self.zone
    }

    pub fn renew(&mut self) -> Result<(), ReceiveError> {
        self.authority.with(|Grant { window, invoke }| {
            renew_window(window, || match invoke(Action::Renew {}, None)? {
                Reply::Renewed {} => Ok(()),
                _ => Err(ReceiveError::Unknown),
            })
        })
    }

    pub fn release(self) -> Result<(), ReceiveError> {
        // A retired grant can still relinquish its original server handle.
        let grant = self.authority.take().ok_or(ReceiveError::Lost)?;
        match (grant.invoke)(Action::Release {}, None)? {
            Reply::Released {} => Ok(()),
            _ => Err(ReceiveError::Unknown),
        }
    }

    pub fn peers(&self, previous: &[String], timeout_ms: u64) -> Result<Vec<String>, ReceiveError> {
        match self.authority.read(timeout_ms, || Action::Peers {
            previous: previous.to_vec(),
            timeout_ms,
        })? {
            Reply::Peers { peers } => Ok(peers),
            _ => Err(ReceiveError::Unknown),
        }
    }

    /// A new read of the same peer replaces its prior uncommitted receipt.
    /// Keep the original frame for retries when only a commit reply was lost.
    pub fn next(
        &self,
        peer: &str,
        timeout_ms: u64,
    ) -> Result<Option<RemoteFrame<'a>>, ReceiveError> {
        self.next_with_position(peer, timeout_ms)
            .map(|(_, frame)| frame)
    }

    /// Also expose the observed position of an empty conversation. The host
    /// can distinguish a retired frame from an unknown one without a second
    /// call or an application-side cursor. The same replacement rule applies.
    pub fn next_with_position(
        &self,
        peer: &str,
        timeout_ms: u64,
    ) -> Result<(u64, Option<RemoteFrame<'a>>), ReceiveError> {
        // Raw readers can still hold the full set of outstanding proofs.
        self.read_head(peer, timeout_ms, ReceiveError::Busy)
    }

    fn read_head(
        &self,
        peer: &str,
        timeout_ms: u64,
        on_limit: ReceiveError,
    ) -> Result<(u64, Option<RemoteFrame<'a>>), ReceiveError> {
        match self.authority.read(timeout_ms, || Action::Read {
            peer: peer.to_owned(),
            timeout_ms,
        })? {
            Reply::Frame {
                receipt,
                offset,
                body,
            } if offset < u64::MAX && uuid::Uuid::parse_str(&receipt).is_ok() => Ok((
                offset,
                Some(RemoteFrame {
                    authority: Arc::downgrade(&self.authority),
                    receipt,
                    // receive_v1 grants one complete record. Decode its
                    // interval once, after checking the wire offset above.
                    interval: offset..offset + 1,
                    body,
                }),
            )),
            Reply::Empty { position } => Ok((position, None)),
            Reply::PendingLimit {} => Err(on_limit),
            _ => Err(ReceiveError::Unknown),
        }
    }
}

/// Complete transcript bytes. The adapter still has to validate the envelope,
/// direction and kind before deciding whether this is a peer input.
pub struct RemoteFrame<'a> {
    // A host can keep a frame alongside its issuing seat without a
    // self-reference. Keeping evidence never keeps the seat alive.
    authority: Weak<Authority<'a>>,
    receipt: String,
    interval: Range<u64>,
    body: String,
}

impl RemoteFrame<'_> {
    pub fn data(&self) -> &[u8] {
        self.body.as_bytes()
    }
    pub fn offset(&self) -> u64 {
        self.interval.start
    }

    /// Only call after durable, complete input acceptance at the destination.
    pub fn commit(&self) -> Result<(), ReceiveError> {
        let authority = self.authority.upgrade().ok_or(ReceiveError::Lost)?;
        authority.with(|grant| {
            require_live(&mut grant.window)?;
            let action = Action::Commit {
                receipt: self.receipt.clone(),
            };
            match (grant.invoke)(action, None)? {
                Reply::Committed { receipt } if receipt == self.receipt => Ok(()),
                _ => Err(ReceiveError::Unknown),
            }
        })
    }
}

/// An ordinary-peer dispatcher. Own the receiver so no other reader can
/// rotate a proof between a hint, a windowed presentation and host acceptance.
/// A dispatcher retains no cursor files and never infers consumption from a read.
pub struct RemoteInbox<'a> {
    seat: RemoteReceiver<'a>,
    pending: HashMap<String, Head<'a>>,
    // Only the dispatcher holds a strong permit. An ambiguous renewal
    // retires it even when the transport must remain usable for release.
    wait_permit: Option<Arc<()>>,
}

/// A single advisory wait. Carries no data or receipt and cannot keep the
/// dispatcher alive. Run immediately after dropping the host's owner lock.
pub struct RemoteWait<'a> {
    permit: Weak<()>,
    invoke: Arc<Invoke<'a>>,
    action: Action,
}

impl RemoteWait<'_> {
    /// True means rescan now. Also reconcile after timeout or a failed wait.
    pub fn wait(self) -> Result<bool, ReceiveError> {
        self.dispatch(None)
    }

    /// The cancellation-aware transport may drop this advisory RPC when
    /// the host stops. The server-side watch still has its finite deadline.
    pub fn wait_until(
        self,
        cancel: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<bool, ReceiveError> {
        self.dispatch(Some(Box::pin(cancel)))
    }

    fn dispatch(self, cancel: Option<WaitCancellation>) -> Result<bool, ReceiveError> {
        // Never upgrade this weak permit. One parked call cannot keep
        // another prepared wait alive after the dispatcher retires.
        if self.permit.strong_count() == 0 {
            return Err(ReceiveError::Lost);
        }
        let result = (self.invoke)(self.action, cancel);
        if self.permit.strong_count() == 0 {
            return Err(ReceiveError::Lost);
        }
        match result? {
            Reply::Hint { changed } => Ok(changed),
            _ => Err(ReceiveError::Unknown),
        }
    }
}

struct Head<'a> {
    proof: RemoteFrame<'a>,
    receipt: PeerReceipt,
    // Set only for the receiver's own output, or after an explicit commit.
    // A lost reply must be reconciled before this contact is presented again.
    committing: bool,
}

/// Local identity of one pending read. Clones keep neither a receiver nor
/// its payload alive. Reopening the very same durable frame issues a new
/// receipt, even if the previous receiver has already been dropped.
#[derive(Clone, Debug)]
pub struct PeerReceipt(Arc<()>);

impl PartialEq for PeerReceipt {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for PeerReceipt {}

/// The original bytes and the checked delivery derived from the same proof.
/// The host may move the record into its journal without retaining the bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct PeerOffer<'a> {
    pub bytes: &'a [u8],
    pub record: PeerRecord,
    pub receipt: PeerReceipt,
}

impl<'a> RemoteInbox<'a> {
    /// Observe new contacts and every selected empty conversation together.
    /// A passive watch holds no frame proofs and spends no pending slots.
    pub fn prepare_wait(
        &self,
        previous: Vec<String>,
        idle: Vec<String>,
        timeout_ms: u64,
    ) -> Result<RemoteWait<'a>, ReceiveError> {
        let permit = self.wait_permit.as_ref().ok_or(ReceiveError::Lost)?;
        self.seat.authority.with(|grant| {
            check_wait(require_live(&mut grant.window)?, timeout_ms)?;
            Ok(RemoteWait {
                permit: Arc::downgrade(permit),
                invoke: Arc::clone(&grant.invoke),
                action: Action::Wait {
                    previous,
                    idle,
                    timeout_ms,
                },
            })
        })
    }

    fn live(&self) -> Result<Duration, ReceiveError> {
        self.seat
            .authority
            .with(|grant| require_live(&mut grant.window))
    }

    /// Renew even when the host has pending input. A failed renewal retires
    /// the dispatcher locally even if the server's outcome is unknown.
    pub fn renew(&mut self) -> Result<(), ReceiveError> {
        let result = self.seat.renew();
        if result.is_err() {
            self.wait_permit = None;
        }
        result
    }

    pub fn release(mut self) -> Result<(), ReceiveError> {
        self.wait_permit = None;
        self.seat.release()
    }

    fn observed<T>(&mut self, result: Result<T, ReceiveError>) -> Result<T, ReceiveError> {
        if matches!(result, Err(ReceiveError::Lost | ReceiveError::Refused)) {
            // Even previously cached inputs must no longer be presented.
            self.wait_permit = None;
            self.seat.authority.with(|grant| {
                grant.window.invalidate();
                Ok(())
            })?;
        }
        result
    }

    pub fn peers(
        &mut self,
        previous: &[String],
        timeout_ms: u64,
    ) -> Result<Vec<String>, ReceiveError> {
        // A locally invalid wait says nothing about the server's authority.
        check_wait(self.live()?, timeout_ms)?;
        let result = self.seat.peers(previous, timeout_ms);
        self.observed(result)
    }

    /// Release the dispatcher between batches so a large directory cannot
    /// hold up renewal or reconciliation of previously issued proofs.
    pub const INSPECTION_BATCH: usize = STREAM_INSPECTION_BATCH;

    /// Skip only provably empty heads in this scan. A pending head may be
    /// reconciling a lost commit reply, even when its stream now looks empty.
    /// An older runtime or a missing transcript yields no optimization. Every
    /// omitted name still requires the ordinary authenticated head operation.
    pub fn idle_positions(&mut self, peers: &[&str]) -> Result<HashMap<String, u64>, ReceiveError> {
        self.live()?;
        if peers.len() > Self::INSPECTION_BATCH {
            return Err(ReceiveError::Refused);
        }
        let selected: Vec<_> = peers
            .iter()
            .copied()
            .filter(|peer| !self.pending.contains_key(*peer))
            .collect();
        if selected.len() < 2 {
            return Ok(HashMap::new());
        }
        let result = self.seat.authority.read(0, || Action::Idle {
            peers: selected.iter().map(|s| (*s).to_owned()).collect(),
        });
        let positions = match self.observed(result) {
            Ok(Reply::Idle { positions }) => positions,
            Err(ReceiveError::Unknown) => {
                self.live()?;
                return Ok(HashMap::new());
            }
            Err(error) => return Err(error),
            Ok(_) => return Err(ReceiveError::Unknown),
        };
        let mut requested: std::collections::HashSet<_> = selected.into_iter().collect();
        let mut empty = HashMap::new();
        for (peer, position) in positions {
            if !requested.remove(peer.as_str()) {
                return Err(ReceiveError::Unknown);
            }
            empty.insert(peer, position);
        }
        Ok(empty)
    }

    /// True when this contact can be inspected without displacing another
    /// unconfirmed input. A full dispatcher can still serve all prior offers.
    pub fn has_capacity_for(&self, peer: &str) -> bool {
        has_room(&self.pending, peer)
    }

    fn finish(&mut self, peer: &str) -> Result<(), ReceiveError> {
        self.live()?;
        let head = self.pending.get_mut(peer).ok_or(ReceiveError::Lost)?;
        head.committing = true;
        let result = head.proof.commit();
        self.observed(result)?;
        self.pending.remove(peer);
        Ok(())
    }

    /// Confirm the complete interval and receipt returned by the same head.
    /// An empty observation has no receipt and cannot authorize progress.
    /// Only the original opaque proof goes to the server.
    pub fn commit(
        &mut self,
        peer: &str,
        interval: Range<u64>,
        receipt: Option<&PeerReceipt>,
    ) -> Result<bool, ReceiveError> {
        self.live()?;
        let Some(head) = self.pending.get(peer) else {
            return Ok(false);
        };
        if head.proof.interval != interval || receipt != Some(&head.receipt) {
            return Ok(false);
        }
        self.finish(peer)?;
        Ok(true)
    }

    /// Present at most one complete inbound record and its half-open interval.
    /// With no input the empty interval marks the observed position. Consume
    /// one outbound frame per step to yield to renewals and other peers.
    pub fn head(
        &mut self,
        peer: &str,
        timeout_ms: u64,
    ) -> Result<(Range<u64>, Option<PeerOffer<'_>>), ReceiveError> {
        check_wait(self.live()?, timeout_ms)?;
        if self.pending.get(peer).is_some_and(|head| head.committing) {
            self.finish(peer)?;
            check_wait(self.live()?, timeout_ms)?;
        }
        if !self.has_capacity_for(peer) {
            return Err(ReceiveError::Busy);
        }
        let envelope = if let Some(head) = self.pending.get(peer) {
            // This immutable proof already passed the pair and direction
            // checks. Keep only one copy of its possibly large payload.
            PeerEnvelope::from_bytes(head.proof.data()).ok_or(ReceiveError::IncompatibleFrame)?
        } else {
            // We have room. If the server does not, at least one proof was
            // stranded by a lost read reply or a previous raw reader. Waiting
            // cannot restore it. Retire this grant and rescan on a fresh one.
            let result = self.seat.read_head(peer, timeout_ms, ReceiveError::Lost);
            let (position, proof) = self.observed(result)?;
            self.live()?;
            let Some(proof) = proof else {
                return Ok((position..position, None));
            };
            let (writer, envelope) =
                super::receiver::ordinary_record([self.seat.actor(), peer], proof.data())
                    .map_err(|_| ReceiveError::IncompatibleFrame)?;
            let end = proof.interval.end;
            self.pending.insert(
                peer.to_owned(),
                Head {
                    proof,
                    receipt: PeerReceipt(Arc::new(())),
                    committing: writer == 0,
                },
            );
            if writer == 0 {
                self.finish(peer)?;
                return Ok((end..end, None));
            }
            envelope
        };
        let cid = crate::conversation_id(self.seat.actor(), peer);
        let path = crate::conversation_transcript_path(&cid);
        let head = self.pending.get(peer).ok_or(ReceiveError::Lost)?;
        let record = PeerRecord::stream(envelope, &path, head.proof.interval.end, 0);
        self.live()?;
        let offer = PeerOffer {
            bytes: head.proof.data(),
            record,
            receipt: head.receipt.clone(),
        };
        Ok((head.proof.interval.clone(), Some(offer)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(name: &str) -> OperationContext {
        let mut ctx = OperationContext::new("owner", "root", false, Some(name), false);
        ctx.subject_type = "agent".into();
        ctx.subject_id = Some(name.into());
        ctx
    }

    fn execute(
        kernel: &Kernel,
        ctx: &OperationContext,
        request: Request,
    ) -> Result<Reply, ReceiveError> {
        let result = kernel
            .dispatch_rust_call_ctx(ctx, SERVICE, METHOD, &serde_json::to_vec(&request).unwrap())
            .unwrap()
            .unwrap();
        serde_json::from_slice(&result).unwrap()
    }

    #[test]
    fn wait_must_leave_room_before_the_local_deadline() {
        let remaining = Duration::from_millis(7);
        assert_eq!(check_wait(remaining, 6), Ok(()));
        assert_eq!(check_wait(remaining, 7), Err(ReceiveError::Busy));
        assert_eq!(check_wait(remaining, 8), Err(ReceiveError::Busy));
        assert_eq!(check_wait(remaining, u64::MAX), Err(ReceiveError::Refused));
    }

    #[test]
    fn converting_to_an_inbox_never_revives_an_uncertain_renewal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let mut raw = RemoteReceiver::claim_with(|_, payload| {
            calls.fetch_add(1, Ordering::SeqCst);
            match serde_json::from_slice::<Request>(payload).unwrap() {
                Request::Claim { .. } => {
                    Ok(serde_json::to_vec(&Ok::<_, ReceiveError>(Reply::Claimed {
                        actor: "alice".into(),
                        zone: "root".into(),
                        handle: token(),
                    }))
                    .unwrap())
                }
                Request::Use {
                    action: Action::Renew {},
                    ..
                } => Err(std::io::ErrorKind::TimedOut),
                _ => panic!("retired receiver dispatched a new operation"),
            }
        })
        .unwrap();
        assert_eq!(raw.renew(), Err(ReceiveError::Unknown));
        let mut inbox = raw.into_inbox();
        assert_eq!(inbox.peers(&[], 0), Err(ReceiveError::Lost));
        assert_eq!(inbox.head("bob", 0), Err(ReceiveError::Lost));
        assert_eq!(inbox.renew(), Err(ReceiveError::Lost));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    // A successful operation at the service is insufficient if its reply is
    // lost. Count wire calls so a refusal by the far end cannot mask a leak.
    fn recorded<'a>(
        calls: &'a Mutex<Vec<&'static str>>,
        renew: impl Fn() -> Result<(), std::io::ErrorKind> + Send + Sync + 'a,
    ) -> RemoteReceiver<'a> {
        RemoteReceiver::claim_with(move |_, payload| -> Result<_, std::io::ErrorKind> {
            let mut calls = calls.lock().unwrap();
            let reply = match serde_json::from_slice::<Request>(payload).unwrap() {
                Request::Claim { .. } => {
                    calls.push("claim");
                    Reply::Claimed {
                        actor: "alice".into(),
                        zone: "root".into(),
                        handle: token(),
                    }
                }
                Request::Use { action, .. } => match action {
                    Action::Read { peer, .. } => {
                        calls.push("read");
                        Reply::Frame {
                            offset: 0,
                            receipt: token(),
                            body: serde_json::json!({"from":peer,"to":"alice","body":"one"})
                                .to_string(),
                        }
                    }
                    Action::Renew {} => {
                        calls.push("renew");
                        drop(calls);
                        renew()?;
                        Reply::Renewed {}
                    }
                    Action::Commit { receipt } => {
                        calls.push("commit");
                        Reply::Committed { receipt }
                    }
                    Action::Peers { .. } => {
                        calls.push("peers");
                        Reply::Peers {
                            peers: vec!["bob".into()],
                        }
                    }
                    Action::Idle { .. } => panic!("unexpected idle inspection"),
                    Action::Wait { .. } => panic!("unexpected passive wait"),
                    Action::Release {} => {
                        calls.push("release");
                        Reply::Released {}
                    }
                },
            };
            Ok(serde_json::to_vec(&Ok::<_, ReceiveError>(reply)).unwrap())
        })
        .unwrap()
    }

    #[test]
    fn uncertain_renewal_retires_prepared_waits_before_dispatch() {
        let calls = Mutex::new(Vec::new());
        let mut inbox = recorded(&calls, || Err(std::io::ErrorKind::TimedOut)).into_inbox();
        let wait = inbox.prepare_wait(vec![], vec![], 500).unwrap();
        assert_eq!(inbox.renew(), Err(ReceiveError::Unknown));
        assert_eq!(wait.wait(), Err(ReceiveError::Lost));
        assert!(matches!(
            inbox.prepare_wait(vec![], vec![], 500),
            Err(ReceiveError::Lost)
        ));
        inbox.release().unwrap();
        assert_eq!(*calls.lock().unwrap(), ["claim", "renew", "release"]);
    }

    #[test]
    fn uncertain_renewal_retires_raw_operations_and_outstanding_proofs() {
        let calls = Mutex::new(Vec::new());
        let mut raw = recorded(&calls, || Err(std::io::ErrorKind::TimedOut));
        let frame = raw.next("bob", 0).unwrap().unwrap();
        assert_eq!(raw.renew(), Err(ReceiveError::Unknown));
        assert_eq!(frame.commit(), Err(ReceiveError::Lost));
        assert_eq!(raw.peers(&[], 0), Err(ReceiveError::Lost));
        assert!(matches!(raw.next("bob", 0), Err(ReceiveError::Lost)));
        assert_eq!(raw.renew(), Err(ReceiveError::Lost));
        raw.release().unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            ["claim", "read", "renew", "release"]
        );
    }

    #[test]
    fn inbox_handoff_retires_only_previous_proofs() {
        let calls = Mutex::new(Vec::new());
        let raw = recorded(&calls, || Ok(()));
        let prior = raw.next("bob", 0).unwrap().unwrap();
        // A scheduled commit could have upgraded the weak reference already
        // but not yet entered the critical section when the handoff happens.
        let delayed = prior.authority.upgrade().unwrap();
        let mut inbox = raw.into_inbox();
        assert_eq!(inbox.peers(&[], u64::MAX), Err(ReceiveError::Refused));
        assert_eq!(prior.commit(), Err(ReceiveError::Lost));
        drop(delayed);
        assert!(!inbox.commit("bob", 0..1, None).unwrap());
        let (interval, offer) = inbox.head("bob", 0).unwrap();
        let offer = offer.unwrap();
        assert_eq!((interval, offer.bytes), (0..1, prior.data()));
        let receipt = offer.receipt;
        inbox.renew().unwrap();
        assert!(!inbox.commit("bob", 0..1, None).unwrap());
        assert!(inbox.commit("bob", 0..1, Some(&receipt)).unwrap());
        assert_eq!(prior.commit(), Err(ReceiveError::Lost));
        inbox.release().unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            ["claim", "read", "read", "renew", "commit", "release"]
        );
    }

    #[test]
    fn confirmed_renewal_keeps_the_raw_proof_and_nonblocking_limits() {
        let calls = Mutex::new(Vec::new());
        let mut raw = recorded(&calls, || Ok(()));
        assert_eq!(raw.peers(&[], u64::MAX), Err(ReceiveError::Refused));
        assert!(matches!(
            raw.next("bob", u64::MAX),
            Err(ReceiveError::Refused)
        ));
        let frame = raw.next("bob", 0).unwrap().unwrap();
        raw.renew().unwrap();
        frame.commit().unwrap();
        raw.release().unwrap();
        assert_eq!(frame.commit(), Err(ReceiveError::Lost));
        assert_eq!(
            *calls.lock().unwrap(),
            ["claim", "read", "renew", "commit", "release"]
        );
    }

    #[test]
    fn a_proof_cannot_run_during_a_renewal_that_later_loses_its_reply() {
        use std::sync::mpsc;
        let (entered, start) = mpsc::sync_channel(1);
        let (finish, release) = mpsc::sync_channel(1);
        let release = Mutex::new(release);
        let calls = Mutex::new(Vec::new());
        let mut raw = recorded(&calls, || {
            entered.send(()).unwrap();
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Err(std::io::ErrorKind::TimedOut)
        });
        let frame = raw.next("bob", 0).unwrap().unwrap();
        std::thread::scope(|scope| {
            let renewing = scope.spawn(|| raw.renew());
            start.recv_timeout(Duration::from_secs(5)).unwrap();
            let overlap = frame.commit();
            finish.send(()).unwrap();
            assert_eq!(renewing.join().unwrap(), Err(ReceiveError::Unknown));
            assert_eq!(overlap, Err(ReceiveError::Busy));
        });
        assert_eq!(frame.commit(), Err(ReceiveError::Lost));
        raw.release().unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            ["claim", "read", "renew", "release"]
        );
    }

    #[test]
    fn host_claim_uses_one_call_and_keeps_ambiguous_outcomes_unknown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for reply in [
            Err(std::io::ErrorKind::TimedOut),
            Ok(b"not a reply".to_vec()),
            Ok(br#"{"Ok":{"claimed":{"handle":"bad"}}}"#.to_vec()),
            Ok(br#"{"Ok":{"claimed":{"zone":"root","actor":"alice","handle":"bad"}}}"#.to_vec()),
            Ok(serde_json::to_vec(&Ok::<_, ReceiveError>(Reply::Claimed {
                actor: "../alice".into(),
                zone: "root".into(),
                handle: token(),
            }))
            .unwrap()),
            Ok(serde_json::to_vec(&Ok::<_, ReceiveError>(Reply::Released {})).unwrap()),
        ] {
            let calls = AtomicUsize::new(0);
            let claim = RemoteReceiver::claim_with(|method, payload| {
                assert_eq!(method, "a2a.receive_v1");
                assert_eq!(payload, br#"{"claim":{"lease_seconds":30}}"#);
                calls.fetch_add(1, Ordering::SeqCst);
                reply.clone()
            });
            assert!(matches!(claim, Err(ReceiveError::Unknown)));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn only_an_unaccounted_proof_limit_retires_the_dispatcher() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let raw = RemoteReceiver::claim_with(|_, payload| -> Result<_, ()> {
            let reply = match serde_json::from_slice::<Request>(payload).unwrap() {
                Request::Claim { .. } => Ok(Reply::Claimed {
                    actor: "alice".into(),
                    zone: "root".into(),
                    handle: token(),
                }),
                Request::Use {
                    action: Action::Read { peer, .. },
                    ..
                } => {
                    calls.fetch_add(1, Ordering::SeqCst);
                    match peer.as_str() {
                        "busy" => Err(ReceiveError::Busy),
                        "full" => Ok(Reply::PendingLimit {}),
                        "lost-response" => return Err(()),
                        _ => Ok(Reply::Frame {
                            offset: 0,
                            receipt: token(),
                            body: serde_json::json!({"from":peer,"to":"alice","body":"one"})
                                .to_string(),
                        }),
                    }
                }
                Request::Use {
                    action: Action::Release {},
                    ..
                } => Ok(Reply::Released {}),
                _ => panic!("unexpected call after dispatcher retirement"),
            };
            Ok(serde_json::to_vec(&reply).unwrap())
        })
        .unwrap();
        assert!(matches!(raw.next("full", 0), Err(ReceiveError::Busy)));
        let mut inbox = raw.into_inbox();
        assert_eq!(inbox.head("busy", 0), Err(ReceiveError::Busy));
        assert!(inbox.head("bob", 0).unwrap().1.is_some());
        assert_eq!(inbox.head("lost-response", 0), Err(ReceiveError::Unknown));
        assert!(inbox.head("bob", 0).unwrap().1.is_some());
        assert!(inbox.has_capacity_for("full"));
        assert_eq!(inbox.head("full", 0), Err(ReceiveError::Lost));
        assert_eq!(inbox.head("bob", 0), Err(ReceiveError::Lost));
        assert_eq!(inbox.commit("bob", 0..1, None), Err(ReceiveError::Lost));
        assert_eq!(inbox.renew(), Err(ReceiveError::Lost));
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        inbox.release().unwrap();
    }

    #[test]
    fn locally_full_dispatcher_defers_only_new_contacts() {
        let calls = Mutex::new(Vec::new());
        let mut inbox = recorded(&calls, || Ok(())).into_inbox();
        let (interval, offer) = inbox.head("bob", 0).unwrap();
        let offer = offer.unwrap();
        let bytes = offer.bytes.to_vec();
        let record = offer.record;
        let receipt = offer.receipt;
        for n in 1..MAX_PENDING {
            assert!(inbox.head(&format!("peer{n}"), 0).unwrap().1.is_some());
        }
        assert!(inbox.has_capacity_for("bob"));
        assert!(!inbox.has_capacity_for("carol"));
        assert_eq!(inbox.head("carol", 0), Err(ReceiveError::Busy));
        let (again, offer) = inbox.head("bob", 0).unwrap();
        let offer = offer.unwrap();
        assert_eq!((again, offer.bytes), (0..1, bytes.as_slice()));
        assert_eq!(offer.record, record);
        assert_eq!(offer.receipt, receipt);
        let proof = Some(&receipt);
        assert!(!inbox.commit("bob", 0..0, proof).unwrap());
        assert!(!inbox.commit("bob", 0..2, proof).unwrap());
        assert!(!inbox.commit("peer1", 0..1, proof).unwrap());
        assert!(!inbox.has_capacity_for("carol"));
        assert!(inbox.commit("bob", interval, proof).unwrap());
        assert!(inbox.has_capacity_for("carol"));
        inbox.release().unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.iter().filter(|call| **call == "read").count(),
            MAX_PENDING
        );
        assert_eq!(&calls[MAX_PENDING + 1..], ["commit", "release"]);
    }

    #[test]
    fn only_authenticated_dispatch_can_claim_and_never_for_a_named_target() {
        let no_auth = Arc::new(Kernel::new());
        no_auth
            .bring_up_services(vec![crate::service_decl(false)])
            .unwrap();
        let ctx = actor("alice");
        let claim = br#"{"claim":{"lease_seconds":30}}"#;
        assert!(no_auth
            .dispatch_rust_call_ctx(&ctx, SERVICE, METHOD, claim)
            .is_none());
        let kernel = Arc::new(Kernel::new());
        kernel
            .bring_up_services(vec![crate::service_decl(true)])
            .unwrap();
        assert!(matches!(
            kernel.dispatch_rust_call(SERVICE, METHOD, claim, &ctx),
            Some(Err(RustCallError::NotFound))
        ));
        for payload in [
            r#"{"claim":{}}"#,
            r#"{"claim":{"actor":"alice"}}"#,
            r#"{"claim":{"lease_seconds":30,"actor":"alice"}}"#,
            r#"{"use":{"handle":"x","action":{"commit":{"receipt":"old","next_offset":90}}}}"#,
            r#"{"use":{"handle":"x","action":{"read":{"peer":"bob","timeout_ms":0,"path":"/other"}}}}"#,
        ] {
            assert!(matches!(
                kernel.dispatch_rust_call_ctx(&ctx, SERVICE, METHOD, payload.as_bytes()),
                Some(Err(RustCallError::InvalidArgument(_)))
            ));
        }
        let mut invalid = vec![ctx; 9];
        invalid[0].agent_id = None;
        invalid[1].subject_id = Some("other".into());
        invalid[2].is_system = true;
        invalid[3].trust_domain = Some("external".into());
        invalid[4].subject_type = "user".into();
        invalid[5].subject_id = None;
        invalid[6].user_id.clear();
        invalid[7].agent_id = Some("../alice".into());
        invalid[7].subject_id = invalid[7].agent_id.clone();
        invalid[8] = OperationContext::new("owner", "root", false, Some("alice"), false);
        for caller in invalid {
            assert!(matches!(
                Receiver::claim(&kernel, &caller, TTL),
                Err(KernelError::PermissionDenied(_))
            ));
            assert!(matches!(
                kernel.dispatch_rust_call_ctx(&caller, SERVICE, METHOD, claim),
                Some(Err(RustCallError::PermissionDenied(_)))
            ));
        }
    }

    #[test]
    fn embedded_and_transport_claims_share_the_installed_seat() {
        let kernel = Arc::new(Kernel::new());
        kernel.vfs_router_arc().add_mount("/", "root", None, false);
        let ctx = actor("alice");
        let embedded = || RemoteReceiver::claim_embedded(kernel.clone(), ctx.clone());
        assert!(matches!(embedded(), Err(ReceiveError::Unknown)));
        kernel
            .bring_up_services(vec![crate::service_decl(true)])
            .unwrap();
        let mut wrong = ctx.clone();
        wrong.subject_id = Some("bob".into());
        assert!(matches!(
            RemoteReceiver::claim_embedded(kernel.clone(), wrong),
            Err(ReceiveError::Refused)
        ));
        let transport = || {
            RemoteReceiver::claim_with(|_, data| {
                kernel
                    .dispatch_rust_call_ctx(&ctx, SERVICE, METHOD, data)
                    .unwrap()
            })
        };
        let first = embedded().unwrap();
        assert_eq!((first.actor(), first.zone()), ("alice", "root"));
        assert!(matches!(transport(), Err(ReceiveError::Busy)));
        first.release().unwrap();
        let second = transport().unwrap();
        assert!(matches!(embedded(), Err(ReceiveError::Busy)));
        second.release().unwrap();
        embedded().unwrap().release().unwrap();
    }

    #[test]
    fn incompatible_claims_leave_the_real_receiver_available() {
        let kernel = Arc::new(Kernel::new());
        kernel.vfs_router_arc().add_mount("/", "root", None, false);
        kernel
            .bring_up_services(vec![crate::service_decl(true)])
            .unwrap();
        let ctx = actor("alice");
        let locks = kernel.lock_manager_arc();
        let path = "/agents/alice/receiver.lock";
        // A prior client expects 60 seconds and sends an empty claim.
        let dispatch = |data: &[u8]| {
            kernel
                .dispatch_rust_call_ctx(&ctx, SERVICE, METHOD, data)
                .unwrap()
        };
        assert!(matches!(
            dispatch(br#"{"claim":{}}"#),
            Err(RustCallError::InvalidArgument(_))
        ));
        for lease_seconds in [0, 29, 31, 60, u32::MAX] {
            let wrong = Request::Claim { lease_seconds };
            assert!(matches!(
                execute(&kernel, &ctx, wrong),
                Err(ReceiveError::Refused)
            ));
        }
        assert!(locks.get_lock_info(path).is_none());

        let claim = || RemoteReceiver::claim_with(|_, data| dispatch(data));
        let mut receiver = claim().unwrap();
        let lock = locks.get_lock_info(path).unwrap();
        assert_eq!(lock.holders.len(), 1);
        let initial = &lock.holders[0];
        assert_eq!(initial.expires_at_secs - initial.acquired_at_secs, 30);
        receiver.renew().unwrap();
        let renewed = locks.get_lock_info(path).unwrap();
        assert_eq!(renewed.holders[0].lock_id, initial.lock_id);
        assert!(matches!(claim(), Err(ReceiveError::Busy)));
        receiver.release().unwrap();
        assert!(locks.get_lock_info(path).is_none());
    }

    #[test]
    fn leaked_handles_cannot_renew_release_or_commit_as_another_identity() {
        let kernel = Arc::new(Kernel::new());
        kernel.vfs_router_arc().add_mount("/", "root", None, false);
        kernel
            .bring_up_services(vec![crate::service_decl(true)])
            .unwrap();
        let alice = actor("alice");
        let Ok(Reply::Claimed {
            handle,
            actor: claimed,
            zone,
        }) = execute(&kernel, &alice, CLAIM)
        else {
            panic!("claim failed")
        };
        assert_eq!(claimed, "alice");
        assert_eq!(zone, "root");
        let invoke = |ctx: &OperationContext, action| {
            execute(
                &kernel,
                ctx,
                Request::Use {
                    handle: handle.clone(),
                    action,
                },
            )
        };
        let mut other_owner = actor("alice");
        other_owner.user_id = "another".into();
        let mut other_zone = actor("alice");
        other_zone.zone_id = "another".into();
        for caller in [actor("bob"), other_owner, other_zone] {
            for action in [
                Action::Renew {},
                Action::Release {},
                Action::Commit {
                    receipt: "unknown".into(),
                },
                Action::Read {
                    peer: "bob".into(),
                    timeout_ms: 0,
                },
                Action::Peers {
                    previous: vec![],
                    timeout_ms: 0,
                },
                Action::Idle {
                    peers: vec!["bob".into()],
                },
                Action::Wait {
                    previous: vec![],
                    idle: vec![],
                    timeout_ms: 0,
                },
            ] {
                assert!(matches!(
                    invoke(&caller, action),
                    Err(ReceiveError::Refused)
                ));
            }
        }
        assert!(matches!(
            invoke(
                &alice,
                Action::Commit {
                    receipt: "fake".into()
                }
            ),
            Err(ReceiveError::Lost)
        ));
        assert!(matches!(
            invoke(&alice, Action::Renew {}),
            Ok(Reply::Renewed {})
        ));
        assert!(matches!(
            invoke(&alice, Action::Release {}),
            Ok(Reply::Released {})
        ));
        assert!(matches!(
            invoke(&alice, Action::Renew {}),
            Err(ReceiveError::Lost)
        ));
    }
}
