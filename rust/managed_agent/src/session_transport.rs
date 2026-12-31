//! Delivery for hosted ACP, independent of engine state and durable history.
//!
//! The live transport is explicitly negotiated. Its replay buffer is bounded;
//! a lost cursor is reported, never treated as complete history. Both process
//! and thread hosts use this adapter. Only the authenticated service accepts
//! controller traffic; the host capability never crosses the wire.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use a2a::session::{
    validate_payload, SessionEndpoint, SessionPayload, SessionSide, LIVE_SESSION_PROTOCOL,
    MAX_SESSION_FRAME_BYTES,
};
use a2a::session_io::SessionMailbox;
use a2a::session_live::{DeliveryFrame, ReadSessionResponse};
use contracts::{OperationContext, RustCallError};
use kernel::core::agents::registry::AgentDescriptor;
use kernel::kernel::syscall::KernelSyscall;
use parking_lot::{Condvar, Mutex};
use serde_json::value::{to_raw_value, RawValue};

const BUFFER_BYTES: usize = 8 * 1024 * 1024;
const REPLAY_FRAMES: usize = 1024;
const INPUT_FRAMES: usize = 128;
const BATCH_BYTES: usize = 512 * 1024;
const BATCH_FRAMES: usize = 128;
const MAX_SEQUENCE: u64 = 9_007_199_254_740_991;
const RETIRED_CHANNELS: usize = 8;
const RETIRED_TTL: Duration = Duration::from_secs(60);
const CONTROLLER_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub(crate) struct BorrowedControl {
    pub session_id: String,
    admitted: AtomicBool,
    host_ready: AtomicBool,
}

impl BorrowedControl {
    pub fn admit(&self) {
        self.admitted.store(true, Ordering::Release);
    }
    pub fn mark_ready(&self, id: &str) -> Result<(), String> {
        if id != self.session_id || self.host_ready.swap(true, Ordering::AcqRel) {
            return Err("runtime did not confirm the approved conversation exactly once".into());
        }
        Ok(())
    }

    #[inline]
    pub fn ready(&self) -> bool {
        self.admitted.load(Ordering::Acquire) && self.host_ready.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
pub struct SessionTransport {
    endpoint: SessionEndpoint,
    live: Option<Arc<LiveSession>>,
    pub(crate) borrowed: Option<Arc<BorrowedControl>>,
}

impl SessionTransport {
    /// Legacy transports remain explicit, including for injected providers.
    pub fn mailbox(endpoint: SessionEndpoint) -> Result<Self, String> {
        endpoint.validate()?;
        if endpoint.protocol != a2a::session::SESSION_PROTOCOL {
            return Err("mailbox attachment requires acp-mailbox/1".into());
        }
        Ok(Self {
            endpoint,
            live: None,
            borrowed: None,
        })
    }

    pub(crate) fn new(endpoint: SessionEndpoint, desc: &AgentDescriptor) -> Self {
        let live = (endpoint.protocol == LIVE_SESSION_PROTOCOL).then(|| {
            Arc::new(LiveSession {
                pid: desc.pid.clone(),
                owner: desc.owner_id.clone(),
                zone: desc.zone_id.clone(),
                controller: endpoint.controller.clone(),
                channel: endpoint.channel_id.clone(),
                state: Mutex::new(State::default()),
                input_ready: Condvar::new(),
                output_ready: Condvar::new(),
            })
        });
        Self {
            endpoint,
            live,
            borrowed: None,
        }
    }

    pub(crate) fn borrow_runtime(
        endpoint: SessionEndpoint,
        desc: &AgentDescriptor,
        session_id: String,
    ) -> Self {
        let mut transport = Self::new(endpoint, desc);
        transport.borrowed = Some(Arc::new(BorrowedControl {
            session_id,
            admitted: AtomicBool::new(false),
            host_ready: AtomicBool::new(false),
        }));
        transport
            .live()
            .expect("runtime control uses live transport")
            .state
            .lock()
            .expires = Some(Instant::now() + CONTROLLER_IDLE);
        transport
    }

    #[inline]
    pub fn endpoint(&self) -> &SessionEndpoint {
        &self.endpoint
    }

    pub fn open<K: KernelSyscall>(
        &self,
        kernel: Arc<K>,
        ctx: OperationContext,
    ) -> Result<HostSessionIo<K>, String> {
        if ctx.agent_id.as_deref().unwrap_or(&ctx.user_id) != self.endpoint.agent {
            return Err("host transport requires its admitted agent identity".into());
        }
        if let Some(live) = &self.live {
            if ctx.user_id != live.owner || ctx.zone_id != live.zone {
                return Err("host transport requires its admitted owner and zone".into());
            }
            Ok(HostSessionIo::Live(Arc::clone(live)))
        } else {
            SessionMailbox::open(kernel, ctx, self.endpoint.clone(), SessionSide::Agent)
                .map(Box::new)
                .map(HostSessionIo::Mailbox)
        }
    }

    pub(crate) fn live(&self) -> Option<&Arc<LiveSession>> {
        self.live.as_ref()
    }
}

/// Host-side I/O; controller admission always goes through ManagedAgentService.
pub enum HostSessionIo<K: KernelSyscall> {
    Mailbox(Box<SessionMailbox<K>>),
    Live(Arc<LiveSession>),
}

impl<K: KernelSyscall> HostSessionIo<K> {
    pub fn send(&self, payload: SessionPayload) -> Result<(), String> {
        match self {
            Self::Mailbox(mailbox) => mailbox.send(payload),
            Self::Live(live) => live.publish(payload),
        }
    }

    pub fn receive(&self, timeout_ms: u64) -> Result<Option<SessionPayload>, String> {
        match self {
            Self::Mailbox(mailbox) => mailbox.receive(timeout_ms),
            Self::Live(live) => live.receive(Duration::from_millis(timeout_ms)),
        }
    }

    #[inline]
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live(_))
    }
}

// Only validated, locally encoded payloads enter replay. The encoded length
// is also the byte budget, and readers share the allocation after unlocking.
type EncodedPayload = Arc<RawValue>;

#[derive(Debug, Default)]
struct State {
    // Only borrowed transports expire when the controller stops reading.
    expires: Option<Instant>,
    output: VecDeque<DeliveryFrame<EncodedPayload>>,
    output_bytes: usize,
    input: VecDeque<(SessionPayload, usize)>,
    input_bytes: usize,
    sent: u64,
    accepted: u64,
    retired: bool,
    closed: bool,
}

impl State {
    #[inline]
    fn control_expired(&self) -> bool {
        self.expires
            .is_some_and(|end| self.retired || end <= Instant::now())
    }
}

/// A service-owned capability, not a second engine/session state registry.
#[derive(Debug)]
pub struct LiveSession {
    pid: String,
    owner: String,
    zone: String,
    controller: String,
    channel: String,
    state: Mutex<State>,
    input_ready: Condvar,
    output_ready: Condvar,
}

fn encode_payload(payload: &SessionPayload) -> Result<Box<RawValue>, String> {
    validate_payload(payload)?;
    let encoded = to_raw_value(payload).map_err(|error| error.to_string())?;
    if encoded.get().len() > MAX_SESSION_FRAME_BYTES {
        return Err("session payload exceeds the size limit".into());
    }
    Ok(encoded)
}

impl LiveSession {
    pub(crate) fn authorize(&self, ctx: &OperationContext) -> Result<(), RustCallError> {
        // An administrator can stop a host through lifecycle RPCs but cannot
        // impersonate its controller or consume its private ACP traffic.
        if ctx.agent_id.as_deref() != Some(self.controller.as_str())
            || ctx.user_id != self.owner
            || ctx.zone_id != self.zone
        {
            return Err(RustCallError::PermissionDenied(
                "live ACP requires the original controller, owner and zone".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn submit(&self, sequence: u64, payload: SessionPayload) -> Result<(), String> {
        let bytes = encode_payload(&payload)?.get().len();
        let mut state = self.state.lock();
        if state.retired || state.closed || state.control_expired() {
            return Err("live ACP attachment no longer accepts input".into());
        }
        if sequence > MAX_SEQUENCE || sequence != state.accepted + 1 {
            return Err(format!(
                "input sequence must follow {}; do not resubmit an uncertain prompt",
                state.accepted
            ));
        }
        if state.input.len() >= INPUT_FRAMES || state.input_bytes + bytes > BUFFER_BYTES {
            return Err("live ACP input queue is full; input was not accepted".into());
        }
        state.input.push_back((payload, bytes));
        state.input_bytes += bytes;
        state.accepted = sequence;
        self.input_ready.notify_one();
        Ok(())
    }

    fn receive(&self, timeout: Duration) -> Result<Option<SessionPayload>, String> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock();
        loop {
            if state.retired || state.closed || state.control_expired() {
                return Err("live ACP host attachment is closed".into());
            }
            if let Some((payload, bytes)) = state.input.pop_front() {
                state.input_bytes -= bytes;
                return Ok(Some(payload));
            }
            if self
                .input_ready
                .wait_until(&mut state, deadline)
                .timed_out()
            {
                return Ok(None);
            }
        }
    }

    fn publish(&self, payload: SessionPayload) -> Result<(), String> {
        let closed = matches!(payload, SessionPayload::Closed { .. });
        let payload: EncodedPayload = encode_payload(&payload)?.into();
        let mut state = self.state.lock();
        if state.closed || state.sent >= MAX_SEQUENCE {
            return Err("live ACP output is closed".into());
        }
        // Retirement does not truncate a final response already draining from
        // the original host. Only that host owns this capability.
        state.sent += 1;
        state.closed = closed;
        let sequence = state.sent;
        state.output_bytes += payload.get().len();
        state.output.push_back(DeliveryFrame { sequence, payload });
        while state.output.len() > REPLAY_FRAMES || state.output_bytes > BUFFER_BYTES {
            let removed = state.output.pop_front().expect("nonempty replay");
            state.output_bytes -= removed.payload.get().len();
        }
        self.output_ready.notify_all();
        Ok(())
    }

    pub(crate) fn read(
        &self,
        after: u64,
        timeout_ms: u64,
    ) -> Result<ReadSessionResponse<EncodedPayload>, String> {
        if timeout_ms > 1000 {
            return Err("live ACP read timeout must not exceed 1000 ms".into());
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut state = self.state.lock();
        if after > state.sent {
            return Err("live ACP cursor is ahead of this attachment".into());
        }
        if state.control_expired() {
            return Err("runtime control expired".into());
        }
        if state.expires.is_some() {
            state.expires = Some(Instant::now() + CONTROLLER_IDLE);
        }
        while timeout_ms != 0 && state.sent == after && !state.closed {
            if self
                .output_ready
                .wait_until(&mut state, deadline)
                .timed_out()
            {
                break;
            }
        }
        // A previously authorized reader may have been sleeping during revocation.
        if state.control_expired() {
            return Err("runtime control expired".into());
        }
        let earliest = state
            .output
            .front()
            .map_or(state.sent + 1, |item| item.sequence);
        let resync_required = after + 1 < earliest;
        let mut bytes = 0;
        let frames = if resync_required {
            Vec::new()
        } else {
            // Output is contiguous and only evicted at the front. The cursor
            // checks above bound this offset by the retained queue length.
            let start = (after + 1 - earliest) as usize;
            state
                .output
                .range(start..)
                .take(BATCH_FRAMES)
                .take_while(|item| {
                    // A single legal large frame must still make progress.
                    let first = bytes == 0;
                    bytes += item.payload.get().len();
                    first || bytes <= BATCH_BYTES
                })
                .cloned()
                .collect()
        };
        Ok(ReadSessionResponse {
            frames,
            earliest_sequence: earliest,
            latest_sequence: state.sent,
            accepted_sequence: state.accepted,
            resync_required,
            retired: state.retired,
            closed: state.closed,
        })
    }

    pub(crate) fn retire(&self) {
        let mut state = self.state.lock();
        state.retired = true;
        if state.expires.is_some() {
            state.closed = true;
        }
        state.input.clear();
        state.input_bytes = 0;
        self.input_ready.notify_all();
        self.output_ready.notify_all();
    }
}

/// Only final delivery receipts survive removal from the host registry. At most
/// eight bounded buffers (64 MiB worst case) remain, valid for sixty seconds.
/// Expiration is checked on access; there is no timer or additional worker.
#[derive(Default)]
pub(crate) struct RetiredSessions(Mutex<VecDeque<(Instant, Arc<LiveSession>)>>);

impl RetiredSessions {
    pub(crate) fn retire(&self, transport: &SessionTransport) {
        let Some(live) = transport.live() else { return };
        live.retire();
        let mut sessions = self.0.lock();
        sessions.retain(|(at, _)| at.elapsed() < RETIRED_TTL);
        while sessions.len() >= RETIRED_CHANNELS {
            sessions.pop_front();
        }
        sessions.push_back((Instant::now(), Arc::clone(live)));
    }

    pub(crate) fn get(&self, pid: &str, channel: &str) -> Option<Arc<LiveSession>> {
        let mut sessions = self.0.lock();
        sessions.retain(|(at, _)| at.elapsed() < RETIRED_TTL);
        sessions
            .iter()
            .find(|(_, live)| live.pid == pid && live.channel == channel)
            .map(|(_, live)| Arc::clone(live))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{req, ScriptedSpawn};
    use crate::{ManagedAgentService, RustService};
    use dashmap::try_result::TryResult;
    use kernel::kernel::Kernel;

    fn open_live(
        kernel: &Arc<Kernel>,
        name: &str,
    ) -> (
        Arc<ManagedAgentService<Kernel>>,
        OperationContext,
        Arc<LiveSession>,
    ) {
        let svc =
            ManagedAgentService::install_returning(kernel, Some(Arc::new(ScriptedSpawn))).unwrap();
        let mut request = req(name);
        request.session_protocol = Some(LIVE_SESSION_PROTOCOL.into());
        let started = svc.start_session_for(request, Some("operator")).unwrap();
        let channel = started.session_endpoint.unwrap().channel_id;
        let ctx = OperationContext::new("ethan", "root", false, Some("operator"), false);
        let live = svc
            .live_session(&started.session_id, &channel, &ctx, false)
            .unwrap();
        (svc, ctx, live)
    }

    #[test]
    fn borrowed_control_expires_on_both_paths_and_revocation_wakes_parked_readers() {
        let kernel = Arc::new(Kernel::new());
        let (_svc, _, live) = open_live(&kernel, "borrowed-expiry");
        let payload = SessionPayload::Rpc {
            message: serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        };
        live.state.lock().expires = Some(Instant::now());
        assert!(live.read(0, 0).is_err());
        assert!(live.submit(1, payload.clone()).is_err());
        assert!(live.receive(Duration::ZERO).is_err());

        let first = Instant::now() + Duration::from_secs(10);
        live.state.lock().expires = Some(first);
        let reader = Arc::clone(&live);
        let parked = std::thread::spawn(move || reader.read(0, 1000));
        let deadline = Instant::now() + Duration::from_secs(1);
        while live.state.lock().expires == Some(first) {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        live.retire();
        assert!(parked.join().unwrap().is_err());
        assert!(live.submit(1, payload).is_err());
    }

    #[test]
    fn encoded_replay_preserves_json_and_large_frame_progress() {
        let kernel = Arc::new(Kernel::new());
        let (_svc, _, live) = open_live(&kernel, "replay-bytes");
        let read = |after| -> ReadSessionResponse {
            let response = live.read(after, 0).unwrap();
            serde_json::from_slice(&serde_json::to_vec(&response).unwrap()).unwrap()
        };
        let rpc = |text: &str| SessionPayload::Rpc {
            message: serde_json::json!({"jsonrpc":"2.0", "id":0, "result":{"text":text}}),
        };
        assert!(read(0).frames.is_empty());
        assert!(live.read(1, 0).is_err());
        assert!(live
            .publish(rpc(&"x".repeat(MAX_SESSION_FRAME_BYTES)))
            .is_err());
        let text = rpc("中文 🦀 \"quoted\"\n");
        let large = rpc(&"x".repeat(BATCH_BYTES));
        for payload in [&text, &large, &text] {
            live.publish(payload.clone()).unwrap();
        }
        for after in [0, 1, 2, 0] {
            let response = read(after);
            assert_eq!(response.frames.len(), 1);
            assert_eq!(response.frames[0].sequence, after + 1);
            let expected = if after == 1 { &large } else { &text };
            assert_eq!(&response.frames[0].payload, expected);
        }
        assert!(read(3).frames.is_empty());
    }

    #[test]
    fn final_delivery_remains_addressable_during_host_retirement() {
        let kernel = Arc::new(Kernel::new());
        let (svc, ctx, live) = open_live(&kernel, "receipt-handoff");
        let pid = live.pid.clone();
        let channel = &live.channel;
        live.publish(SessionPayload::Closed {
            reason: "finished".into(),
        })
        .unwrap();

        // Hold publication where another final reader or simultaneous retirement
        // can contend. Observing the live retired flag pins this exact interval.
        let publication = svc.retired_sessions.0.lock();
        let visible = std::thread::scope(|scope| {
            let worker = scope.spawn(|| kernel.agent_registry().kill(&pid, 0));
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut retired = live.state.lock();
            while !retired.retired {
                if live
                    .output_ready
                    .wait_until(&mut retired, deadline)
                    .timed_out()
                {
                    break;
                }
            }
            let retiring = retired.retired;
            drop(retired);
            let missing = matches!(svc.spawn_handles.try_get(&pid), TryResult::Absent);
            drop(publication);
            worker.join().unwrap().unwrap();
            assert!(
                retiring,
                "the registered termination observer must reach receipt publication"
            );
            !missing
        });
        assert!(
            visible,
            "attachment absent from the active registry before retired publication"
        );
        let request = serde_json::json!({"session_id":pid,"channel_id":channel,"after_sequence":0,"timeout_ms":0});
        let response = svc
            .dispatch("session_read_v1", request.to_string().as_bytes(), &ctx)
            .unwrap();
        let delivery: ReadSessionResponse = serde_json::from_slice(&response).unwrap();
        assert!(delivery.retired && delivery.closed);
        assert!(matches!(
            delivery.frames.as_slice(),
            [DeliveryFrame {
                payload: SessionPayload::Closed { .. },
                ..
            }]
        ));
    }
}
