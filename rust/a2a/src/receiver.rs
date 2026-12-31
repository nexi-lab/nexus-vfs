//! A receiving instance holds a single lease even before its first contact.
//! A conversation index discovers a peer. It cannot choose the receiver,
//! redirect the log, or supply authority to acknowledge a frame.

use crate::addresses::{
    conversation_id, conversation_index, conversation_transcript_path, receiver_resource,
    valid_agent_segment,
};
use kernel::kernel::stream_delivery::{ConsumerFrame, StreamLease};
use kernel::kernel::{Kernel, KernelError, OperationContext};

use serde::Deserialize;

pub mod migration;

#[derive(Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum DeliveryMode {
    #[default]
    Steer,
    Queue,
}

/// A projection only. Keep the original wire bytes, including
/// delivery intent, timestamps and optional fields, without reserialization.
#[derive(Deserialize)]
struct PeerEnvelope {
    #[serde(flatten)]
    message: crate::MailboxEnvelope,
    #[serde(default)]
    kind: String,
    send_id: Option<String>,
    #[serde(rename = "delivery", default)]
    _delivery: DeliveryMode,
    #[serde(rename = "timestamp", default)]
    _timestamp: u64,
    #[serde(rename = "summary")]
    _summary: Option<String>,
    #[serde(rename = "color")]
    _color: Option<String>,
    #[serde(rename = "request_id")]
    _request_id: Option<String>,
}

/// Ordinary traffic between two distinct agents. Check the authenticated
/// identity and the conversation binding separately. Only the empty legacy
/// kind and the explicit ordinary kind belong to this data plane.
pub fn is_peer_message(from: &str, to: &str, kind: &str, body: &str) -> bool {
    from != to
        && valid_agent_segment(from)
        && valid_agent_segment(to)
        && matches!(kind, "" | "message")
        && !body.is_empty()
}

/// Admission, import and delivery share one definition of an ordinary frame.
fn ordinary_envelope(bytes: &[u8]) -> Result<PeerEnvelope, &'static str> {
    let env: PeerEnvelope =
        serde_json::from_slice(bytes).map_err(|_| "expected one complete envelope per frame")?;
    if !is_peer_message(
        &env.message.from,
        &env.message.to,
        &env.kind,
        &env.message.body,
    ) {
        return Err("expected an ordinary peer message");
    }
    Ok(env)
}

/// Check the final stamped frame before it can take a position. Never
/// infer a sender from a JSON field. An ID-less frame uses its WAL offset
/// as its delivery identity, including on import of older conversations.
pub(super) fn check_append(
    append: &kernel::core::dispatch::WalAppend<'_>,
) -> Result<(), &'static str> {
    if append.retention != crate::DURABLE_TRANSCRIPT_RETENTION as u64 {
        return Ok(());
    }
    let Some(cid) = crate::addresses::pair_transcript_id(append.path) else {
        return Ok(());
    };
    let key = append
        .request_id
        .ok_or("stream requires an idempotent append")?;
    let env = ordinary_envelope(append.data)?;
    let sender = env.message.from.as_str();
    if append.agent != Some(sender) || conversation_id(sender, &env.message.to) != cid {
        return Err("peer identities do not match this transcript");
    }
    if env
        .send_id
        .is_some_and(|id| !id.is_empty() && id.as_bytes() != key)
    {
        return Err("peer send ID differs from the stream request");
    }
    Ok(())
}

/// An unverified JSONL batch, control record or third-party sender
/// cannot authorize progress on this pair.
pub(super) fn ordinary_record(
    actors: [&str; 2],
    bytes: &[u8],
) -> Result<(usize, Option<String>), &'static str> {
    let env = ordinary_envelope(bytes)?;
    let writer = actors
        .iter()
        .position(|actor| *actor == env.message.from)
        .ok_or("unexpected sender")?;
    if env.message.to != actors[1 - writer] {
        return Err("not an ordinary message for this pair");
    }
    Ok((writer, env.send_id.filter(|id| !id.is_empty())))
}

/// The VFS consumer identity includes both actor and subject. Accept the
/// same authenticated local principal on embedded and remote paths, or they
/// could independently consume the same transcript under different positions.
pub(super) fn authenticated_agent(ctx: &OperationContext) -> Option<&str> {
    ctx.agent_id.as_deref().filter(|actor| {
        valid_agent_segment(actor)
            && !ctx.is_system
            && ctx.trust_domain.is_none()
            && !ctx.user_id.is_empty()
            && ctx.subject_type == "agent"
            && ctx.subject_id == ctx.agent_id
    })
}

/// Embedded service API. Pass only the context of the authenticated session.
/// Several sessions of one actor compete for the same seat. The lease is
/// advisory and expires if the owner stops renewing it.
pub struct Receiver<'a> {
    kernel: &'a Kernel,
    ctx: &'a OperationContext,
    actor: &'a str,
    lease: StreamLease,
}

impl<'a> Receiver<'a> {
    pub fn claim(
        kernel: &'a Kernel,
        ctx: &'a OperationContext,
        ttl_secs: u32,
    ) -> Result<Option<Self>, KernelError> {
        let actor = authenticated_agent(ctx).ok_or_else(|| {
            KernelError::PermissionDenied("receiver requires an authenticated agent".into())
        })?;
        let resource = receiver_resource(actor);
        let lease = kernel.claim_stream_consumer(&resource, ctx, ttl_secs)?;
        Ok(lease.map(|lease| Self {
            kernel,
            ctx,
            actor,
            lease,
        }))
    }

    pub(super) fn actor(&self) -> &str {
        self.actor
    }

    pub(super) fn into_lease(self) -> StreamLease {
        self.lease
    }

    /// No saved credentials. Every call uses the current authenticated context.
    pub(super) fn resume(
        kernel: &'a Kernel,
        ctx: &'a OperationContext,
        lease: &StreamLease,
    ) -> Result<Self, KernelError> {
        let actor = authenticated_agent(ctx)
            .filter(|_| lease.belongs_to(ctx))
            .ok_or_else(|| KernelError::PermissionDenied("different receiver".into()))?;
        Ok(Self {
            kernel,
            ctx,
            actor,
            lease: lease.clone(),
        })
    }

    /// Return the current contact names in directory order. Pass the previous
    /// result to wait for new publications, or a zero timeout to scan now.
    /// A name is a hint, including when a link predates its transcript.
    /// No index content or target supplies the data path for next().
    pub fn peers(&self, previous: &[String], timeout_ms: u64) -> Result<Vec<String>, KernelError> {
        let directory = conversation_index(self.actor);
        match self.observe(&directory, previous, &[], timeout_ms)? {
            std::ops::ControlFlow::Break(peers) => Ok(peers),
            std::ops::ControlFlow::Continue(_) => self.contacts(&directory),
        }
    }

    fn contacts(&self, directory: &str) -> Result<Vec<String>, KernelError> {
        use kernel::meta_store::{DT_LINK, DT_REG};
        use kernel::Permission;
        self.kernel
            .check_metadata_permission(directory, Permission::Read, self.ctx)?;
        let entries = match self.kernel.sys_readdir_checked(
            directory,
            &self.ctx.zone_id,
            self.ctx.is_admin,
            Default::default(),
        ) {
            Ok(entries) => entries,
            // First contact may create the directory itself.
            Err(KernelError::FileNotFound(path)) if path == directory => Vec::new(),
            Err(error) => return Err(error),
        };
        let mut peers = Vec::new();
        for (path, kind) in entries {
            // Legacy indexes may be regular files. Neither shape is read.
            if !matches!(kind, DT_LINK | DT_REG) {
                continue;
            }
            let Some((parent, peer)) = path.rsplit_once('/') else {
                continue;
            };
            if parent != directory || !valid_agent_segment(peer) || peer == self.actor {
                continue;
            }
            match self
                .kernel
                .check_metadata_permission(&path, Permission::Read, self.ctx)
            {
                Ok(()) => peers.push(peer.to_owned()),
                Err(KernelError::PermissionDenied(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(peers)
    }

    fn check_selection(current: Vec<String>, selected: &[String]) -> Result<(), KernelError> {
        let mut eligible: std::collections::HashSet<_> = current.into_iter().collect();
        if selected.iter().any(|peer| !eligible.remove(peer)) {
            return Err(KernelError::PermissionDenied(
                "duplicate or unknown receiver contact".into(),
            ));
        }
        Ok(())
    }

    fn transcripts(&self, peers: &[String]) -> Result<Vec<String>, KernelError> {
        peers.iter().map(|peer| self.transcript(peer)).collect()
    }

    /// A short-lived scan hint. Only return names whose authenticated
    /// consumer has already reached the tail. Never acquire a read proof.
    pub(super) fn idle_positions(
        &self,
        peers: Vec<String>,
    ) -> Result<Vec<(String, u64)>, KernelError> {
        Self::check_selection(self.contacts(&conversation_index(self.actor))?, &peers)?;
        let paths = self.transcripts(&peers)?;
        let idle = self
            .kernel
            .stream_idle_positions(&paths, self.ctx, &self.lease)?;
        Ok(peers
            .into_iter()
            .zip(idle)
            .filter_map(|(peer, position)| position.map(|offset| (peer, offset)))
            .collect())
    }

    /// Watch only empty heads. An already offered record must not keep
    /// waking the dispatcher, and a hint must never rotate its proof.
    pub(super) fn wait(
        &self,
        previous: &[String],
        idle: &[String],
        timeout_ms: u64,
    ) -> Result<bool, KernelError> {
        let directory = conversation_index(self.actor);
        // Bound passive targets by the actual readable directory, not by
        // the number of outstanding commits. Never resolve a caller-supplied
        // name outside it. The armed recheck below closes the discovery gap.
        if !idle.is_empty() {
            let current = self.contacts(&directory)?;
            if current != previous {
                return Ok(true);
            }
            Self::check_selection(current, idle)?;
        }
        Ok(self
            .observe(&directory, previous, idle, timeout_ms)?
            .continue_value()
            .unwrap_or(true))
    }

    fn observe(
        &self,
        directory: &str,
        previous: &[String],
        idle: &[String],
        timeout_ms: u64,
    ) -> Result<std::ops::ControlFlow<Vec<String>, bool>, KernelError> {
        let streams = self.transcripts(idle)?;
        let result = self.kernel.watch_directory_and_streams(
            directory,
            &streams,
            self.ctx,
            timeout_ms,
            || {
                let now = match self.contacts(directory) {
                    Ok(now) if timeout_ms > 0 && now == previous => now,
                    ready => return Some(ready),
                };
                match self.kernel.streams_ready(&streams, self.ctx, &self.lease) {
                    Ok(false) => None,
                    Ok(true) => Some(Ok(now)),
                    Err(error) => Some(Err(error)),
                }
            },
        )?;
        match result {
            std::ops::ControlFlow::Break(ready) => ready.map(std::ops::ControlFlow::Break),
            std::ops::ControlFlow::Continue(hint) => Ok(std::ops::ControlFlow::Continue(hint)),
        }
    }

    fn transcript(&self, peer: &str) -> Result<String, KernelError> {
        if !valid_agent_segment(peer) || peer == self.actor {
            return Err(KernelError::InvalidPath(
                "expected a distinct peer name".into(),
            ));
        }
        Ok(conversation_transcript_path(&conversation_id(
            self.actor, peer,
        )))
    }

    /// Read one complete record. Leaving it uncommitted preserves redelivery.
    /// The host must establish durable input consumption before calling commit.
    pub fn next(
        &self,
        peer: &str,
        timeout_ms: u64,
    ) -> Result<Option<ConsumerFrame<'_>>, KernelError> {
        self.next_with_position(peer, timeout_ms)
            .map(|(_, frame)| frame)
    }

    pub(super) fn next_with_position(
        &self,
        peer: &str,
        timeout_ms: u64,
    ) -> Result<(u64, Option<ConsumerFrame<'_>>), KernelError> {
        let path = self.transcript(peer)?;
        let read = |wait| {
            self.kernel
                .read_next_with_position(&path, self.ctx, &self.lease, wait)
        };
        match read(timeout_ms) {
            // A blocking timeout and a concurrent position change are hints.
            // Recheck the authoritative position before reporting an empty log.
            Err(KernelError::WouldBlock(_)) if timeout_ms > 0 => read(0),
            result => result,
        }
    }

    pub fn renew(&self, ttl_secs: u32) -> Result<bool, KernelError> {
        self.lease.renew(self.kernel, self.ctx, ttl_secs)
    }

    pub fn release(self) -> Result<bool, KernelError> {
        self.lease.release()
    }
}
