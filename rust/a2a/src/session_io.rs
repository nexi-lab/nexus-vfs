//! Kernel-backed session transport, shared by subprocess and in-process hosts.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kernel::kernel::syscall::KernelSyscall;
use kernel::kernel::{KernelError, OperationContext};

use crate::session::{SessionCodec, SessionEndpoint, SessionPayload, SessionSide};

struct Reader {
    codec: SessionCodec,
    offset: u64,
}

/// One live, authenticated attachment. Reading and writing have separate locks:
/// a blocking tail read never prevents the engine from requesting permission,
/// and a running turn never prevents its answer from being read.
pub struct SessionMailbox<K: KernelSyscall> {
    kernel: Arc<K>,
    ctx: OperationContext,
    endpoint: SessionEndpoint,
    reader: Mutex<Reader>,
    writer: Mutex<SessionCodec>,
    closed: AtomicBool,
}

impl<K: KernelSyscall> SessionMailbox<K> {
    pub fn open(
        kernel: Arc<K>,
        mut ctx: OperationContext,
        endpoint: SessionEndpoint,
        side: SessionSide,
    ) -> Result<Self, String> {
        endpoint.validate()?;
        if endpoint.protocol != crate::session::SESSION_PROTOCOL {
            return Err("session mailbox requires acp-mailbox/1".into());
        }
        let actor = match side {
            SessionSide::Agent => &endpoint.agent,
            SessionSide::Controller => &endpoint.controller,
        };
        if ctx.agent_id.as_deref().unwrap_or(&ctx.user_id) != actor {
            return Err("session mailbox actor does not match its authenticated context".into());
        }
        ctx.propagates_cross_node = true;
        if crate::is_node_name(&endpoint.controller) {
            // The node operator uses ACP without an Agent inbox. Keep the
            // original endpoint and stamping hook. Never create a peer link
            // named after a controller or split its identity into directories.
            if !crate::valid_agent_segment(&endpoint.agent)
                || (matches!(side, SessionSide::Controller) && !crate::is_local_node(&ctx))
            {
                return Err("invalid node session identity".into());
            }
            let cid = crate::conversation_id(&endpoint.agent, &endpoint.controller);
            crate::ensure_dir(kernel.as_ref(), &ctx, crate::CONVERSATIONS_BASE)?;
            crate::ensure_dir(kernel.as_ref(), &ctx, &crate::conversation_root_path(&cid))?;
        } else {
            crate::ensure_conversation(
                kernel.as_ref(),
                &ctx,
                &endpoint.agent,
                &endpoint.controller,
            )?;
        }
        // A legacy controller can attach to a pair that a newer peer
        // already provisioned. Never put a control frame at its read head.
        crate::ensure_entry(
            kernel.as_ref(),
            &ctx,
            &endpoint.transcript,
            crate::Entry::SessionMailbox,
        )?;
        if kernel
            .try_stat(&endpoint.transcript, &ctx.zone_id)
            .map_err(|error| error.to_string())?
            .is_none_or(|entry| entry.entry_type != kernel::meta_store::DT_STREAM)
        {
            return Err("session conversation requires a framed stream backend".into());
        }
        Ok(Self {
            kernel,
            ctx,
            reader: Mutex::new(Reader {
                codec: SessionCodec::new(endpoint.clone(), side)?,
                offset: 0,
            }),
            writer: Mutex::new(SessionCodec::new(endpoint.clone(), side)?),
            endpoint,
            closed: AtomicBool::new(false),
        })
    }

    pub fn endpoint(&self) -> &SessionEndpoint {
        &self.endpoint
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn send(&self, payload: SessionPayload) -> Result<(), String> {
        let mut writer = self.writer.lock().map_err(|_| "session writer poisoned")?;
        if self.is_closed() {
            return Err("session channel is closed".into());
        }
        let closing = matches!(payload, SessionPayload::Closed { .. });
        let bytes = writer.encode(payload)?;
        // Go through sys_write, never stream_write_nowait: authorization and
        // the authoritative sender stamp apply to every control message.
        match self
            .kernel
            .sys_write(&self.endpoint.transcript, &self.ctx, &bytes, 0)
        {
            Ok(result) if result.hit => {}
            Ok(_) => {
                self.closed.store(true, Ordering::Release);
                return Err("session conversation is not writable through the kernel".into());
            }
            Err(error) => {
                self.closed.store(true, Ordering::Release);
                return Err(format!(
                    "session append failed; delivery outcome is unknown: {error:?}"
                ));
            }
        }
        if closing {
            self.closed.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Consume one conversation record. `None` means a timeout, our own write,
    /// or traffic for another attachment. Callers keep this loop independent of
    /// the engine's turn worker. The stream cursor is a record offset, not bytes.
    pub fn receive(&self, timeout_ms: u64) -> Result<Option<SessionPayload>, String> {
        if self.is_closed() {
            return Err("session channel is closed".into());
        }
        let mut reader = self.reader.lock().map_err(|_| "session reader poisoned")?;
        let result = match self.kernel.sys_read(
            &self.endpoint.transcript,
            &self.ctx,
            timeout_ms,
            reader.offset,
        ) {
            Ok(result) => result,
            Err(KernelError::StreamTruncated(earliest, 0))
                if reader.offset == 0 && earliest > 0 =>
            {
                // A new attachment reuses its participants' retained log. The
                // codec still rejects gaps in this attachment's own sequence.
                reader.offset = earliest as u64;
                return Ok(None);
            }
            Err(error) => return Err(format!("session read failed: {error}")),
        };
        let Some(bytes) = result.data.filter(|bytes| !bytes.is_empty()) else {
            return Ok(None);
        };
        let next = result
            .stream_next_offset
            .ok_or("session conversation must be a framed stream")? as u64;
        if next <= reader.offset {
            return Err("session stream did not advance its cursor".into());
        }
        let decoded = reader.codec.decode(&bytes)?;
        reader.offset = next;
        if matches!(decoded, Some(SessionPayload::Closed { .. })) {
            self.closed.store(true, Ordering::Release);
        }
        Ok(decoded)
    }
}
