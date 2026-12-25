//! Observability syscalls — observer registry, file watch registry,
//! `sys_watch`, and the shared `dispatch_mutation` helper.
//!
//! Every method stays a member of [`Kernel`] via this submodule's
//! `impl Kernel { ... }` block.

use std::sync::Arc;

use crate::dispatch::{FileEvent, FileEventType, MutationObserver};

use super::{Kernel, OperationContext, RwLockExt};

impl Kernel {
    // ── Observer registry ─────────────────────────────────────────────

    /// All OBSERVE callbacks run on `observer_pool` (the kernel's
    /// background ThreadPool). Observers needing synchronous-blocking
    /// semantics must be moved to INTERCEPT POST.
    pub fn register_observer(
        &self,
        observer: Arc<dyn MutationObserver>,
        name: String,
        event_mask: u32,
    ) {
        self.observers.write().register(observer, name, event_mask);
    }

    /// Unregister observer by name. Returns true if removed.
    pub fn unregister_observer(&self, name: &str) -> bool {
        self.observers.write().unregister(name)
    }

    /// OBSERVE-phase dispatch — call all matching observers inline.
    ///
    /// Fire-and-forget by contract. Observers are pure Rust (~0.5μs each:
    /// FileWatchRegistry Condvar notify + StreamEventObserver stream_write_nowait).
    /// Inline dispatch avoids ThreadPool + fork() incompatibility in xdist CI.
    ///
    /// Snapshot-then-drop-lock pattern: collect Arc clones under the registry
    /// lock, release lock, then call each observer. Prevents deadlocks if an
    /// observer re-enters the kernel; concurrent dispatches share the read
    /// lock so the hot path scales with cores.
    ///
    /// Called by every successful Tier 1 mutation syscall via dispatch_mutation.
    /// Also wakes any thread parked in `FileWatchRegistry::wait_for_event`
    /// (i.e. blocking `sys_watch` callers) whose pattern matches the event
    /// path — service-tier callers like sudocode `spawn_task`'s mailbox poll
    /// loop and the matrix-adapter `/sync` long-poll fallback drop their
    /// busy-poll sleeps once they pass a non-zero timeout.
    pub fn dispatch_observers(&self, event: &FileEvent) {
        let observers = self
            .observers
            .read_unconditional()
            .matching(event.event_type as u32);
        for obs in observers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                obs.on_mutation(event);
            }));
        }
        // Wake `wait_for_event` waiters whose pattern matches.
        // Cheap when no blocking watches are registered (single
        // RwLock read + iter filter — ~50ns).
        self.file_watches.notify_match(event);
    }

    /// No-op — observers dispatch inline (no background pool).
    /// Kept for API compat with tests that call flush_observers().
    pub fn flush_observers(&self) {}

    /// Total registered Rust-native observers.
    pub fn observer_count(&self) -> usize {
        self.observers.read_unconditional().count()
    }

    /// Dispatch a manually constructed FileEvent (for DLC mount/unmount, Python fallback).
    pub fn dispatch_event(&self, event_type: FileEventType, path: &str) {
        let event = FileEvent::new(event_type, path);
        self.dispatch_observers(&event);
    }

    /// Helper: build a `FileEvent` pre-populated with the syscall's
    /// `OperationContext` identity fields (zone_id, user_id, agent_id),
    /// then apply caller-provided extras and dispatch.
    ///
    /// Used by sys_* methods to keep the per-syscall dispatch site to
    /// 3-4 lines instead of a 15-field struct literal. Fast path: when
    /// no observers are registered, `dispatch_observers` is an early
    /// return after a single read-lock acquire — the FileEvent
    /// construction is essentially free against any observer-bearing
    /// workload, so there's no point in gating it behind a count check.
    #[inline]
    pub(super) fn dispatch_mutation(
        &self,
        event_type: FileEventType,
        path: &str,
        ctx: &OperationContext,
        extra: impl FnOnce(&mut FileEvent),
    ) {
        let mut event = FileEvent::new(event_type, path);
        event.zone_id = Some(ctx.zone_id.clone());
        if !ctx.user_id.is_empty() {
            event.user_id = Some(ctx.user_id.clone());
        }
        event.agent_id = ctx.agent_id.clone();
        extra(&mut event);
        self.dispatch_observers(&event);
    }

    // ── File watch registry (§10 A3) ──────────────────────────────────

    /// sys_watch — block until a file event matching the pattern arrives, or timeout.
    /// Tier 1 syscall (inotify equivalent). Returns matching FileEvent or None on timeout.
    pub fn sys_watch(&self, pattern: &str, timeout_ms: u64) -> Option<FileEvent> {
        if self
            .sys_stat(pattern, contracts::ROOT_ZONE_ID)
            .is_some_and(|entry| entry.entry_type == crate::meta_store::DT_STREAM)
        {
            match self.stream_address(pattern, contracts::ROOT_ZONE_ID) {
                Ok(address) => {
                    return self
                        .file_watches
                        .wait_for_event(&address.key(), timeout_ms)
                        .map(|mut event| {
                            event.path = pattern.to_owned();
                            event
                        });
                }
                // Without a selected address this call can only receive events
                // published under the visible path. An append applied from a
                // peer wakes by address, so the call then ends at its timeout
                // like an idle watch.
                Err(error) => {
                    tracing::warn!(%error, pattern, "sys_watch: route selection failed");
                }
            }
        }
        self.file_watches.wait_for_event(pattern, timeout_ms)
    }

    /// Wake any `sys_watch` parked on `path` — one of the two replica-side
    /// (apply) wake primitives for cross-machine A2A (§A); its twin,
    /// [`Self::wake_stream_waiters`], wakes the DT_STREAM blocking tail that
    /// the A2A mailbox actually uses.
    ///
    /// On the node that ran the write syscall, `dispatch_observers` already
    /// fires `notify_match` inline. But on a **replica** the local syscall
    /// path never ran for that entry — the mutation arrived over the raft
    /// log and was materialised by the apply loop. This method lets an
    /// apply-side observer (registered via
    /// `nexus_raft::stream_wakeup::install_stream_wakeup_observer`) wake a
    /// parked watcher when a peer's `AppendStreamEntry` replicates in.
    ///
    /// Deliberately narrow — it calls **only** `notify_match`, NOT the full
    /// `dispatch_observers` chain. `dispatch_observers` also re-runs the
    /// side-effecting `MutationObserver`s, which already fired on the writer
    /// node; routing a replica apply through it would double-fire them. The
    /// condvar wake is the sole correct effect here.
    ///
    /// Reuses `FileEventType::FileWrite` so no new event variant (and thus
    /// no Python-mirror change) is needed; the parked watcher only matches
    /// on the path. Cheap when no watcher matches (single RwLock read +
    /// iter filter).
    pub fn wake_file_watch(&self, path: &str) {
        self.file_watches
            .notify_match(&FileEvent::new(FileEventType::FileWrite, path));
    }

    /// Wake any `StreamReadAt`-blocking reader parked on the DT_STREAM at
    /// `path` — the replica-side (apply) wake for the OTHER cross-machine
    /// wait primitive.
    ///
    /// Twin of [`Self::wake_file_watch`]. A DT_STREAM mailbox tail
    /// (`stream_read_at_blocking` → `StreamManager::read_at_blocking` — the
    /// primitive the A2A mailbox tail and hydra's `watch` use) parks on the
    /// StreamManager per-path condvar, NOT the `FileWatchRegistry`. On the
    /// writer node the local write path signals that condvar inline; on a
    /// **replica** the entry lands via the raft apply loop, so the
    /// stream-wakeup observer must signal it here after the entry is durably
    /// applied. Cheap + non-blocking (one `DashMap` get + a condvar notify);
    /// a no-op when no reader is parked on `path`.
    ///
    /// A reader parks at a selected address. When the route selection does not
    /// complete no address is known, so nothing is woken and the reader's own
    /// timeout bounds its wait.
    pub fn wake_stream_waiters(&self, path: &str) {
        match self.stream_address(path, contracts::ROOT_ZONE_ID) {
            Ok(address) => {
                self.stream_manager.wake_waiters(&address.key());
            }
            Err(error) => {
                tracing::warn!(%error, path, "wake_stream_waiters: route selection failed");
            }
        }
    }

    /// Apply-side notification: `path` is already relative to the committed zone.
    /// Never route or read the metastore while the Raft apply lock is held.
    pub fn wake_stream_waiters_in_zone(&self, path: &str, zone: &str) {
        let key = super::StreamAddress {
            zone: zone.to_owned(),
            path: path.to_owned(),
        }
        .key();
        self.stream_manager.wake_waiters(&key);
        self.file_watches
            .notify_match(&FileEvent::new(FileEventType::FileWrite, &key));
    }
}
