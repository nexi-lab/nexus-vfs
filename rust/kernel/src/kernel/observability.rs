//! Observability syscalls — observer registry, file watch registry,
//! `sys_watch`, and the shared `dispatch_mutation` helper.
//!
//! Every method stays a member of [`Kernel`] via this submodule's
//! `impl Kernel { ... }` block.

use std::sync::Arc;

use crate::dispatch::{FileEvent, FileEventType, MutationObserver};

use super::{Kernel, KernelError, OperationContext, RwLockExt};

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

    /// Temporary kernel registrations, including the arm-to-recheck interval.
    /// Diagnostic count only. It cannot establish a reader's identity or state.
    pub fn armed_watch_count(&self) -> usize {
        self.file_watches.len()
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
        self.watch_with_recheck(pattern, timeout_ms, || None::<()>)
            .continue_value()
            .flatten()
    }

    /// Embedded form of the same one-shot watch. Re-read authorized state
    /// after registration and before sleeping, without any registry mutex
    /// held. Return Some(value) to finish immediately, including on an error
    /// reading state. Otherwise wait for a hint under the original deadline.
    /// A caller must reconcile durable state again after a wake or timeout.
    pub fn watch_with_recheck<T>(
        &self,
        pattern: &str,
        timeout_ms: u64,
        recheck: impl FnOnce() -> Option<T>,
    ) -> std::ops::ControlFlow<T, Option<FileEvent>> {
        let stream = match self.watch_stream_address(pattern, contracts::ROOT_ZONE_ID) {
            Ok(address) => address,
            Err(KernelError::InvalidPath(_)) => None,
            Err(error) => {
                tracing::warn!(%error, pattern, "sys_watch: the watched entry was not observed");
                None
            }
        };
        let watch = match &stream {
            Some(address) => self
                .file_watches
                .arm_stream(&address.zone, &address.path, timeout_ms),
            None => self.file_watches.arm(pattern, timeout_ms),
        };
        let mut event = watch.wait_with_recheck(recheck)?;
        if let (Some(_), Some(event)) = (stream, event.as_mut()) {
            event.path = pattern.to_owned();
        }
        std::ops::ControlFlow::Continue(event)
    }

    /// Scoped form of the one-shot watch for newly published child metadata.
    /// The directory need not have an inode yet. Authorize the literal name,
    /// arm in its owning zone and recheck before parking. A hint never names
    /// a child or authorizes a read. Reconcile on wake, timeout and reconnect.
    pub fn watch_directory_with_recheck<T>(
        &self,
        directory: &str,
        ctx: &OperationContext,
        timeout_ms: u64,
        recheck: impl FnOnce() -> Option<T>,
    ) -> Result<std::ops::ControlFlow<T, bool>, super::KernelError> {
        self.watch_directory_and_streams(directory, &[], ctx, timeout_ms, recheck)
    }

    /// One registration covers direct publications and the exact, readable
    /// streams selected by the caller. Never derive targets from index data.
    /// A hint can only trigger a fresh authorized scan.
    pub fn watch_directory_and_streams<T>(
        &self,
        directory: &str,
        streams: &[String],
        ctx: &OperationContext,
        timeout_ms: u64,
        recheck: impl FnOnce() -> Option<T>,
    ) -> Result<std::ops::ControlFlow<T, bool>, super::KernelError> {
        use super::StreamAddress;
        let resolve = || {
            Self::validate_metadata_access(directory, ctx)?;
            let route = self
                .vfs_router
                .try_route(directory, &ctx.zone_id)
                .map_err(|error| KernelError::from_metastore(&error, error.to_string()))?
                .ok_or_else(|| {
                    KernelError::NotCommitted("watch directory is not mounted".into())
                })?;
            self.check_metadata_permission_at(
                directory,
                Some(&route),
                crate::Permission::Read,
                ctx,
            )?;
            Ok::<_, KernelError>(StreamAddress::from_route(
                directory,
                &ctx.zone_id,
                Some(&route),
            ))
        };
        let address = resolve()?;
        let resolve_streams = || {
            streams
                .iter()
                .map(|path| {
                    let stream = self.resolve_consumer_address(path, ctx)?;
                    if stream.zone != address.zone {
                        return Err(KernelError::NotCommitted(
                            "watch targets require one zone".into(),
                        ));
                    }
                    Ok(stream.path)
                })
                .collect::<Result<std::collections::HashSet<_>, KernelError>>()
        };
        let paths = resolve_streams()?;
        let watch = self.file_watches.arm_directory(
            address.zone.clone(),
            address.path.clone(),
            paths.clone(),
            timeout_ms,
        );
        let outcome = watch.wait_with_recheck(recheck);
        let current = resolve()?;
        if current.zone != address.zone
            || current.path != address.path
            || resolve_streams()? != paths
        {
            return Err(KernelError::NotCommitted(
                "watch targets were remounted".into(),
            ));
        }
        Ok(outcome.map_continue(|hint| hint.is_some()))
    }

    /// Signal only the directory waiters for this applied, zone-local key.
    /// Do not resolve mounts, read metadata or run hooks on the apply thread.
    pub fn wake_directory_waiters_in_zone(&self, key: &str, zone: &str) {
        self.file_watches.notify_publication(zone, key);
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
        self.wake_file_watch_in_zone(path, contracts::ROOT_ZONE_ID);
    }

    pub(super) fn wake_file_watch_in_zone(&self, path: &str, zone: &str) {
        // Avoid allocating an event ID, timestamp and path on unwatched writes.
        if self.file_watches.len() == 0 {
            return;
        }
        let mut event = FileEvent::new(FileEventType::FileWrite, path);
        event.zone_id = Some(zone.to_owned());
        self.file_watches.notify_match(&event);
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
    pub fn wake_stream_waiters(&self, path: &str) {
        self.stream_manager
            .wake_waiters(&self.stream_address(path, contracts::ROOT_ZONE_ID).key());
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
        self.wake_file_watch_in_zone(path, zone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::syscall::KernelSyscall;
    use std::time::{Duration, Instant};

    fn watch_during(k: &Kernel, pattern: &str, mutate: impl FnOnce()) -> FileEvent {
        std::thread::scope(|scope| {
            let watcher = scope.spawn(|| k.sys_watch(pattern, 5000).unwrap());
            let deadline = Instant::now() + Duration::from_secs(3);
            while k.file_watches.len() == 0 {
                assert!(Instant::now() < deadline, "watch never registered");
                std::thread::yield_now();
            }
            mutate();
            let event = watcher.join().unwrap();
            assert_eq!(k.file_watches.len(), 0);
            event
        })
    }

    #[test]
    fn watch_index_only_wakes_for_a_committed_new_link() {
        let k = Kernel::new();
        let ctx = OperationContext::new("owner", "root", false, None, true);
        let link = |path, target| k.setattr_create_link(path, &ctx, target);
        assert!(link("/index/old", "/objects/1").unwrap().created);
        let event = watch_during(&k, "/index/*", || {
            assert!(!link("/index/old", "/objects/1").unwrap().created);
            assert!(link("/index/old", "/objects/2").is_err());
            assert!(link("/index/bad", "relative").is_err());
            assert!(link("/elsewhere/other", "/objects/3").unwrap().created);
            assert!(link("/index/new", "/objects/4").unwrap().created);
        });
        assert_eq!(event.path(), "/index/new");
        assert_eq!(event.zone_id.as_deref(), Some("root"));
        assert_eq!(event.event_type, FileEventType::MetadataChange);
    }

    #[test]
    fn index_recheck_closes_both_sides_of_the_registration_gap() {
        use std::ops::ControlFlow;

        let k = Kernel::new();
        let ctx = OperationContext::new("owner", "root", false, None, true);
        assert!(k.sys_stat("/index/a", "root").is_none());
        // Created between the first scan and registration. No event is cached.
        k.setattr_create_link("/index/a", &ctx, "/objects/a")
            .unwrap();
        let early = k.watch_with_recheck("/index/*", 0, || {
            assert_eq!(k.file_watches.len(), 1);
            k.sys_stat("/index/a", "root")
                .and_then(|entry| entry.link_target)
        });
        assert_eq!(early.break_value().as_deref(), Some("/objects/a"));
        assert_eq!(k.file_watches.len(), 0);

        // Created after a negative recheck but before actually parking.
        let during = k.watch_with_recheck("/index/*", 0, || {
            assert!(k.sys_stat("/index/b", "root").is_none());
            k.setattr_create_link("/index/b", &ctx, "/objects/b")
                .unwrap();
            None::<()>
        });
        assert!(matches!(during, ControlFlow::Continue(Some(event)) if event.path() == "/index/b"));
        assert_eq!(k.file_watches.len(), 0);
    }

    #[test]
    fn directory_watch_is_literal_authorized_and_rechecked_after_a_remount() {
        let k = Kernel::new();
        let router = k.vfs_router_arc();
        router.add_mount("/", "root", None, false);
        let ctx = OperationContext::new("owner", "root", false, Some("a"), false);
        let dir = "/index/[a]";
        let watch = |run: &dyn Fn()| {
            k.watch_directory_with_recheck(dir, &ctx, 0, || {
                run();
                None::<()>
            })
        };
        let unrelated = watch(&|| {
            k.wake_directory_waiters_in_zone("/index/[a]/b", "other");
            k.wake_directory_waiters_in_zone("/index/a/b", "root");
            k.wake_directory_waiters_in_zone("/index/[a]/b/c", "root");
            k.wake_directory_waiters_in_zone("/index/[a]/", "root");
        })
        .unwrap();
        assert_eq!(unrelated.continue_value(), Some(false));
        let local = watch(&|| {
            k.setattr_create_link("/index/[a]/b", &ctx, "/objects/b")
                .unwrap();
        })
        .unwrap();
        assert_eq!(local.continue_value(), Some(true));
        let unchanged = watch(&|| {
            assert!(
                !k.setattr_create_link("/index/[a]/b", &ctx, "/objects/b")
                    .unwrap()
                    .created
            );
            assert!(k
                .setattr_create_link("/index/[a]/b", &ctx, "/objects/c")
                .is_err());
        })
        .unwrap();
        assert_eq!(unchanged.continue_value(), Some(false));
        assert!(k
            .watch_directory_with_recheck::<()>("/__sys__/locks", &ctx, 0, || panic!(
                "unauthorized recheck"
            ))
            .is_err());
        let replaced = watch(&|| {
            router.add_federation_mount("/index", "root", None, "other", "/index", false);
        });
        assert!(matches!(
            replaced,
            Err(super::super::KernelError::NotCommitted(_))
        ));
        assert_eq!(k.file_watches.len(), 0);
    }

    #[test]
    fn resolved_stream_watch_matches_only_its_zone_and_literal_path() {
        let k = Kernel::new();
        k.vfs_router_arc().add_mount("/", "root", None, false);
        let path = "/objects/messages[1]";
        k.create_stream(path, 65_536).unwrap();
        let wrong = k.watch_with_recheck(path, 0, || {
            k.wake_stream_waiters_in_zone(path, "other");
            k.wake_stream_waiters_in_zone("/objects/messages1", "root");
            None::<()>
        });
        assert!(matches!(wrong, std::ops::ControlFlow::Continue(None)));
        let right = k
            .watch_with_recheck(path, 0, || {
                k.wake_stream_waiters_in_zone(path, "root");
                None::<()>
            })
            .continue_value()
            .flatten()
            .unwrap();
        assert_eq!(right.path(), path);
        assert_eq!(right.zone_id.as_deref(), Some("root"));
        // A pre-inode pattern retains the legacy path notification.
        let before = k
            .watch_with_recheck("/pending/*", 0, || {
                k.wake_stream_waiters_in_zone("/pending/new", "other");
                None::<()>
            })
            .continue_value()
            .flatten()
            .unwrap();
        assert_eq!(before.path(), "/pending/new");
        assert_eq!(before.zone_id.as_deref(), Some("other"));
        assert_eq!(k.file_watches.len(), 0);
    }

    #[test]
    fn watch_local_stream_wakes_on_both_write_paths() {
        let k = Kernel::new();
        k.vfs_router_arc().add_mount("/", "root", None, false);
        let path = "/objects/messages";
        k.create_stream(path, 64 * 1024).unwrap();
        let ctx = OperationContext::new("test", "root", true, None, true);
        for via_syscall in [true, false] {
            let event = watch_during(&k, path, || {
                if via_syscall {
                    KernelSyscall::sys_write(&k, path, &ctx, b"frame", 0).unwrap();
                } else {
                    k.stream_write_nowait(path, b"frame", &ctx).unwrap();
                }
            });
            assert_eq!(event.path(), path);
            assert_eq!(event.event_type, FileEventType::FileWrite);
        }
    }
}
