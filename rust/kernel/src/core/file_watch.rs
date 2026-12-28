//! FileWatchRegistry — Rust-native file watch pattern matching (§10 A3).
//!
//! Kernel primitive for inotify-like file change notification. Stores
//! watch patterns (glob-style) with unique IDs.
//!
//! In-tree Rust callers (sudocode `spawn_task`, the matrix-adapter
//! `/sync` long-poll fallback, managed-agent watch use cases) reach
//! the registry through the `sys_watch(pattern, timeout)` syscall:
//! [`FileWatchRegistry::arm`] registers a temporary watch before the
//! state recheck. [`ArmedWatch::wait`] parks until a matching event
//! or timeout. Dropping the watch always unregisters it.
//! [`FileWatchRegistry::notify_match`]
//! (called from `dispatch_observers` on every mutation) wakes
//! blocked waiters whose pattern matches.

use globset::{Glob, GlobMatcher};
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::dispatch::FileEvent;

/// Per-blocking-watch notification channel. The condition-variable
/// signals event arrival; the inbox buffers events that fire before
/// the waiter has actually parked on the condvar, so a notify racing
/// in just after registration isn't dropped on the floor.
///
/// Lifetime is scoped to a single armed watch. On return,
/// the temp watch is unregistered and any unconsumed events are
/// dropped along with the [`WatchNotify`].
struct WatchNotify {
    // One-shot semantics need at most one event even during an append burst.
    inbox: Mutex<Option<FileEvent>>,
    condvar: Condvar,
}

enum WatchTarget {
    Pattern(GlobMatcher),
    Stream {
        zone: String,
        path: String,
    },
    // Direct child publications are routed by their owning zone, independently
    // of the legacy glob namespace. The waiter only receives a rescan hint.
    Directory {
        zone: String,
        path: String,
        streams: HashSet<String>,
    },
}

impl WatchTarget {
    fn pattern(pattern: &str) -> Self {
        let glob =
            Glob::new(pattern).unwrap_or_else(|_| Glob::new(&globset::escape(pattern)).unwrap());
        Self::Pattern(glob.compile_matcher())
    }

    fn matches(&self, event: &FileEvent) -> bool {
        match self {
            Self::Pattern(glob) => glob.is_match(event.path()),
            Self::Directory { zone, streams, .. } => {
                zone == event.zone_id.as_deref().unwrap_or(contracts::ROOT_ZONE_ID)
                    && streams.contains(event.path())
            }
            Self::Stream { zone, path } => {
                zone == event.zone_id.as_deref().unwrap_or(contracts::ROOT_ZONE_ID)
                    && path == event.path()
            }
        }
    }
}

/// A registered file watch entry.
struct WatchEntry {
    id: u64,
    target: WatchTarget,
    /// Notification channel populated by [`FileWatchRegistry::arm`]
    /// at temp-watch registration time. The `dispatch_observers` push
    /// path uses this to wake the parked waiter.
    notify: Arc<WatchNotify>,
}

/// Kernel file watch registry — pattern matching without GIL.
pub(crate) struct FileWatchRegistry {
    watches: RwLock<Vec<WatchEntry>>,
    next_id: AtomicU64,
}

impl FileWatchRegistry {
    pub(crate) fn new() -> Self {
        Self {
            watches: RwLock::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }

    fn register_with_notify(&self, target: WatchTarget, notify: Arc<WatchNotify>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.watches.write().push(WatchEntry { id, target, notify });
        id
    }

    /// Unregister a watch by ID. Returns true if found.
    pub(crate) fn unregister(&self, watch_id: u64) -> bool {
        let mut watches = self.watches.write();
        if let Some(pos) = watches.iter().position(|w| w.id == watch_id) {
            watches.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Number of registered watches.
    pub(crate) fn len(&self) -> usize {
        self.watches.read().len()
    }

    /// Notify every armed waiter whose pattern
    /// matches `event.path`. Called by the kernel's
    /// `dispatch_observers` (observability.rs) on every successful
    /// mutation, so any thread parked in [`ArmedWatch::wait`]
    /// wakes within a single mutation latency.
    ///
    /// Snapshot-then-drop-lock pattern — collect `Arc<WatchNotify>`
    /// clones under the registry RwLock read guard, drop the guard,
    /// then push events. Holding the registry guard across
    /// `Mutex::lock` on `WatchNotify::inbox` would deadlock with a
    /// concurrent `register_with_notify` writer.
    pub(crate) fn notify_match(&self, event: &FileEvent) {
        self.notify_where(|target| target.matches(event), || event.clone());
    }

    /// The applied key is zone-local. Never send it to a legacy glob, which
    /// matches a visible spelling and does not carry a caller's zone.
    pub(crate) fn notify_publication(&self, zone: &str, key: &str) {
        let Some((parent, leaf)) = key.rsplit_once('/') else {
            return;
        };
        if !key.starts_with('/') || leaf.is_empty() {
            return;
        }
        let parent = if parent.is_empty() { "/" } else { parent };
        self.notify_where(
            |target| matches!(target, WatchTarget::Directory { zone: z, path, .. } if z == zone && path == parent),
            || FileEvent::with_zone(crate::dispatch::FileEventType::MetadataChange, parent, zone),
        );
    }

    fn notify_where(
        &self,
        matches: impl Fn(&WatchTarget) -> bool,
        event: impl FnOnce() -> FileEvent,
    ) {
        let notifies: Vec<Arc<WatchNotify>> = {
            let guard = self.watches.read();
            guard
                .iter()
                .filter(|w| matches(&w.target))
                .map(|w| Arc::clone(&w.notify))
                .collect()
        };
        if notifies.is_empty() {
            return;
        }
        let event = event();
        for notify in notifies {
            let mut inbox = notify.inbox.lock();
            if inbox.is_none() {
                *inbox = Some(event.clone());
                notify.condvar.notify_one();
            }
        }
    }

    /// Register before the caller rechecks current state. Dropping the guard
    /// unregisters on all exits, including a failed check or unwinding.
    pub(crate) fn arm(&self, pattern: &str, timeout_ms: u64) -> ArmedWatch<'_> {
        self.arm_target(WatchTarget::pattern(pattern), timeout_ms)
    }

    /// A resolved stream is an exact resource, including when its name contains
    /// glob metacharacters. No path-only wake from another zone may match it.
    pub(crate) fn arm_stream(&self, zone: &str, path: &str, timeout_ms: u64) -> ArmedWatch<'_> {
        self.arm_target(
            WatchTarget::Stream {
                zone: zone.to_owned(),
                path: path.to_owned(),
            },
            timeout_ms,
        )
    }

    pub(crate) fn arm_directory(
        &self,
        zone: String,
        path: String,
        streams: HashSet<String>,
        timeout_ms: u64,
    ) -> ArmedWatch<'_> {
        self.arm_target(
            WatchTarget::Directory {
                zone,
                path,
                streams,
            },
            timeout_ms,
        )
    }

    fn arm_target(&self, target: WatchTarget, timeout_ms: u64) -> ArmedWatch<'_> {
        let notify = Arc::new(WatchNotify {
            inbox: Mutex::new(None),
            condvar: Condvar::new(),
        });
        let id = self.register_with_notify(target, Arc::clone(&notify));
        let timeout = Duration::from_millis(timeout_ms);
        ArmedWatch {
            registry: self,
            id,
            notify,
            timeout,
            deadline: Instant::now().checked_add(timeout),
        }
    }
}

pub(crate) struct ArmedWatch<'a> {
    registry: &'a FileWatchRegistry,
    id: u64,
    notify: Arc<WatchNotify>,
    timeout: Duration,
    deadline: Option<Instant>,
}

impl Drop for ArmedWatch<'_> {
    fn drop(&mut self) {
        self.registry.unregister(self.id);
    }
}

impl ArmedWatch<'_> {
    pub(crate) fn wait_with_recheck<T>(
        self,
        check: impl FnOnce() -> Option<T>,
    ) -> std::ops::ControlFlow<T, Option<FileEvent>> {
        if let Some(ready) = check() {
            return std::ops::ControlFlow::Break(ready);
        }
        std::ops::ControlFlow::Continue(self.wait())
    }

    /// A zero timeout still observes an event delivered during the recheck.
    pub(crate) fn wait(self) -> Option<FileEvent> {
        let Self {
            deadline, timeout, ..
        } = self;
        let mut inbox = self.notify.inbox.lock();
        // Spurious-wake-tolerant loop: parking_lot's `wait_for`
        // can return early without a notify, so we re-check the
        // inbox + remaining-timeout each iteration. Returns the
        // first event. Additional events coalesce. Callers that
        // need to consume successive events re-arm with another
        // `sys_watch` call — each call is its own independent
        // one-shot window with a fresh inbox.
        loop {
            if inbox.is_some() {
                return inbox.take();
            }
            let remaining = match deadline {
                Some(d) => d.checked_duration_since(Instant::now())?,
                None => timeout, // overflow-saturating; treat as full timeout
            };
            if remaining.is_zero() {
                return None;
            }
            let wake = self.notify.condvar.wait_for(&mut inbox, remaining);
            if wake.timed_out() && inbox.is_none() {
                return None;
            }
        }
    }
}

/// RemoteWatchProtocol — kernel-agnostic interface for distributed watch.
///
/// Implementations deferred to another AI doing DT_STREAM migration.
/// Defined here so kernel can hold `Option<Box<dyn RemoteWatchProtocol>>`.
#[allow(dead_code)]
pub(crate) trait RemoteWatchProtocol: Send + Sync {
    /// Subscribe to remote watch events for a path pattern.
    fn subscribe(&self, pattern: &str, zone_id: &str) -> Result<u64, String>;
    /// Unsubscribe from remote watch.
    fn unsubscribe(&self, subscription_id: u64) -> Result<(), String>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::FileEventType;
    use std::thread;

    fn notify_after_registration(
        registry: Arc<FileWatchRegistry>,
        events: Vec<FileEvent>,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while registry.len() == 0 {
                assert!(Instant::now() < deadline, "watch was never registered");
                thread::yield_now();
            }
            for event in events {
                registry.notify_match(&event);
            }
        })
    }

    #[test]
    fn wait_for_event_returns_on_matching_notify() {
        let registry = Arc::new(FileWatchRegistry::new());
        let waker = notify_after_registration(
            Arc::clone(&registry),
            vec![FileEvent::new(FileEventType::FileWrite, "/proc/p1/status")],
        );

        let event = registry
            .arm("/proc/p1/status", 5_000)
            .wait()
            .expect("notify should have woken the waiter");
        assert_eq!(event.path(), "/proc/p1/status");
        waker.join().unwrap();

        // Watch entry was unregistered on return — registry is empty.
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn one_shot_watch_retains_only_the_first_matching_event() {
        let registry = FileWatchRegistry::new();
        let notify = Arc::new(WatchNotify {
            inbox: Mutex::new(None),
            condvar: Condvar::new(),
        });
        let id =
            registry.register_with_notify(WatchTarget::pattern("/index/*"), Arc::clone(&notify));
        for path in ["/index/first", "/index/second", "/index/third"] {
            registry.notify_match(&FileEvent::new(FileEventType::FileWrite, path));
        }
        assert_eq!(notify.inbox.lock().as_ref().unwrap().path(), "/index/first");
        assert!(registry.unregister(id));
    }

    #[test]
    fn wait_for_event_returns_none_on_timeout() {
        let registry = FileWatchRegistry::new();
        let result = registry.arm("/proc/p1/status", 50).wait();
        assert!(result.is_none());
        // Cleanup: temporary watch dropped on return.
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn wait_for_event_zero_timeout_is_non_blocking() {
        let registry = FileWatchRegistry::new();
        let started = Instant::now();
        let result = registry.arm("/proc/p1/status", 0).wait();
        // Should return immediately (well under the 50ms a real
        // condvar wait would take). Allow generous slack for slow
        // CI runners.
        assert!(started.elapsed() < Duration::from_millis(20));
        assert!(result.is_none());
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn wait_for_event_filters_by_pattern() {
        let registry = Arc::new(FileWatchRegistry::new());
        let waker = notify_after_registration(
            Arc::clone(&registry),
            vec![
                FileEvent::new(FileEventType::FileWrite, "/other/path"),
                FileEvent::new(FileEventType::FileWrite, "/proc/p1/status"),
            ],
        );

        let event = registry
            .arm("/proc/p1/status", 5_000)
            .wait()
            .expect("only the matching path should wake the waiter");
        assert_eq!(event.path(), "/proc/p1/status");
        waker.join().unwrap();
    }
}
