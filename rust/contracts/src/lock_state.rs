//! Advisory lock state — shared SSOT between kernel and raft.
//!
//! After R14, advisory-lock state lives in exactly one place: a
//! `BTreeMap<String, LockEntry>` wrapped in `Arc<parking_lot::Mutex<LockState>>`
//! and shared between the kernel's `LockManager` and the raft crate's
//! `FullStateMachine`. The `apply_*` methods are the state-transition
//! primitives; raft apply and local-mode acquires both call them under
//! the same mutex, so there is no divergence window between writers and
//! readers. This matches the raft invariant that apply is an atomic
//! commit point, not a tuple of writes that could partially observe
//! each other.
//!
//! I/O locks (blocking read/write serialization) are kept local in the
//! kernel's `LockManager` — they never replicate and are orthogonal to
//! advisory locks.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

// ── Types ───────────────────────────────────────────────────────────

/// Information about a single advisory lock holder.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HolderInfo {
    pub lock_id: String,
    pub holder_info: String,
    /// Unix seconds.
    pub acquired_at: u64,
    /// Unix seconds.
    pub expires_at: u64,
}

impl HolderInfo {
    /// The expiry second itself is already available to a new holder.
    pub fn is_unexpired_at(&self, now_secs: u64) -> bool {
        self.expires_at > now_secs
    }
}

/// Local upper bound for reusing an exclusive lease without a round trip.
/// Start this before requesting the grant or renewal. It never authorizes
/// storage mutations, which must verify the live holder independently.
pub struct LeaseWindow {
    started: Instant,
    wall: SystemTime,
    last_wall: SystemTime,
    duration: Duration,
}

impl LeaseWindow {
    pub fn start(ttl_secs: u32) -> Self {
        Self::at(Instant::now(), SystemTime::now(), ttl_secs)
    }

    fn at(started: Instant, wall: SystemTime, ttl_secs: u32) -> Self {
        Self {
            started,
            wall,
            last_wall: wall,
            // The authority adds the TTL to a whole Unix second. Admission
            // can fall just before the next tick, on a different machine.
            duration: Duration::from_secs(ttl_secs.saturating_sub(1).into()),
        }
    }

    pub fn invalidate(&mut self) {
        self.duration = Duration::ZERO;
    }

    /// Some monotonic clocks pause during suspend. Use the longer elapsed
    /// time and retire the window on rollback or expiry. Only a fresh
    /// confirmed grant or renewal can install another window.
    pub fn remaining(&mut self) -> Duration {
        self.remaining_at(Instant::now(), SystemTime::now())
    }

    fn remaining_at(&mut self, now: Instant, wall: SystemTime) -> Duration {
        let remaining = match (
            now.checked_duration_since(self.started),
            wall.duration_since(self.wall),
        ) {
            (Some(active), Ok(elapsed)) if wall >= self.last_wall => {
                self.duration.saturating_sub(active.max(elapsed))
            }
            _ => Duration::ZERO,
        };
        self.last_wall = wall;
        if remaining.is_zero() {
            self.invalidate();
        }
        remaining
    }
}

/// Persistent lock record — transport type for `get_lock` / `list_locks`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LockInfo {
    pub path: String,
    pub max_holders: u32,
    pub holders: Vec<HolderInfo>,
}

/// Result of a `apply_acquire` call — mirrors what is returned to clients
/// via `CommandResult::LockResult`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockAcquireResult {
    pub acquired: bool,
    pub current_holders: u32,
    pub max_holders: u32,
    pub holders: Vec<HolderInfo>,
}

/// Per-path entry in the SSOT map. Advisory-lock only — I/O lock state
/// stays in the kernel and never replicates.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct LockEntry {
    pub max_holders: u32,
    pub holders: Vec<HolderInfo>,
}

impl LockEntry {
    pub fn is_empty(&self) -> bool {
        self.holders.is_empty()
    }
}

/// Single source of truth for advisory locks.
///
/// Apply-path mutations (`apply_acquire` / `apply_release` /
/// `apply_force_release` / `apply_extend`) and reads (`get_lock` /
/// `list_locks`) all operate on the same `BTreeMap`. Callers own the
/// surrounding `Arc<parking_lot::Mutex<LockState>>` — this struct
/// doesn't ship its own locking so kernel and raft can share a single
/// lock discipline.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LockState {
    pub locks: BTreeMap<String, LockEntry>,
}

// ── Hierarchy helpers ───────────────────────────────────────────────

/// Collect the *strict* ancestors of `path` (must be normalized).
///
/// Example: `"/a/b/c"` → `["/a/b", "/a", "/"]`
fn ancestors(path: &str) -> Vec<&str> {
    if path == "/" || path.is_empty() {
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut end = path.len();
    while let Some(pos) = path[..end].rfind('/') {
        if pos == 0 {
            result.push("/");
            break;
        }
        result.push(&path[..pos]);
        end = pos;
    }
    result
}

fn descendant_range(path: &str) -> (String, String) {
    let prefix = if path.ends_with('/') {
        path.to_string()
    } else {
        format!("{}/", path)
    };
    let mut upper = prefix.clone();
    upper.pop();
    upper.push('0'); // '0' > '/' in ASCII
    (prefix, upper)
}

// ── State-transition primitives ─────────────────────────────────────

impl LockState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop expired holders across the whole map and prune now-empty entries.
    /// Used by apply paths to keep the map compact.
    fn prune_expired(&mut self, now_secs: u64) {
        self.locks.retain(|_, entry| {
            entry.holders.retain(|h| h.is_unexpired_at(now_secs));
            !entry.is_empty()
        });
    }

    /// Expire only conflicting paths, under the same guard as acquisition.
    /// Exact-path expiry is already handled by `apply_acquire`. Keep this
    /// opt-in for local locks and versioned replicated acquisitions.
    /// Replaying an existing AcquireLock
    /// command must give old and new nodes the same decision.
    pub fn expire_hierarchy(&mut self, path: &str, now_secs: u64) {
        for ancestor in ancestors(path) {
            if let Some(entry) = self.locks.get_mut(ancestor) {
                entry.holders.retain(|h| h.is_unexpired_at(now_secs));
                if !entry.is_empty() {
                    return;
                }
                self.locks.remove(ancestor);
            }
        }

        // Stop at the first live conflict. Remove expired entries so a late
        // renewal cannot resurrect an old child under the new parent.
        let (lo, hi) = descendant_range(path);
        let mut empty = Vec::new();
        for (key, entry) in self.locks.range_mut(lo..hi) {
            entry.holders.retain(|h| h.is_unexpired_at(now_secs));
            if !entry.is_empty() {
                break;
            }
            empty.push(key.clone());
        }
        for key in empty {
            self.locks.remove(&key);
        }
    }

    /// Any holder on a strict ancestor blocks descendant acquires.
    /// Hierarchical lock = "I'm using this subtree, leave it alone."
    fn ancestor_conflict(&self, path: &str) -> bool {
        ancestors(path)
            .into_iter()
            .any(|anc| self.locks.get(anc).is_some_and(|entry| !entry.is_empty()))
    }

    /// Any holder on a strict descendant blocks ancestor acquires.
    fn descendant_conflict(&self, path: &str) -> bool {
        let (lo, hi) = descendant_range(path);
        self.locks.range(lo..hi).any(|(_, entry)| !entry.is_empty())
    }

    /// Capacity check: room remaining under `max_holders`.
    fn accepts_new_holder(entry: &LockEntry) -> bool {
        (entry.holders.len() as u32) < entry.max_holders
    }

    fn to_result(entry: &LockEntry, acquired: bool) -> LockAcquireResult {
        LockAcquireResult {
            acquired,
            current_holders: entry.holders.len() as u32,
            max_holders: entry.max_holders,
            holders: entry.holders.clone(),
        }
    }

    /// Empty response for "lock did not exist and we rejected the attempt".
    /// Used when a hierarchy conflict prevents even creating the entry.
    fn empty_result(max_holders: u32) -> LockAcquireResult {
        LockAcquireResult {
            acquired: false,
            current_holders: 0,
            max_holders,
            holders: Vec::new(),
        }
    }

    /// Only the live, sole holder of a mutex may spend an exclusive lease.
    /// A semaphore with one occupied slot does not confer that authority.
    pub fn holds_exclusive_lease(
        &self,
        path: &str,
        lock_id: &str,
        holder_info: &str,
        now_secs: u64,
    ) -> bool {
        !path.is_empty()
            && !lock_id.is_empty()
            && self.locks.get(path).is_some_and(|entry| {
                entry.max_holders == 1
                    && matches!(entry.holders.as_slice(), [h]
                        if h.lock_id == lock_id && h.holder_info == holder_info
                            && h.acquired_at <= now_secs && h.is_unexpired_at(now_secs))
            })
    }

    /// Local and versioned replicated lease grants share this transition.
    /// Never reinterpret an old advisory acquire during log replay. Its
    /// same-ID fast path alone does not check the owner tag or lock shape.
    pub fn apply_exclusive_lease(
        &mut self,
        path: &str,
        lock_id: &str,
        ttl_secs: u32,
        holder_info: &str,
        now_secs: u64,
    ) -> LockAcquireResult {
        if path.is_empty() || lock_id.is_empty() || ttl_secs == 0 || now_secs == u64::MAX {
            return Self::empty_result(1);
        }
        if let Some(entry) = self.locks.get(path) {
            if entry.holders.iter().any(|h| h.is_unexpired_at(now_secs))
                && !self.holds_exclusive_lease(path, lock_id, holder_info, now_secs)
            {
                return Self::to_result(entry, false);
            }
        }
        self.expire_hierarchy(path, now_secs);
        self.apply_acquire(path, lock_id, 1, ttl_secs, holder_info, now_secs)
    }

    /// A late heartbeat is never a new grant. The check and update share
    /// the same guard and admission time, even on a forwarded request.
    pub fn renew_exclusive_lease(
        &mut self,
        path: &str,
        lock_id: &str,
        ttl_secs: u32,
        holder_info: &str,
        now_secs: u64,
    ) -> LockAcquireResult {
        if ttl_secs == 0 || !self.holds_exclusive_lease(path, lock_id, holder_info, now_secs) {
            return Self::empty_result(1);
        }
        // Still holding the guard. The existing holder path only refreshes TTL.
        self.apply_acquire(path, lock_id, 1, ttl_secs, holder_info, now_secs)
    }

    /// Acquire (or re-acquire) an advisory lock holder.
    ///
    /// Does hierarchy conflict detection, idempotent re-acquire, and
    /// capacity matching. `max_holders` parametrizes the lock shape:
    /// `1` is a mutex, `> 1` is a counting semaphore.
    pub fn apply_acquire(
        &mut self,
        path: &str,
        lock_id: &str,
        max_holders: u32,
        ttl_secs: u32,
        holder_info: &str,
        now_secs: u64,
    ) -> LockAcquireResult {
        // Hierarchy conflict: reject without creating a dangling entry.
        if self.ancestor_conflict(path) || self.descendant_conflict(path) {
            return Self::empty_result(max_holders);
        }

        let expires_at = now_secs.saturating_add(ttl_secs as u64);
        let entry = self.locks.entry(path.to_string()).or_default();

        // Prune expired holders before checking capacity.
        entry.holders.retain(|h| h.is_unexpired_at(now_secs));

        // Idempotent re-acquire by same lock_id — bump TTL.
        if let Some(h) = entry.holders.iter_mut().find(|h| h.lock_id == lock_id) {
            h.expires_at = expires_at;
            return Self::to_result(entry, true);
        }

        // First holder seeds max_holders; subsequent holders must match.
        if entry.holders.is_empty() {
            entry.max_holders = max_holders;
        } else if entry.max_holders != max_holders {
            return Self::to_result(entry, false);
        }

        if Self::accepts_new_holder(entry) {
            entry.holders.push(HolderInfo {
                lock_id: lock_id.to_string(),
                holder_info: holder_info.to_string(),
                acquired_at: now_secs,
                expires_at,
            });
            Self::to_result(entry, true)
        } else {
            Self::to_result(entry, false)
        }
    }

    /// Release one holder. Returns `true` if found.
    pub fn apply_release(&mut self, path: &str, lock_id: &str) -> bool {
        if let Some(entry) = self.locks.get_mut(path) {
            let before = entry.holders.len();
            entry.holders.retain(|h| h.lock_id != lock_id);
            let removed = entry.holders.len() < before;
            if entry.is_empty() {
                self.locks.remove(path);
            }
            removed
        } else {
            false
        }
    }

    /// Force-release all holders (admin override). Returns `true` if
    /// the lock existed.
    pub fn apply_force_release(&mut self, path: &str) -> bool {
        self.locks.remove(path).is_some()
    }

    /// Extend a specific holder's TTL. Returns `true` if extended.
    pub fn apply_extend(
        &mut self,
        path: &str,
        lock_id: &str,
        new_ttl_secs: u32,
        now_secs: u64,
    ) -> bool {
        let new_expires = now_secs.saturating_add(new_ttl_secs as u64);
        if let Some(entry) = self.locks.get_mut(path) {
            entry.holders.retain(|h| h.is_unexpired_at(now_secs));
            if let Some(h) = entry.holders.iter_mut().find(|h| h.lock_id == lock_id) {
                h.expires_at = new_expires;
                return true;
            }
            if entry.is_empty() {
                self.locks.remove(path);
            }
        }
        false
    }

    // ── Reads ────────────────────────────────────────────────────────
    //
    // Reads do not prune expired holders. Apply paths
    // (``apply_acquire``/``apply_extend``) prune before each
    // mutation, so any stale entry that survives is by definition
    // an unmutated path that nobody currently cares about. A
    // periodic background sweeper (or an explicit ``gc_expired``
    // call) handles long-term cleanup. Doing an O(N) full-table
    // sweep on every read was the previous shape and produced both
    // a perf hit and a SSOT divergence (``LocalLocks::get_lock``
    // skipped the sweep, the federation-side impl did it on every
    // call).

    /// Read occupancy at a supplied instant without renewing or pruning holders.
    pub fn unexpired_holders(&self, path: &str, now_secs: u64) -> u32 {
        self.locks.get(path).map_or(0, |entry| {
            entry
                .holders
                .iter()
                .filter(|holder| holder.is_unexpired_at(now_secs))
                .count() as u32
        })
    }

    pub fn get_lock(&self, path: &str) -> Option<LockInfo> {
        self.locks.get(path).and_then(|entry| {
            if entry.holders.is_empty() {
                None
            } else {
                Some(LockInfo {
                    path: path.to_string(),
                    max_holders: entry.max_holders,
                    holders: entry.holders.clone(),
                })
            }
        })
    }

    pub fn list_locks(&self, prefix: &str, limit: usize) -> Vec<LockInfo> {
        let mut out = Vec::new();
        for (key, entry) in self.locks.iter() {
            if out.len() >= limit {
                break;
            }
            if key.starts_with(prefix) && !entry.holders.is_empty() {
                out.push(LockInfo {
                    path: key.clone(),
                    max_holders: entry.max_holders,
                    holders: entry.holders.clone(),
                });
            }
        }
        out
    }

    /// Public read-side helper for expiry pruning (used by tests and
    /// future background reapers). apply_* paths already inline this
    /// on their own writes; this is the cold-path "compact the map"
    /// hook for callers who want explicit cleanup.
    pub fn gc_expired(&mut self, now_secs: u64) {
        self.prune_expired(now_secs);
    }
}

// ── Locks backend trait ─────────────────────────────────────────────
//
// The kernel's ``LockManager`` dispatches advisory-lock operations
// through this trait instead of holding a concrete
// ``ZoneConsensus<FullStateMachine>``. Two concrete impls live in the
// tree:
//
//   - ``kernel::locks::LocalLocks`` — mutates the shared
//     ``Arc<Mutex<LockState>>`` directly (pre-federation default,
//     single-node deployments).
//   - ``nexus_raft::federation::DistributedLocks`` — proposes a
//     ``Command::{Acquire,Release,Force,Extend}Lock`` through a raft
//     consensus node; apply writes into the shared ``LockState``.
//
// The trait lives in ``contracts`` because both kernel and raft crates
// depend on ``contracts`` already, and the trait avoids a cyclic
// dependency that would arise if kernel owned a raft type or raft
// owned a kernel trait.
//
// Errors use ``String`` rather than a crate-specific enum — both impls
// already translate their internal errors (``RaftError``, locked map
// corruption) into string form at the API boundary, and keeping the
// trait error type simple means contracts stays tier-neutral.
pub trait Locks: Send + Sync {
    /// Try to acquire a lock. Returns ``Ok(true)`` if the caller
    /// became (or already was) a holder, ``Ok(false)`` on conflict.
    ///
    /// `max_holders` parametrizes the lock shape: `1` is a mutex,
    /// `> 1` is a counting semaphore.
    fn acquire(
        &self,
        path: &str,
        lock_id: &str,
        max_holders: u32,
        ttl_secs: u32,
        holder_info: &str,
    ) -> Result<bool, String>;

    /// Acquire one exclusive seat, expiring stale hierarchy conflicts as
    /// part of the same decision. Replicated backends must use the versioned
    /// command. Backends without the exclusive transition must refuse.
    fn acquire_exclusive_lease(
        &self,
        _path: &str,
        _lock_id: &str,
        _ttl_secs: u32,
        _holder_info: &str,
    ) -> Result<bool, String> {
        Err("exclusive leases are unsupported by this lock backend".into())
    }

    /// Refresh only an existing, matching exclusive lease. Never fall back
    /// to an ordinary ID-only extend or to acquiring a new seat.
    fn renew_exclusive_lease(
        &self,
        _path: &str,
        _lock_id: &str,
        _ttl_secs: u32,
        _holder_info: &str,
    ) -> Result<bool, String> {
        Err("exclusive lease renewal is unsupported by this lock backend".into())
    }

    /// Release a specific holder. Returns ``Ok(true)`` if found.
    fn release(&self, path: &str, lock_id: &str) -> Result<bool, String>;

    /// Force-release ALL holders on ``path`` (admin override).
    fn force_release(&self, path: &str) -> Result<bool, String>;

    /// Extend a holder's TTL. Returns ``Ok(true)`` if extended.
    fn extend(&self, path: &str, lock_id: &str, ttl_secs: u32) -> Result<bool, String>;

    /// Read the full advisory lock record (or ``None`` if unlocked).
    /// Implementations should route through ``LockState::get_lock`` so
    /// expiry pruning is uniform across backends.
    fn get_lock(&self, path: &str) -> Option<LockInfo>;

    /// Enumerate locks under ``prefix``, capped at ``limit``.
    /// Implementations should route through ``LockState::list_locks``
    /// so expiry pruning is uniform across backends.
    fn list_locks(&self, prefix: &str, limit: usize) -> Vec<LockInfo>;

    /// Return the shared advisory state Arc this backend reads and
    /// writes against.
    ///
    /// ``LockManager::install_locks`` uses this to atomically swap the
    /// kernel's read-side state Arc together with the backend — the
    /// two MUST stay paired (every backend's reads/writes target its
    /// own state Arc). Exposing it on the trait lets the install path
    /// derive the new state Arc from the backend itself, removing a
    /// caller-side mismatch foot-gun where the caller would otherwise
    /// have to remember to pass the matching state Arc separately.
    fn shared_state_arc(&self) -> Arc<Mutex<LockState>>;
}

// ── Tests ───────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn acq(state: &mut LockState, path: &str, id: &str, max: u32, ttl: u32) -> LockAcquireResult {
        state.apply_acquire(path, id, max, ttl, "agent", 1000)
    }

    #[test]
    fn exclusive_lease_rejects_same_id_with_another_owner_or_shape() {
        for (capacity, owner) in [(2, "alice"), (1, "bob")] {
            let mut state = LockState::new();
            assert!(
                state
                    .apply_acquire("/seat", "a", capacity, 5, owner, 100)
                    .acquired
            );
            let before = state.get_lock("/seat");
            assert!(!state.holds_exclusive_lease("/seat", "a", "alice", 101));
            assert!(
                !state
                    .apply_exclusive_lease("/seat", "a", 60, "alice", 101)
                    .acquired
            );
            assert_eq!(state.get_lock("/seat"), before);
            // Preserve the legacy command's deterministic replay behaviour.
            let mut legacy = state.clone();
            assert!(
                legacy
                    .apply_acquire("/seat", "a", 1, 60, "alice", 101)
                    .acquired
            );
            assert_eq!(legacy.get_lock("/seat").unwrap().holders[0].expires_at, 161);
            assert!(
                state
                    .apply_exclusive_lease("/seat", "b", 60, "alice", 105)
                    .acquired
            );
            assert!(state.holds_exclusive_lease("/seat", "b", "alice", 105));
            assert!(!state.holds_exclusive_lease("/seat", "a", owner, 105));
        }
    }

    #[test]
    fn exclusive_lease_checks_the_whole_time_interval_and_exact_resource() {
        let mut state = LockState::new();
        for (path, id, ttl, now) in [
            ("", "a", 5, 100),
            ("/seat", "", 5, 100),
            ("/seat", "a", 0, 100),
            ("/seat", "a", 1, u64::MAX),
        ] {
            assert!(
                !state
                    .apply_exclusive_lease(path, id, ttl, "alice", now)
                    .acquired
            );
        }
        assert!(state.locks.is_empty());
        assert!(
            state
                .apply_exclusive_lease("/seat", "a", 5, "alice", 100)
                .acquired
        );
        let before = state.get_lock("/seat");
        assert!(
            !state
                .apply_exclusive_lease("/seat", "a", 60, "alice", 99)
                .acquired
        );
        assert!(
            !state
                .apply_exclusive_lease("/seat", "b", 60, "alice", 102)
                .acquired
        );
        assert_eq!(state.get_lock("/seat"), before);
        for now in [99, 105] {
            assert!(!state.holds_exclusive_lease("/seat", "a", "alice", now));
        }
        assert!(!state.holds_exclusive_lease("/other", "a", "alice", 101));
        assert!(state.holds_exclusive_lease("/seat", "a", "alice", 100));
        assert!(
            state
                .apply_exclusive_lease("/seat", "a", 5, "alice", 104)
                .acquired
        );
        assert!(state.holds_exclusive_lease("/seat", "a", "alice", 108));
        assert!(!state.apply_extend("/seat", "a", 60, 109));
        assert!(!state.holds_exclusive_lease("/seat", "a", "alice", 109));
    }

    #[test]
    fn exclusive_lease_expires_related_locks_at_the_boundary() {
        for (old, new) in [("/a", "/a/b"), ("/a/b", "/a")] {
            let mut state = LockState::new();
            assert!(state.apply_acquire(old, "old", 1, 5, "one", 100).acquired);
            assert!(
                !state
                    .apply_exclusive_lease(new, "new", 20, "two", 104)
                    .acquired
            );
            assert!(
                state
                    .apply_exclusive_lease(new, "new", 20, "two", 105)
                    .acquired
            );
            assert!(!state.apply_extend(old, "old", 60, 104));
            assert!(state.holds_exclusive_lease(new, "new", "two", 106));
        }
    }

    #[test]
    fn heartbeat_never_grants_a_missing_expired_or_replaced_seat() {
        let mut state = LockState::new();
        let renew = |s: &mut LockState, at| {
            s.renew_exclusive_lease("/seat", "a", 20, "alice", at)
                .acquired
        };
        assert!(!renew(&mut state, 99));
        assert!(state.locks.is_empty());
        assert!(
            state
                .apply_exclusive_lease("/seat", "a", 5, "alice", 100)
                .acquired
        );
        let before = state.get_lock("/seat");
        assert!(!renew(&mut state, 99));
        assert!(
            !state
                .renew_exclusive_lease("/seat", "a", 0, "alice", 101)
                .acquired
        );
        assert!(
            !state
                .renew_exclusive_lease("/seat", "a", 50, "bob", 101)
                .acquired
        );
        assert_eq!(state.get_lock("/seat"), before);
        assert!(renew(&mut state, 104));
        assert!(state.holds_exclusive_lease("/seat", "a", "alice", 123));
        assert!(!renew(&mut state, 124));
        assert!(
            state
                .apply_exclusive_lease("/seat", "b", 5, "alice", 124)
                .acquired
        );
        let replacement = state.get_lock("/seat");
        assert!(!renew(&mut state, 125));
        assert_eq!(state.get_lock("/seat"), replacement);
        assert!(state.apply_release("/seat", "b"));
        assert!(!renew(&mut state, 126));
        assert!(state.locks.is_empty());
        assert!(
            state
                .apply_acquire("/seat", "a", 2, 5, "alice", 127)
                .acquired
        );
        assert!(!renew(&mut state, 128));
        assert_eq!(state.get_lock("/seat").unwrap().holders[0].expires_at, 132);
    }

    #[test]
    fn cached_lease_cannot_outlive_the_first_legal_handoff() {
        let mut state = LockState::new();
        let started = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_millis(100_999);
        let mut grant = LeaseWindow::at(started, wall, 60);
        assert!(
            state
                .apply_exclusive_lease("/seat", "a", 60, "one", 100)
                .acquired
        );
        assert!(
            !state
                .apply_exclusive_lease("/seat", "b", 60, "two", 159)
                .acquired
        );
        assert!(
            state
                .apply_exclusive_lease("/seat", "b", 60, "two", 160)
                .acquired
        );
        let handoff = Duration::from_millis(59_001);
        assert!(grant
            .remaining_at(started + handoff, wall + handoff)
            .is_zero());
        assert!(!state.holds_exclusive_lease("/seat", "a", "one", 160));
        assert!(state.holds_exclusive_lease("/seat", "b", "two", 160));
    }

    #[test]
    fn cached_renewal_charges_transit_and_never_recovers_from_expiry() {
        let started = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let mut renewal = LeaseWindow::at(started, wall, 60);
        let delay = Duration::from_secs(49);
        assert_eq!(
            renewal.remaining_at(started + delay, wall + delay),
            Duration::from_secs(10)
        );
        let boundary = Duration::from_secs(59);
        assert!(renewal
            .remaining_at(started + boundary, wall + boundary)
            .is_zero());
        assert!(renewal.remaining_at(started, wall).is_zero());
        for ttl in [0, 1] {
            assert!(LeaseWindow::at(started, wall, ttl)
                .remaining_at(started, wall)
                .is_zero());
        }
    }

    #[test]
    fn suspended_or_rewound_client_cannot_reuse_a_cached_lease() {
        let started = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let expired = Duration::from_secs(60);
        for (now, observed) in [
            (started, wall + expired),
            (started + expired, wall),
            (started, wall - Duration::from_secs(1)),
        ] {
            let mut window = LeaseWindow::at(started, wall, 60);
            assert!(window.remaining_at(now, observed).is_zero());
            assert!(window.remaining_at(started, wall).is_zero());
        }
        let mut window = LeaseWindow::at(started, wall, 60);
        window.invalidate();
        assert!(window.remaining_at(started, wall).is_zero());
    }

    #[test]
    fn correcting_the_wall_clock_after_suspend_does_not_restore_spent_time() {
        let started = Instant::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let mut window = LeaseWindow::at(started, wall, 60);
        let second = Duration::from_secs(1);
        assert_eq!(
            window.remaining_at(started + second, wall + second * 55),
            second * 4
        );
        assert!(window
            .remaining_at(started + second * 2, wall + second * 3)
            .is_zero());
        assert!(window
            .remaining_at(started + second * 3, wall + second * 56)
            .is_zero());
    }

    #[test]
    fn occupancy_uses_the_same_expiry_second_as_acquisition() {
        let mut state = LockState::new();
        assert!(
            state
                .apply_acquire("/seat", "first", 1, 2, "first", 100)
                .acquired
        );
        assert_eq!(state.unexpired_holders("/seat", 101), 1);
        assert_eq!(state.unexpired_holders("/seat", 102), 0);
        assert!(state.get_lock("/seat").is_some());
        assert!(
            state
                .apply_acquire("/seat", "next", 1, 2, "next", 102)
                .acquired
        );
        assert_eq!(state.unexpired_holders("/seat", 102), 1);
    }

    #[test]
    fn mutex_blocks_second_acquire() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/a", "h1", 1, 60).acquired);
        assert!(!acq(&mut s, "/a", "h2", 1, 60).acquired);
    }

    #[test]
    fn semaphore_coexists_up_to_max() {
        let mut s = LockState::new();
        for id in ["r1", "r2", "r3"] {
            assert!(acq(&mut s, "/a", id, 3, 60).acquired);
        }
        assert!(!acq(&mut s, "/a", "r4", 3, 60).acquired);
    }

    #[test]
    fn idempotent_reacquire_same_holder() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/a", "h1", 1, 60).acquired);
        let second = acq(&mut s, "/a", "h1", 1, 60);
        assert!(second.acquired);
        assert_eq!(second.current_holders, 1);
    }

    #[test]
    fn capacity_mismatch_rejects() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/a", "r1", 3, 60).acquired);
        // Second acquire with a different max_holders is rejected.
        assert!(!acq(&mut s, "/a", "w1", 1, 60).acquired);
    }

    #[test]
    fn hierarchy_expiry_preserves_live_holders_and_unrelated_paths() {
        let mut s = LockState::new();
        assert!(s.apply_acquire("/a/b", "first", 2, 1, "", 100).acquired);
        assert!(s.apply_acquire("/a/b", "other", 2, 5, "", 100).acquired);
        assert!(s.apply_acquire("/ab", "sibling", 1, 1, "", 100).acquired);
        s.expire_hierarchy("/a", 101);
        assert!(!s.apply_acquire("/a", "parent", 1, 5, "", 101).acquired);
        assert_eq!(s.get_lock("/a/b").unwrap().holders.len(), 1);
        s.expire_hierarchy("/a", 105);
        assert!(s.apply_acquire("/a", "parent", 1, 5, "", 105).acquired);
        assert!(!s.apply_extend("/a/b", "other", 10, 104));
        assert!(s.get_lock("/ab").is_some());
        s.expire_hierarchy("/a/b/c", 110);
        assert!(s.apply_acquire("/a/b/c", "child", 1, 5, "", 110).acquired);
        assert!(s.get_lock("/a").is_none());
    }

    #[test]
    fn hierarchy_parent_blocks_child() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/folder", "h1", 1, 60).acquired);
        assert!(!acq(&mut s, "/folder/file", "h2", 1, 60).acquired);
        assert!(!acq(&mut s, "/folder/file", "h3", 2, 60).acquired);
    }

    #[test]
    fn hierarchy_child_blocks_parent() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/folder/file", "h1", 1, 60).acquired);
        assert!(!acq(&mut s, "/folder", "h2", 1, 60).acquired);
    }

    #[test]
    fn hierarchy_sibling_no_conflict() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/a/bc", "h1", 1, 60).acquired);
        // /a/b is a sibling (not ancestor or descendant) of /a/bc
        assert!(acq(&mut s, "/a/b", "h2", 1, 60).acquired);
    }

    #[test]
    fn release_removes_holder() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/a", "h1", 1, 60).acquired);
        assert!(s.apply_release("/a", "h1"));
        assert!(s.get_lock("/a").is_none());
    }

    #[test]
    fn force_release_drops_all_holders() {
        let mut s = LockState::new();
        assert!(acq(&mut s, "/a", "r1", 3, 60).acquired);
        assert!(acq(&mut s, "/a", "r2", 3, 60).acquired);
        assert!(s.apply_force_release("/a"));
        assert!(s.get_lock("/a").is_none());
    }

    #[test]
    fn extend_refreshes_ttl() {
        let mut s = LockState::new();
        s.apply_acquire("/a", "h1", 1, 1, "agent", 1000);
        let before = s.get_lock("/a").unwrap().holders[0].expires_at;
        assert!(s.apply_extend("/a", "h1", 3600, 1000));
        let after = s.get_lock("/a").unwrap().holders[0].expires_at;
        assert!(after > before);
    }

    #[test]
    fn expired_holder_auto_evicted_on_reacquire() {
        let mut s = LockState::new();
        // TTL=1 at t=1000 → expires at 1001
        s.apply_acquire("/a", "h1", 1, 1, "agent", 1000);
        // Another holder at t=1002 — the original should be pruned.
        let res = s.apply_acquire("/a", "h2", 1, 60, "agent", 1002);
        assert!(res.acquired);
        let lock = s.get_lock("/a").unwrap();
        assert_eq!(lock.holders.len(), 1);
        assert_eq!(lock.holders[0].lock_id, "h2");
    }

    #[test]
    fn list_locks_filters_by_prefix() {
        let mut s = LockState::new();
        acq(&mut s, "/ns/a", "h1", 1, 60);
        acq(&mut s, "/ns/b", "h2", 2, 60);
        acq(&mut s, "/other", "h3", 1, 60);
        assert_eq!(s.list_locks("/ns/", 10).len(), 2);
        assert_eq!(s.list_locks("/", 10).len(), 3);
    }

    #[test]
    fn clone_preserves_state() {
        let mut s = LockState::new();
        acq(&mut s, "/a", "h1", 1, 60);
        acq(&mut s, "/b", "r1", 3, 60);
        let copy = s.clone();
        assert_eq!(copy.get_lock("/a"), s.get_lock("/a"));
        assert_eq!(copy.get_lock("/b"), s.get_lock("/b"));
    }

    #[test]
    fn gc_prunes_expired_entries() {
        let mut s = LockState::new();
        s.apply_acquire("/a", "h1", 1, 1, "agent", 1000);
        s.gc_expired(2000);
        assert!(s.get_lock("/a").is_none());
    }
}
