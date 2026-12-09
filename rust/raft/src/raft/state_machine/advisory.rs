//! Zone-local advisory state. Mount readers retain the same handle across image installs.
use contracts::lock_state::{
    AppliedLease, CommittedLockState, LockAcquireResult, LockInfo, LockState,
};

#[derive(Clone, Debug)]
pub(super) enum ZoneLockState {
    WallClock(LockState),
    Revisioned(CommittedLockState),
}

impl Default for ZoneLockState {
    fn default() -> Self {
        Self::WallClock(LockState::default())
    }
}

impl ZoneLockState {
    pub(super) fn get_lock(&self, path: &str) -> Option<LockInfo> {
        match self {
            Self::WallClock(s) => s.get_lock(path),
            Self::Revisioned(s) => s.get_lock(path),
        }
    }
    pub(super) fn list_locks(&self, prefix: &str, limit: usize) -> Vec<LockInfo> {
        match self {
            Self::WallClock(s) => s.list_locks(prefix, limit),
            Self::Revisioned(s) => s.list_locks(prefix, limit),
        }
    }
    pub(super) fn apply_release(&mut self, path: &str, id: &str) -> bool {
        match self {
            Self::WallClock(s) => s.apply_release(path, id),
            Self::Revisioned(s) => s.apply_release(path, id),
        }
    }
    pub(super) fn apply_force_release(&mut self, path: &str) -> bool {
        match self {
            Self::WallClock(s) => s.apply_force_release(path),
            Self::Revisioned(s) => s.apply_force_release(path),
        }
    }
    pub(super) fn acquire_at(
        &mut self,
        path: &str,
        id: &str,
        capacity: u32,
        holder: &str,
        now: u64,
        lease: AppliedLease,
    ) -> LockAcquireResult {
        match self {
            Self::WallClock(s) => {
                s.apply_acquire(path, id, capacity, lease.duration_secs, holder, now)
            }
            Self::Revisioned(s) => s.acquire_committed(path, id, capacity, holder, now, lease),
        }
    }
    pub(super) fn extend_at(
        &mut self,
        path: &str,
        id: &str,
        now: u64,
        lease: AppliedLease,
    ) -> bool {
        match self {
            Self::WallClock(s) => s.apply_extend(path, id, lease.duration_secs, now),
            Self::Revisioned(s) => s.extend_committed(path, id, now, lease),
        }
    }
}

/// Read view of the applied advisory grants on this replica. The same view
/// follows snapshot installation and subsequent committed mutations.
#[derive(Clone)]
pub struct ZoneLockView(pub(super) std::sync::Arc<parking_lot::Mutex<ZoneLockState>>);

impl ZoneLockView {
    pub fn get_lock(&self, path: &str) -> Option<LockInfo> {
        self.0.lock().get_lock(path)
    }
    pub fn list_locks(&self, prefix: &str, limit: usize) -> Vec<LockInfo> {
        self.0.lock().list_locks(prefix, limit)
    }
}
