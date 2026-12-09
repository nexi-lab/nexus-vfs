//! Advisory grants identified by the log position of their last successful mutation.
use super::{GrantStamp, HolderInfo, HolderTable, LockAcquireResult, LockState, PathHolders};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedLease {
    pub revision: NonZeroU64,
    pub duration_secs: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommittedHolder {
    info: HolderInfo,
    /// An inherited wall-clock grant has no recorded revision or last duration.
    pub lease: Option<AppliedLease>,
}

impl AsRef<HolderInfo> for CommittedHolder {
    fn as_ref(&self) -> &HolderInfo {
        &self.info
    }
}

impl GrantStamp<CommittedHolder> for AppliedLease {
    const STRICT_ROOT: bool = true;

    fn duration(self) -> u32 {
        self.duration_secs
    }

    fn live(row: &CommittedHolder, now: u64) -> bool {
        row.lease.is_some() || row.info.expires_at > now
    }

    fn grant(self, info: HolderInfo) -> CommittedHolder {
        CommittedHolder {
            info,
            lease: Some(self),
        }
    }

    fn renew(self, row: &mut CommittedHolder, expires_at: u64) {
        row.info.expires_at = expires_at;
        row.lease = Some(self);
    }
}

pub type CommittedLockState = HolderTable<CommittedHolder>;

impl From<LockState> for CommittedLockState {
    fn from(old: LockState) -> Self {
        let locks = old
            .locks
            .into_iter()
            .map(|(path, entry)| {
                let holders = entry
                    .holders
                    .into_iter()
                    .map(|info| CommittedHolder { info, lease: None })
                    .collect();
                (
                    path,
                    PathHolders {
                        max_holders: entry.max_holders,
                        holders,
                    },
                )
            })
            .collect();
        Self { locks }
    }
}

impl CommittedLockState {
    /// `now_secs` is replicated wall time for presentation and inherited rows.
    /// A revisioned grant remains occupied until release or committed expiry.
    pub fn acquire_committed(
        &mut self,
        path: &str,
        lock_id: &str,
        max_holders: u32,
        holder_info: &str,
        now_secs: u64,
        lease: AppliedLease,
    ) -> LockAcquireResult {
        if max_holders == 0 {
            return self.locks.get(path).map_or_else(
                || Self::empty_result(0),
                |entry| Self::to_result(entry, false),
            );
        }
        self.acquire_with(path, lock_id, max_holders, holder_info, now_secs, lease)
    }

    pub fn extend_committed(
        &mut self,
        path: &str,
        lock_id: &str,
        now_secs: u64,
        lease: AppliedLease,
    ) -> bool {
        self.extend_with(path, lock_id, now_secs, lease)
    }

    /// Apply an expiry proposal only if this is still the grant that became due.
    pub fn expire_committed(&mut self, path: &str, lock_id: &str, revision: NonZeroU64) -> bool {
        self.remove_holder(path, |h| {
            h.info.lock_id == lock_id && h.lease.is_some_and(|lease| lease.revision == revision)
        })
    }

    pub fn expire_inherited_wall_grant(
        &mut self,
        path: &str,
        lock_id: &str,
        now_secs: u64,
    ) -> bool {
        self.remove_holder(path, |h| {
            h.info.lock_id == lock_id && !AppliedLease::live(h, now_secs)
        })
    }
}
