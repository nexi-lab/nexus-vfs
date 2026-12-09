//! Full state-machine images. The original bincode image begins with the
//! metadata map length. A finite image cannot contain u64::MAX map entries.
use super::{LockState, Result, Snapshot, ZoneLockState};
use crate::raft::RaftError;
use contracts::lock_state::CommittedLockState;

const VERSIONED: [u8; 8] = u64::MAX.to_le_bytes();
const LEASE_IMAGE: &[u8; 8] = b"NXLEASE1";

impl<A> Snapshot<A> {
    pub(super) fn validate_raft_cut(&self, index: u64) -> Result<()> {
        if self.last_applied != index {
            return Err(RaftError::InvalidState(format!(
                "snapshot application index {} differs from Raft index {index}",
                self.last_applied
            )));
        }
        Ok(())
    }

    fn map_advisory<B>(self, f: impl FnOnce(A) -> B) -> Snapshot<B> {
        Snapshot {
            metadata: self.metadata,
            stream_entries: self.stream_entries,
            control_state: self.control_state,
            advisory: f(self.advisory),
            last_applied: self.last_applied,
        }
    }
}

impl Snapshot<ZoneLockState> {
    pub(super) fn encode(self) -> Result<Vec<u8>> {
        let mut snapshot = self;
        let state = std::mem::take(&mut snapshot.advisory);
        let snapshot = match state {
            ZoneLockState::WallClock(table) => {
                return Ok(bincode::serialize(&snapshot.map_advisory(|_| table))?)
            }
            ZoneLockState::Revisioned(table) => snapshot.map_advisory(|_| table),
        };
        let mut bytes = Vec::from(VERSIONED);
        bytes.extend_from_slice(LEASE_IMAGE);
        bincode::serialize_into(&mut bytes, &snapshot)?;
        Ok(bytes)
    }

    pub(super) fn decode(bytes: &[u8], lease_reader: bool) -> Result<Self> {
        let Some(versioned) = bytes.strip_prefix(&VERSIONED) else {
            let snapshot: Snapshot<LockState> = bincode::deserialize(bytes)?;
            return Ok(snapshot.map_advisory(ZoneLockState::WallClock));
        };
        let payload = versioned.strip_prefix(LEASE_IMAGE).ok_or_else(|| {
            RaftError::InvalidState("unsupported state-machine snapshot format".into())
        })?;
        if !lease_reader {
            return Err(RaftError::InvalidState(
                "snapshot requires an admitted advisory lease reader".into(),
            ));
        }
        use bincode::Options;
        let snapshot: Snapshot<CommittedLockState> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(payload)?;
        for row in snapshot
            .advisory
            .locks
            .values()
            .flat_map(|entry| &entry.holders)
        {
            if row
                .lease
                .is_some_and(|lease| lease.revision.get() > snapshot.last_applied)
            {
                return Err(RaftError::InvalidState(
                    "advisory grant revision exceeds snapshot index".into(),
                ));
            }
        }
        Ok(snapshot.map_advisory(ZoneLockState::Revisioned))
    }
}

impl super::FullStateMachine {
    pub(super) fn decode_advisory_image(
        &self,
        data: &[u8],
        lease_reader: bool,
    ) -> Result<Snapshot<ZoneLockState>> {
        let snapshot = Snapshot::decode(data, lease_reader)?;
        if matches!(snapshot.advisory, ZoneLockState::WallClock(_))
            && matches!(*self.advisory.lock(), ZoneLockState::Revisioned(_))
        {
            return Err(RaftError::InvalidState(
                "snapshot cannot downgrade active advisory leases".into(),
            ));
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{Command, FullStateMachine, StateMachine};
    use crate::storage::RedbStore;
    use contracts::lock_state::AppliedLease;
    use std::{collections::HashMap, num::NonZeroU64};

    #[test]
    fn legacy_image_keeps_exact_bytes_across_the_shared_table_boundary() {
        // Independently serialize the five original fields in their published order.
        let mut rows = LockState::new();
        rows.apply_acquire("/work", "first", 2, 17, "agent", 1000);
        rows.apply_acquire("/work", "second", 2, 30, "other", 1002);
        let bytes = bincode::serialize(&(
            HashMap::from([("/metadata", vec![1u8, 2])]),
            HashMap::from([("stream", vec![3u8])]),
            HashMap::from([("owner", vec![4u8])]),
            &rows,
            9u64,
        ))
        .unwrap();
        let restored = Snapshot::decode(&bytes, false).unwrap();
        assert_eq!(restored.advisory.get_lock("/work"), rows.get_lock("/work"));
        assert_eq!(restored.encode().unwrap(), bytes);
    }

    #[test]
    fn invalid_or_older_image_preserves_the_live_table_and_metadata() {
        let store = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&store).unwrap();
        state
            .apply(
                1,
                &Command::SetMetadata {
                    key: "/live".into(),
                    value: vec![9],
                },
            )
            .unwrap();
        let legacy = state.snapshot().unwrap();
        let handle = std::sync::Arc::clone(&state.advisory);
        let mut table = CommittedLockState::default();
        table.acquire_committed(
            "/live",
            "a",
            1,
            "worker",
            100,
            AppliedLease {
                revision: NonZeroU64::new(1).unwrap(),
                duration_secs: 10,
            },
        );
        *handle.lock() = ZoneLockState::Revisioned(table);
        let active = state.snapshot().unwrap();
        assert!(Snapshot::decode(&active, false).is_err());
        let mut trailing = active.clone();
        trailing.push(0);
        let mut unknown = active.clone();
        unknown[15] = b'2';
        let mut beyond_cut = active.clone();
        let len = beyond_cut.len();
        beyond_cut[len - 8..].copy_from_slice(&0u64.to_le_bytes());
        for invalid in [&legacy, &trailing, &unknown, &beyond_cut] {
            assert!(state.restore_snapshot(invalid).is_err());
            assert_eq!(state.last_applied_index(), 1);
            assert_eq!(state.get_metadata("/live").unwrap(), Some(vec![9]));
            assert_eq!(
                handle.lock().get_lock("/live").unwrap().holders[0].lock_id,
                "a"
            );
        }
        state.restore_snapshot(&active).unwrap();
        assert!(std::sync::Arc::ptr_eq(&handle, &state.advisory));
        assert_eq!(state.snapshot().unwrap(), active);
    }
}
