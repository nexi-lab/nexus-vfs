//! Physical identity for a newly founded, format-compatible volume.
use super::{control_key, mount_rows::Rows, Command, FullStateMachine, Result, SnapshotView};
use crate::raft::RaftError;
use redb::ReadableTable;

/// A physical volume can acquire a grant ledger while retaining its original ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VolumeIdentity {
    Identified([u8; 16]),
    MountTarget([u8; 16]),
}

impl VolumeIdentity {
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn id(self) -> [u8; 16] {
        match self {
            Self::Identified(id) | Self::MountTarget(id) => id,
        }
    }
}

const NAMESPACE: &str = "zone-volume";
const ID: &str = "id";

#[cfg(any(feature = "consensus", test))]
pub(crate) fn found(id: [u8; 16]) -> Command {
    Command::PutControlState {
        namespace: NAMESPACE.into(),
        key: ID.into(),
        value: id.into(),
        if_absent: true,
    }
}

pub(in crate::raft) fn writes(command: &Command) -> bool {
    matches!(command,
        Command::PutControlState { namespace, .. } | Command::DeleteControlState { namespace, .. }
        if namespace == NAMESPACE)
}

fn decode(bytes: &[u8]) -> Result<[u8; 16]> {
    let id: [u8; 16] = bytes
        .try_into()
        .map_err(|_| RaftError::InvalidState("invalid volume identity length".into()))?;
    if id == [0; 16] {
        return Err(RaftError::InvalidState("empty volume identity".into()));
    }
    Ok(id)
}

pub(super) fn is_founder_entry(index: u64, command: &Command) -> bool {
    index == 2
        && matches!(command, Command::PutControlState {
        namespace, key, value, if_absent: true
    } if namespace == NAMESPACE && key == ID && decode(value).is_ok())
}

fn key() -> Vec<u8> {
    control_key(NAMESPACE, ID)
}

pub(super) fn founding_id_in(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<Option<[u8; 16]>> {
    rows.get(key().as_slice())
        .map_err(super::mount_rows::failed)?
        .map(|row| decode(row.value()))
        .transpose()
}

/// The physical target and its open state at one captured namespace revision.
#[cfg(all(feature = "grpc", has_protos))]
pub(super) fn physical_state_in(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<Option<([u8; 16], bool)>> {
    match (
        super::mount_references::target_state_in(rows)?,
        founding_id_in(rows)?,
    ) {
        (Some(_), Some(_)) => Err(RaftError::InvalidState(
            "two volume identities in the target backup".into(),
        )),
        (Some(state), None) => Ok(Some(state)),
        (None, founding) => Ok(founding.map(|id| (id, true))),
    }
}

pub(super) fn consume(rows: &mut Rows<'_>, expected: [u8; 16]) -> Result<bool> {
    let id = founding_id_in(rows)?;
    if id.is_some_and(|id| id != expected) {
        return Ok(false);
    }
    if id.is_some() {
        rows.remove(key().as_slice())
            .map_err(super::mount_rows::failed)?;
    }
    Ok(true)
}

impl FullStateMachine {
    pub(super) fn founding_volume(&self) -> Result<Option<[u8; 16]>> {
        self.get_control_state(NAMESPACE, ID)?
            .as_deref()
            .map(decode)
            .transpose()
    }

    pub(super) fn validate_volume_snapshot(
        &self,
        image: &SnapshotView<'_>,
        native: Option<[u8; 16]>,
        original_enrolled: bool,
    ) -> Result<Option<[u8; 16]>> {
        let key = String::from_utf8(key()).map_err(|e| RaftError::InvalidState(e.to_string()))?;
        let staged = image
            .control_state
            .get(&key)
            .map(|row| decode(row))
            .transpose()?;
        if native.is_some() && staged.is_some() {
            return Err(RaftError::InvalidState(
                "snapshot contains two volume identities".into(),
            ));
        }
        if let Some(current) = self.founding_volume()? {
            if Some(current) != native.or(staged) {
                return Err(RaftError::InvalidState(
                    "snapshot replaces the founding volume".into(),
                ));
            }
            if native.is_some() && !original_enrolled {
                return Err(RaftError::InvalidState(
                    "snapshot lacks original mount enrollment for the existing volume".into(),
                ));
            }
        }
        Ok(staged)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn physical_volume_id(&self) -> Result<Option<[u8; 16]>> {
        Ok(self.volume_identity()?.map(VolumeIdentity::id))
    }

    pub(crate) fn volume_identity(&self) -> Result<Option<VolumeIdentity>> {
        if let Some(id) = self.mount_reference_target()? {
            return Ok(Some(VolumeIdentity::MountTarget(id)));
        }
        Ok(self.founding_volume()?.map(VolumeIdentity::Identified))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::state_machine::Snapshot;
    use crate::raft::{CommandResult, StateMachine};
    use crate::storage::RedbStore;

    #[test]
    fn snapshot_and_reopen_preserve_the_founding_identity() {
        let source = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&source).unwrap();
        let original = [1; 16];
        sm.apply(2, &found(original)).unwrap();
        assert_eq!(
            sm.volume_identity().unwrap(),
            Some(VolumeIdentity::Identified(original))
        );
        let cut = sm.snapshot().unwrap();
        let dst = RedbStore::open_temporary().unwrap();
        let mut restored = FullStateMachine::new(&dst).unwrap();
        restored.restore_snapshot(&cut).unwrap();
        drop(restored);
        let mut restored = FullStateMachine::new(&dst).unwrap();
        assert_eq!(restored.founding_volume().unwrap(), Some(original));
        assert!(restored.mount_reference_target().unwrap().is_none());

        let key = String::from_utf8(key()).unwrap();
        for replacement in [None, Some(vec![2; 16]), Some(vec![0; 16]), Some(vec![1])] {
            let mut other = Snapshot::<Vec<u8>>::decode(&cut).unwrap();
            other.last_applied += 1;
            if let Some(row) = replacement {
                other.control_state.insert(key.clone(), row);
            } else {
                other.control_state.remove(&key);
            }
            assert!(restored.restore_snapshot(&other.encode().unwrap()).is_err());
        }
        let delete = Command::DeleteControlState {
            namespace: NAMESPACE.into(),
            key: ID.into(),
        };
        assert!(restored.apply_local(&delete).is_err());
        assert!(matches!(
            restored.apply(3, &delete).unwrap(),
            CommandResult::Error(_)
        ));
        assert_eq!(
            restored.volume_identity().unwrap(),
            Some(VolumeIdentity::Identified(original))
        );
    }
}
