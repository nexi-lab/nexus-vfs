use super::{Snapshot, SnapshotView};
use crate::raft::{RaftError, Result};
use bincode::Options;
use std::collections::BTreeMap;

pub(super) type Rows<V> = BTreeMap<Vec<u8>, V>;

// The legacy header would declare one metadata key containing one invalid UTF-8
// byte. Every legacy reader rejects it before it can install a partial image.
const SENTINEL: &[u8] = b"\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\xff";
const FILE_VERSION: u8 = 7;

pub(super) fn storage_error(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("file snapshot: {error}"))
}

#[cfg(feature = "consensus")]
pub(crate) fn file_snapshot_image(image: &[u8]) -> bool {
    image.starts_with(SENTINEL)
}

impl<V: serde::Serialize> Snapshot<V> {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        if self.file_versions.is_empty() {
            return Ok(bincode::serialize(self)?);
        }
        super::file_format::require_file_codec()?;
        let mut image = SENTINEL.to_vec();
        image.push(FILE_VERSION);
        bincode::serialize_into(&mut image, &(self, &self.file_versions))?;
        Ok(image)
    }
}

impl<'image> SnapshotView<'image> {
    pub(super) fn decode(image: &'image [u8]) -> Result<Self> {
        let Some(versioned) = image.strip_prefix(SENTINEL) else {
            return Ok(bincode::deserialize(image)?);
        };
        super::file_format::require_file_codec()?;
        let Some((&FILE_VERSION, contents)) = versioned.split_first() else {
            return Err(storage_error("unsupported file snapshot version"));
        };
        let (mut snapshot, rows): (Self, Rows<&[u8]>) = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(contents.len() as u64)
            .reject_trailing_bytes()
            .deserialize(contents)?;
        if rows.get(super::file_format::FILE_FORMAT).copied() != Some([1u8].as_slice()) {
            return Err(storage_error(
                "file snapshot has no supported format declaration",
            ));
        }
        snapshot.file_versions = rows;
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "grpc", has_protos))]
    use crate::raft::state_machine::{file_versions::Operation, CommandResult};
    use crate::raft::state_machine::{Command, FullStateMachine, StateMachine};
    use crate::storage::RedbStore;

    #[cfg(not(all(feature = "grpc", has_protos)))]
    #[test]
    fn incompatible_file_snapshot_and_log_preserve_the_application() {
        let store = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&store).unwrap();
        state.apply(1, &Command::Noop).unwrap();
        let before = state.snapshot().unwrap();
        let snapshot = SnapshotView::decode(&before).unwrap();
        let rows = Rows::from([(super::super::file_format::FILE_FORMAT.to_vec(), vec![1])]);
        let mut image = SENTINEL.to_vec();
        image.push(FILE_VERSION);
        bincode::serialize_into(&mut image, &(snapshot, rows)).unwrap();
        for error in [
            state.restore_snapshot(&image).unwrap_err(),
            state.apply(2, &Command::EnableFileFormat).unwrap_err(),
            state
                .apply(
                    2,
                    &Command::FileVersion(super::super::file_format::Operation::Start(vec![42])),
                )
                .unwrap_err(),
        ] {
            assert!(error.to_string().contains("file metadata codec"));
            assert_eq!(state.last_applied_index(), 1);
            assert_eq!(state.snapshot().unwrap(), before);
        }
    }

    #[test]
    #[cfg(all(feature = "grpc", has_protos))]
    fn original_and_versioned_images_replace_state_atomically() {
        let db = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        let legacy = state.snapshot().unwrap();
        assert!(bincode::deserialize::<SnapshotView<'_>>(&legacy).is_ok());
        {
            let txn = db.raw().begin_write().unwrap();
            state.enable_file_format(&txn).unwrap();
            txn.commit().unwrap();
        }
        let digest = crate::raft::file_versions::ImportManifest::default().digest();
        assert!(matches!(
            state
                .apply(
                    1,
                    &Command::FileVersion(Operation::activate_publication(digest))
                )
                .unwrap(),
            CommandResult::Success
        ));
        assert!(matches!(
            state
                .apply(2, &Command::FileVersion(Operation::Start(vec![42])))
                .unwrap(),
            CommandResult::Value(_)
        ));
        let image = state.snapshot().unwrap();
        assert!(bincode::deserialize::<SnapshotView<'_>>(&image).is_err());
        let expected = SnapshotView::decode(&image).unwrap().file_versions;
        assert_eq!(expected.len(), 4);
        // The existing version-7 file table reader owns each byte vector.
        let contents = &image[SENTINEL.len() + 1..];
        let (header, owned_rows): (SnapshotView<'_>, Rows<Vec<u8>>) =
            bincode::deserialize(contents).unwrap();
        assert_eq!(owned_rows.len(), expected.len());
        for (key, value) in &owned_rows {
            assert_eq!(expected.get(key).copied(), Some(value.as_slice()));
        }
        let mut existing_image = image[..SENTINEL.len() + 1].to_vec();
        bincode::serialize_into(&mut existing_image, &(header, owned_rows)).unwrap();
        state.restore_snapshot(&existing_image).unwrap();
        let truncated = &image[..image.len() - 1];
        assert!(state.restore_snapshot(truncated).is_err());
        for version in [1, 2, 3, 4, 5, 6, FILE_VERSION + 1] {
            let mut unsupported = image.clone();
            unsupported[SENTINEL.len()] = version;
            assert!(state.restore_snapshot(&unsupported).is_err());
        }
        assert_eq!(
            SnapshotView::decode(&state.snapshot().unwrap())
                .unwrap()
                .file_versions,
            expected
        );
        assert_eq!(state.last_applied_index(), 2);
        state.restore_snapshot(&legacy).unwrap();
        assert!(SnapshotView::decode(&state.snapshot().unwrap())
            .unwrap()
            .file_versions
            .is_empty());
        assert_eq!(state.last_applied_index(), 0);
        state.restore_snapshot(&image).unwrap();
        assert_eq!(
            SnapshotView::decode(&state.snapshot().unwrap())
                .unwrap()
                .file_versions,
            expected
        );
        assert_eq!(state.last_applied_index(), 2);
    }

    #[cfg(all(feature = "grpc", has_protos))]
    #[test]
    fn stored_snapshot_cannot_remove_the_format_at_the_current_or_a_later_index() {
        use crate::raft::MembershipPolicy;
        let db = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        state.apply(1, &Command::EnableFileFormat).unwrap();
        let original = state.snapshot().unwrap();
        let legacy_db = RedbStore::open_temporary().unwrap();
        let mut legacy = FullStateMachine::new(&legacy_db).unwrap();
        for index in [1, 2] {
            legacy.apply(index, &Command::Noop).unwrap();
            let mut incoming = raft::eraftpb::Snapshot::default();
            incoming.mut_metadata().index = index;
            incoming.data = legacy.snapshot().unwrap().into();
            let error = state
                .recover_snapshot(
                    &incoming,
                    MembershipPolicy::Managed,
                    crate::raft::StorageReaders::default(),
                )
                .unwrap_err();
            assert!(error
                .to_string()
                .contains("drops the committed file format"));
            assert_eq!(state.snapshot().unwrap(), original);
        }
        let mut versioned = raft::eraftpb::Snapshot::default();
        versioned.mut_metadata().index = 1;
        versioned.data = original.clone().into();
        state
            .recover_snapshot(
                &versioned,
                MembershipPolicy::Managed,
                crate::raft::StorageReaders::default(),
            )
            .unwrap();
        assert_eq!(state.snapshot().unwrap(), original);
    }
}
