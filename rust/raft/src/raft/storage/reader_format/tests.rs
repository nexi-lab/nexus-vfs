use super::*;
use raft::GetEntriesContext;

fn entries(start: u64, end: u64) -> Vec<Entry> {
    (start..end)
        .map(|index| Entry {
            index,
            term: 2,
            ..Default::default()
        })
        .collect()
}

fn snapshot(index: u64) -> Snapshot {
    let mut result = Snapshot::default();
    result.mut_metadata().index = index;
    result.mut_metadata().term = 2;
    result.mut_metadata().mut_conf_state().voters = vec![1, 2];
    result
}

fn rows(tree: &RedbTree) -> Vec<(Vec<u8>, Vec<u8>)> {
    tree.iter().map(|row| row.unwrap()).collect()
}

#[test]
fn upgrade_and_reopen_preserve_log_membership_and_hard_state() {
    let directory = tempfile::tempdir().unwrap();
    let storage = RaftStorage::open(directory.path()).unwrap();
    storage.write(LogWrite::entries(&entries(1, 4))).unwrap();
    storage
        .write(LogWrite::hard_state(&HardState {
            term: 2,
            vote: 1,
            commit: 2,
            ..Default::default()
        }))
        .unwrap();
    storage
        .write(LogWrite::conf_state(
            &snapshot(2).take_metadata().take_conf_state(),
        ))
        .unwrap();
    let original_state = storage.initial_state_impl().unwrap();
    let original_log = rows(&storage.entries);
    assert!(!storage.replica_control_reader_required().unwrap());
    assert_eq!(
        storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap(),
        1u64.to_be_bytes()
    );
    storage.prepare_replica_control_reader().unwrap();
    let upgraded = rows(&storage.state);
    storage.prepare_replica_control_reader().unwrap();
    assert_eq!(
        rows(&storage.state),
        upgraded,
        "preparation must be idempotent"
    );
    drop(storage);

    let reopened = RaftStorage::open(directory.path()).unwrap();
    assert!(reopened.replica_control_reader_required().unwrap());
    assert_eq!(reopened.first_index_impl().unwrap(), 1);
    assert_eq!(reopened.last_index_impl().unwrap(), 3);
    let state = reopened.initial_state_impl().unwrap();
    assert_eq!(state.hard_state, original_state.hard_state);
    assert_eq!(state.conf_state, original_state.conf_state);
    assert_eq!(rows(&reopened.entries), original_log);
    assert_eq!(rows(&reopened.state), upgraded);
}

#[test]
fn replacement_compaction_and_snapshots_preserve_reader_requirement() {
    let directory = tempfile::tempdir().unwrap();
    let storage = RaftStorage::open(directory.path()).unwrap();
    storage.prepare_replica_control_reader().unwrap();
    storage.write(LogWrite::entries(&entries(1, 7))).unwrap();
    storage
        .write(LogWrite::hard_state(&HardState {
            term: 2,
            vote: 1,
            commit: 3,
            ..Default::default()
        }))
        .unwrap();
    storage.write(LogWrite::entries(&entries(4, 6))).unwrap();
    assert_eq!(storage.last_index_impl().unwrap(), 5);
    storage.compact(&snapshot(3), 4).unwrap();
    assert!(storage.replica_control_reader_required().unwrap());
    assert_eq!(storage.first_index_impl().unwrap(), 4);
    assert_eq!(
        storage
            .entries(4, 6, None, GetEntriesContext::empty(false))
            .unwrap(),
        entries(4, 6)
    );
    storage.apply_snapshot(&snapshot(8)).unwrap();
    storage.write(LogWrite::entries(&entries(9, 11))).unwrap();
    assert_eq!(storage.first_index_impl().unwrap(), 9);
    assert_eq!(storage.last_index_impl().unwrap(), 10);
    let expected_state = storage.initial_state_impl().unwrap();
    assert_eq!(expected_state.hard_state.commit, 8);
    assert_eq!(expected_state.hard_state.vote, 1);
    drop(storage);

    let reopened = RaftStorage::open(directory.path()).unwrap();
    assert!(reopened.replica_control_reader_required().unwrap());
    assert_eq!(reopened.first_index_impl().unwrap(), 9);
    let state = reopened.initial_state_impl().unwrap();
    assert_eq!(state.hard_state, expected_state.hard_state);
    assert_eq!(state.conf_state, expected_state.conf_state);
    assert_eq!(reopened.snapshot(0, 1).unwrap(), snapshot(8));
}

#[test]
fn ordinary_snapshot_and_compaction_keep_the_original_index_encoding() {
    let directory = tempfile::tempdir().unwrap();
    let storage = RaftStorage::open(directory.path()).unwrap();
    storage.write(LogWrite::entries(&entries(1, 4))).unwrap();
    storage.compact(&snapshot(2), 3).unwrap();
    assert_eq!(
        storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap(),
        3u64.to_be_bytes()
    );
    storage.apply_snapshot(&snapshot(8)).unwrap();
    assert_eq!(
        storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap(),
        9u64.to_be_bytes()
    );
    assert!(!storage.replica_control_reader_required().unwrap());
}

#[test]
fn unknown_reader_format_cannot_be_reopened_or_replaced_by_snapshot() {
    let index = 1u64.to_be_bytes();
    for unknown in [
        [b"NXRIDX02".as_slice(), &index].concat(),
        [b"NXRFMT01".as_slice(), &[FILE_BODIES as u8], &index].concat(),
        [b"NXRFMT02".as_slice(), &[FILE_BODIES as u8], &index].concat(),
        [b"NXRFMT03".as_slice(), &[FILE_BODIES as u8], &index].concat(),
        [b"NXRFMT04".as_slice(), &[FILE_BODIES as u8], &index].concat(),
        [b"NXRFMT05".as_slice(), &[FILE_BODIES as u8], &index].concat(),
        [b"NXRFMT06".as_slice(), &[FILE_BODIES as u8], &index].concat(),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let storage = RaftStorage::open(directory.path()).unwrap();
        storage.write(LogWrite::entries(&entries(1, 4))).unwrap();
        storage.state.set(KEY_FIRST_INDEX, &unknown).unwrap();
        let before = (rows(&storage.state), rows(&storage.entries));
        for result in [
            storage.prepare_replica_control_reader(),
            storage.prepare_file_reader(),
            storage.apply_snapshot(&snapshot(8)),
            storage.compact(&snapshot(2), 3),
        ] {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("unsupported Raft log-boundary format"));
            assert_eq!((rows(&storage.state), rows(&storage.entries)), before);
        }
        drop(storage);
        let error = match RaftStorage::open(directory.path()) {
            Ok(_) => panic!("an unknown reader format was admitted"),
            Err(error) => error,
        };
        assert!(error
            .to_string()
            .contains("unsupported Raft log-boundary format"));
        let store = RedbStore::open(directory.path().join("raft.redb")).unwrap();
        assert_eq!(
            (
                rows(&store.tree(TREE_STATE).unwrap()),
                rows(&store.tree(TREE_ENTRIES).unwrap())
            ),
            before
        );
    }
}

#[test]
fn file_floor_is_independent_and_survives_compaction_snapshot_and_reopen() {
    for control_first in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let storage = RaftStorage::open(directory.path()).unwrap();
        storage.write(LogWrite::entries(&entries(1, 7))).unwrap();
        if control_first {
            storage.prepare_replica_control_reader().unwrap();
        }
        storage.prepare_file_reader().unwrap();
        assert_eq!(
            storage.replica_control_reader_required().unwrap(),
            control_first
        );
        let assert_floor = |storage: &RaftStorage, expected| {
            let raw = storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap();
            assert_eq!(
                LogBoundary::decode(Some(&raw)).unwrap().requirements,
                expected
            );
        };
        if !control_first {
            assert_floor(&storage, FILE_BODIES);
            storage.prepare_replica_control_reader().unwrap();
        }
        storage.prepare_file_reader().unwrap();
        assert_floor(&storage, BOTH);
        storage.compact(&snapshot(2), 3).unwrap();
        assert_floor(&storage, BOTH);
        storage.apply_snapshot(&snapshot(8)).unwrap();
        assert_floor(&storage, BOTH);
        drop(storage);
        let reopened = RaftStorage::open(directory.path()).unwrap();
        assert_floor(&reopened, BOTH);
    }
}

#[test]
fn mount_reader_floor_survives_compaction_snapshot_and_reopen_in_every_combination() {
    for other in [0, REPLICA_CONTROL, FILE_BODIES, BOTH] {
        for mount_first in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let storage = RaftStorage::open(directory.path()).unwrap();
            storage.write(LogWrite::entries(&entries(1, 5))).unwrap();
            if mount_first {
                storage
                    .prepare_member_reader(MemberReader::MountReferences)
                    .unwrap();
            }
            if other & REPLICA_CONTROL != 0 {
                storage.prepare_replica_control_reader().unwrap();
            }
            if other & FILE_BODIES != 0 {
                storage.prepare_file_reader().unwrap();
            }
            storage
                .prepare_member_reader(MemberReader::MountReferences)
                .unwrap();
            storage.compact(&snapshot(3), 4).unwrap();
            storage.apply_snapshot(&snapshot(8)).unwrap();
            drop(storage);
            let reopened = RaftStorage::open(directory.path()).unwrap();
            assert!(reopened.mount_reference_reader_required().unwrap());
            assert_eq!(
                reopened.file_reader_required().unwrap(),
                other & FILE_BODIES != 0
            );
            assert_eq!(
                reopened.replica_control_reader_required().unwrap(),
                other & REPLICA_CONTROL != 0
            );
            assert_eq!(reopened.first_index_impl().unwrap(), 9);
        }
    }
}

#[test]
fn observing_a_v1_mount_store_preserves_its_encoding_until_explicit_preparation() {
    let dir = tempfile::tempdir().unwrap();
    let index = 1u64.to_be_bytes();
    let previous = [b"NXRMNT01\x04".as_slice(), &index].concat();
    let storage = RaftStorage::open(dir.path()).unwrap();
    storage.state.set(KEY_FIRST_INDEX, &previous).unwrap();
    drop(storage);

    let storage = RaftStorage::open(dir.path()).unwrap();
    let reader = MemberReader::MountReferences;
    assert!(storage.mount_reference_reader_required().unwrap());
    assert_eq!(storage.membership_reader_baseline().unwrap(), reader as u16);
    assert_eq!(
        storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap(),
        previous
    );

    storage.prepare_local_reader(reader).unwrap();
    drop(storage);
    let storage = RaftStorage::open(dir.path()).unwrap();
    assert_eq!(storage.membership_reader_baseline().unwrap(), reader as u16);
    assert_eq!(
        storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap(),
        [b"NXRMEM01\x04\x04".as_slice(), &index].concat()
    );
}

#[test]
fn local_reader_preparation_preserves_prior_membership_floors_through_compaction_and_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let storage = RaftStorage::open(directory.path()).unwrap();
    storage.prepare_file_reader().unwrap();
    storage
        .prepare_local_reader(MemberReader::MountReferences)
        .unwrap();
    assert_eq!(
        storage.membership_reader_baseline().unwrap(),
        MemberReader::Files as u16
    );
    storage
        .prepare_local_reader(MemberReader::MountReferences)
        .unwrap();
    storage.write(LogWrite::entries(&entries(1, 5))).unwrap();
    storage.compact(&snapshot(2), 3).unwrap();
    assert_eq!(storage.first_index_impl().unwrap(), 3);
    storage.apply_snapshot(&snapshot(4)).unwrap();
    drop(storage);
    let reopened = RaftStorage::open(directory.path()).unwrap();
    assert_eq!(reopened.first_index_impl().unwrap(), 5);
    assert_eq!(
        reopened.membership_reader_baseline().unwrap(),
        MemberReader::Files as u16
    );
    assert!(reopened.mount_reference_reader_required().unwrap());
    reopened.prepare_mount_reference_reader().unwrap();
    assert_eq!(
        reopened.membership_reader_baseline().unwrap(),
        MemberReader::Files as u16 | MemberReader::MountReferences as u16
    );
}

#[test]
fn private_mount_reader_keeps_the_previous_membership_floor_and_index_across_reopen() {
    let home = tempfile::tempdir().unwrap();
    let expected = MemberReader::MountReferences as u16;
    let disk = RaftStorage::open(home.path()).unwrap();
    disk.prepare_member_reader(MemberReader::MountReferences)
        .unwrap();
    disk.prepare_local_reader(MemberReader::PrivateMounts)
        .unwrap();
    let bytes = disk.state.get(KEY_FIRST_INDEX).unwrap().unwrap();
    assert_eq!(&bytes[..8], WIDE_MEMBER_FORMAT);
    assert_eq!(disk.membership_reader_baseline().unwrap(), expected);
    assert!(disk
        .prepare_member_reader(MemberReader::PrivateMounts)
        .is_err());
    assert_eq!(disk.state.get(KEY_FIRST_INDEX).unwrap().unwrap(), bytes);
    let mut invalid = bytes;
    invalid[9] |= 0x80; // reserved low-byte format bit, including in the wide encoding
    assert!(LogBoundary::decode(Some(&invalid)).is_err());
    let unknown_old = [MEMBER_FORMAT.as_slice(), &[0x80, 0], &1u64.to_be_bytes()].concat();
    assert!(LogBoundary::decode(Some(&unknown_old)).is_err());
    drop(disk);
    let disk = RaftStorage::open(home.path()).unwrap();
    assert_eq!(disk.membership_reader_baseline().unwrap(), expected);
    assert_eq!(
        disk.member_reader_mask().unwrap(),
        expected | MemberReader::PrivateMounts as u16
    );
    assert_eq!(disk.first_index_impl().unwrap(), 1);
}

/// The released reader accepts a plain eight-byte index and the versioned
/// index of the replica-control reader. It refuses every other record.
fn released_reader_accepts(storage: &RaftStorage) -> bool {
    let record = storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap();
    record.len() == 8 || (record.len() == 16 && record.starts_with(VERSIONED_INDEX))
}

#[test]
fn a_governed_store_keeps_the_released_format_until_its_node_allows_the_upgrade() {
    let directory = tempfile::tempdir().unwrap();
    let upgrade = crate::raft::StorageUpgrade::refused();
    let storage = RaftStorage::open(directory.path())
        .unwrap()
        .governed_by(upgrade.clone());
    storage.write(LogWrite::entries(&entries(1, 4))).unwrap();

    // The released reader knows replica control, so that is no upgrade.
    storage.prepare_replica_control_reader().unwrap();
    for reader in MemberReader::ALL {
        for raise in [
            RaftStorage::prepare_local_reader as fn(&RaftStorage, MemberReader) -> Result<()>,
            RaftStorage::prepare_member_reader,
        ] {
            match raise(&storage, reader) {
                Err(RaftError::StorageUpgradeNotAllowed) => {}
                // A wide reader has no per-disk form whatever the policy.
                Err(RaftError::UnsupportedOperation(_)) => {}
                other => panic!("{reader:?} was raised without permission: {other:?}"),
            }
        }
    }
    assert_eq!(storage.member_reader_mask().unwrap(), 0);
    assert!(released_reader_accepts(&storage));
    // Compaction rewrites the record and keeps it readable.
    storage.compact(&snapshot(2), 3).unwrap();
    assert!(released_reader_accepts(&storage));

    upgrade.allow();
    storage
        .prepare_member_reader(MemberReader::MountReferences)
        .unwrap();
    assert!(!released_reader_accepts(&storage));
}

#[test]
fn stream_delivery_reader_survives_compaction_without_reinterpreting_old_formats() {
    let directory = tempfile::tempdir().unwrap();
    let storage = RaftStorage::open(directory.path()).unwrap();
    storage.write(LogWrite::entries(&entries(1, 4))).unwrap();
    storage
        .prepare_local_reader(MemberReader::StreamDelivery)
        .unwrap();
    let stream_only = storage.state.get(KEY_FIRST_INDEX).unwrap().unwrap();
    assert!(stream_only.starts_with(STREAM_MEMBER_FORMAT));
    assert_eq!(storage.membership_reader_baseline().unwrap(), 0);
    storage
        .prepare_local_reader(MemberReader::MetadataPresence)
        .unwrap();
    storage.compact(&snapshot(2), 3).unwrap();
    drop(storage);
    let reopened = RaftStorage::open(directory.path()).unwrap();
    let record = reopened.state.get(KEY_FIRST_INDEX).unwrap().unwrap();
    assert!(record.starts_with(STREAM_MEMBER_FORMAT));
    assert_eq!(LogBoundary::decode(Some(&record)).unwrap().index, 3);
    assert_eq!(reopened.membership_reader_baseline().unwrap(), 0);
    assert_eq!(
        reopened.member_reader_mask().unwrap(),
        MemberReader::MetadataPresence as u16 | MemberReader::StreamDelivery as u16
    );
    let mut old = record.clone();
    old[..8].copy_from_slice(WIDE_MEMBER_FORMAT);
    assert!(LogBoundary::decode(Some(&old)).is_err());
    old[..8].copy_from_slice(b"NXRMEM03");
    assert!(LogBoundary::decode(Some(&old)).is_err());
    let mut bad = record;
    bad[9] &= !(MemberReader::StreamDelivery as u8);
    assert!(LogBoundary::decode(Some(&bad)).is_err());
}

#[test]
fn a_store_that_left_the_released_format_rises_further_without_permission() {
    let directory = tempfile::tempdir().unwrap();
    RaftStorage::open(directory.path())
        .unwrap()
        .prepare_member_reader(MemberReader::MountReferences)
        .unwrap();

    let storage = RaftStorage::open(directory.path())
        .unwrap()
        .governed_by(crate::raft::StorageUpgrade::refused());
    storage
        .prepare_member_reader(MemberReader::ParentMounts)
        .unwrap();
    storage
        .prepare_local_reader(MemberReader::MetadataPresence)
        .unwrap();
    let readers = storage.member_reader_mask().unwrap();
    for reader in [
        MemberReader::MountReferences,
        MemberReader::ParentMounts,
        MemberReader::MetadataPresence,
    ] {
        assert!(reader.included(readers), "{reader:?}");
    }
}

#[test]
fn a_governed_store_is_not_founded_as_a_mount_target_without_permission() {
    use crate::raft::VolumeIdentity;
    let directory = tempfile::tempdir().unwrap();
    let upgrade = crate::raft::StorageUpgrade::refused();
    let storage = RaftStorage::open(directory.path())
        .unwrap()
        .governed_by(upgrade.clone());
    assert!(matches!(
        storage.bootstrap_empty_store(1, Some(VolumeIdentity::MountTarget([7; 16])), None),
        Err(RaftError::StorageUpgradeNotAllowed)
    ));
    // Nothing of the refused founding is left behind.
    assert!(rows(&storage.entries).is_empty());
    assert!(released_reader_accepts(&storage));
    storage
        .bootstrap_empty_store(1, Some(VolumeIdentity::Identified([7; 16])), None)
        .unwrap();
    assert!(released_reader_accepts(&storage));

    let other = tempfile::tempdir().unwrap();
    upgrade.allow();
    let founded = RaftStorage::open(other.path())
        .unwrap()
        .governed_by(upgrade);
    founded
        .bootstrap_empty_store(1, Some(VolumeIdentity::MountTarget([7; 16])), None)
        .unwrap();
    assert!(MemberReader::MountReferences.included(founded.member_reader_mask().unwrap()));
}
