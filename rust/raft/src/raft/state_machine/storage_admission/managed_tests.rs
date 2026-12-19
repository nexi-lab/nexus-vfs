use super::*;
use crate::raft::state_machine::Snapshot;
use crate::raft::{Command, CommandResult, StateMachine, WitnessStateMachineInMemory};
use crate::storage::RedbStore;

const REPLICA_READER: StorageReaders = StorageReaders {
    replica_control: true,
    files: false,
    mount_references: false,
    mount_receipts: false,
    mount_declarations: false,
    mount_withdrawals: false,
    mount_unlink: false,
    mount_replacement: false,
    metadata_presence: false,
    private_mounts: false,
    original_mount_target: false,
    original_mount_adoption: false,
    original_mount_reconciliation: false,
    founding_mount_grants: false,
    parent_mounts: false,
};

fn activate(state: &mut FullStateMachine, index: u64) {
    assert!(matches!(
        state
            .apply(
                index,
                &Command::ActivateReplicaControl {
                    operation_id: "original".into(),
                }
            )
            .unwrap(),
        CommandResult::Value(_)
    ));
}

#[test]
fn managed_reader_admits_only_the_exact_replica_domain_and_format_key() {
    let store = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&store).unwrap();
    activate(&mut state, 1);
    state
        .apply(
            2,
            &Command::PutControlState {
                namespace: format!("{}-other", conditional_metadata::NAMESPACE),
                key: "ordinary".into(),
                value: b"ordinary data".to_vec(),
                if_absent: false,
            },
        )
        .unwrap();
    state
        .validate_storage_reader(MembershipPolicy::Managed, REPLICA_READER)
        .unwrap();
    let image = state.snapshot().unwrap();
    state
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, REPLICA_READER)
        .unwrap();
    assert!(state
        .validate_storage_reader(MembershipPolicy::Managed, StorageReaders::default())
        .is_err());
    assert!(state
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, StorageReaders::default())
        .is_err());

    state
        .apply(
            3,
            &Command::SetMetadata {
                key: "/private".into(),
                value: b"original".to_vec(),
            },
        )
        .unwrap();
    state
        .apply(
            4,
            &Command::AdoptProtectedMetadata {
                key: "/private".into(),
                expected_image: Some(b"original".to_vec()),
                incarnation: [4; 16],
            },
        )
        .unwrap();
    let version = state
        .get_versioned_metadata("/private")
        .unwrap()
        .version
        .unwrap();
    // The highest reader format remains present while lower-domain records are
    // added. Its ordinal must not grant conditional or record-lifetime access.
    for index in [5, 6] {
        assert_eq!(
            state
                .control_state
                .get(&requirement_key())
                .unwrap()
                .as_deref(),
            Some(StorageFormat::ReplicaControlActive.bytes())
        );
        let image = state.snapshot().unwrap();
        assert!(state
            .validate_storage_reader(MembershipPolicy::Managed, REPLICA_READER)
            .is_err());
        assert!(state
            .validate_snapshot_reader(&image, MembershipPolicy::Managed, REPLICA_READER)
            .is_err());
        state
            .validate_storage_reader(MembershipPolicy::FixedLocal, StorageReaders::default())
            .unwrap();
        assert!(matches!(
            state
                .apply(
                    index,
                    &Command::AdmitRecordIoOwner {
                        key: "/private".into(),
                        expected_version: version.clone(),
                    }
                )
                .unwrap(),
            CommandResult::Success
        ));
    }
}

#[test]
fn witness_checks_replica_snapshot_reader_without_storing_business_activation() {
    let store = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&store).unwrap();
    let witness = WitnessStateMachineInMemory::new();
    let ordinary = state.snapshot().unwrap();
    witness
        .validate_snapshot_reader(
            &ordinary,
            MembershipPolicy::Managed,
            StorageReaders::default(),
        )
        .unwrap();
    activate(&mut state, 1);
    let image = state.snapshot().unwrap();
    assert!(witness
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, StorageReaders::default())
        .is_err());
    witness
        .validate_snapshot_reader(&image, MembershipPolicy::Managed, REPLICA_READER)
        .unwrap();
    assert!(witness.replica_control_activation().unwrap().is_none());
    assert!(witness.snapshot().unwrap().is_empty());
}

#[cfg(feature = "consensus")]
#[test]
fn membership_selection_survives_snapshot_reopen_without_founding_a_target() {
    use crate::raft::MemberReader;
    let source = RedbStore::open_temporary().unwrap();
    let mut state = FullStateMachine::new(&source).unwrap();
    let readers = StorageReaders {
        mount_references: true,
        files: true,
        ..Default::default()
    };
    state
        .apply(
            1,
            &Command::RequireMemberReader(MemberReader::MountReferences),
        )
        .unwrap();
    let first = state.snapshot().unwrap();
    state
        .apply(2, &Command::RequireMemberReader(MemberReader::Files))
        .unwrap();
    state
        .apply(
            3,
            &Command::RequireMemberReader(MemberReader::MountReferences),
        )
        .unwrap();
    let snapshot = state.snapshot().unwrap();
    let selected = MemberReader::MountReferences as u16 | MemberReader::Files as u16;
    assert_eq!(state.required_member_readers().unwrap(), selected);
    assert!(!state.mount_target_initialized().unwrap());
    assert!(!state.file_format_enabled().unwrap());
    state
        .validate_storage_reader(MembershipPolicy::Managed, readers)
        .unwrap();
    let spare = RedbStore::open_temporary().unwrap();
    let mut recovered = FullStateMachine::new(&spare).unwrap();
    recovered
        .validate_snapshot_reader(&snapshot, MembershipPolicy::Managed, readers)
        .unwrap();
    assert!(recovered
        .validate_snapshot_reader(
            &snapshot,
            MembershipPolicy::Managed,
            StorageReaders {
                files: true,
                ..Default::default()
            }
        )
        .is_err());
    assert!(recovered
        .validate_snapshot_reader(&snapshot, MembershipPolicy::FixedLocal, readers)
        .is_err());
    assert!(recovered.restore_snapshot(&snapshot).is_err());
    recovered
        .restore_snapshot_for_reader(&snapshot, MembershipPolicy::Managed, readers)
        .unwrap();
    drop(recovered);
    let mut reopened = FullStateMachine::new(&spare).unwrap();
    assert_eq!(reopened.required_member_readers().unwrap(), selected);
    assert!(!reopened.mount_target_initialized().unwrap());
    let mut historical = raft::eraftpb::Snapshot::default();
    historical.mut_metadata().index = 1;
    historical.data = first.clone().into();
    reopened
        .recover_snapshot(&historical, MembershipPolicy::Managed, readers)
        .unwrap();
    assert_eq!(reopened.snapshot().unwrap(), snapshot);
    assert!(reopened
        .restore_snapshot_for_reader(&first, MembershipPolicy::Managed, readers)
        .is_err());
    let mut newer = Snapshot::<Vec<u8>>::decode(&first).unwrap();
    newer.last_applied = 4;
    assert!(reopened
        .restore_snapshot_for_reader(&newer.encode().unwrap(), MembershipPolicy::Managed, readers)
        .is_err());
    assert_eq!(reopened.snapshot().unwrap(), snapshot);
}

#[test]
fn reserved_membership_reader_marker_rejects_unknown_bits_and_truncation() {
    for suffix in [vec![], vec![0], vec![1], vec![128], vec![4, 255]] {
        let bytes = [MEMBER_READERS, &suffix].concat();
        assert!(StorageFormat::decode(Some(&bytes)).is_err());
    }
}
