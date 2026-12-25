//! Real proposals, compacted history and snapshot-only recovery keep the same
//! storage admission boundary, including tombstones and retired allocations.
#![cfg(all(feature = "grpc", has_protos))]

use contracts::node_identity::{NodeIdentity, NodeIdentityOutcome, NodeIdentityRequest};
use contracts::replica_binding::{
    ReplicaAllocation, ReplicaBindingChange, ReplicaBindingOutcome, ReplicaBindingRequest,
    ReplicaStorage,
};
use kernel::meta_store::{ConditionalMetadataResult, FileMetadata, MetaStore};
use nexus_raft::{
    raft::{
        FullStateMachine, LogWrite, RaftConfig, RaftStorage, StateMachine, WitnessStateMachine,
        ZoneConsensus, ZonePersistence,
    },
    replica_binding_store::RaftReplicaBindingStore,
    storage::RedbStore,
    zone_meta_store::ZoneMetaStore,
    ZoneManager,
};
use raft::eraftpb::{Entry, HardState, Message, MessageType, Snapshot};
use std::{path::Path, sync::Arc, time::Duration};

#[path = "common/durable_storage_fixtures.rs"]
mod durable_storage_fixtures;
use durable_storage_fixtures::{install_snapshot, saved_image};

const PATH: &str = "/__managed_content_v1__/session";

#[derive(Clone, Copy, Debug)]
enum Case {
    Content,
    ContentDeleted,
    Replica,
    ReplicaRetired,
    Node,
    Issuer,
    IssuerDisabled,
}

const CASES: [Case; 7] = [
    Case::Content,
    Case::ContentDeleted,
    Case::Replica,
    Case::ReplicaRetired,
    Case::Node,
    Case::Issuer,
    Case::IssuerDisabled,
];

impl Case {
    fn namespace(self) -> &'static str {
        match self {
            Self::Content | Self::ContentDeleted => "content-version-v1",
            Self::Replica
            | Self::ReplicaRetired
            | Self::Node
            | Self::Issuer
            | Self::IssuerDisabled => contracts::constants::CONTROL_NS_REPLICA,
        }
    }
}

struct Runtime(Arc<ZoneManager>);

impl Runtime {
    fn open(path: &Path) -> Self {
        let manager = ZoneManager::isolated(path.to_str().unwrap()).unwrap();
        let root = manager.create_zone("root").unwrap();
        assert!(root.wait_for_leader(Duration::from_secs(5)));
        Self(manager)
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

fn populate(path: &Path, case: Case) -> u64 {
    let runtime = Runtime::open(path);
    let node = runtime.0.get_zone("root").unwrap().consensus_node().clone();
    match case {
        Case::Issuer | Case::IssuerDisabled => {
            use contracts::replica_credential::{
                ReplicaIssuanceChange, ReplicaIssuanceOutcome, ReplicaIssuanceRequest,
            };
            let store = RaftReplicaBindingStore::new(node.clone(), runtime.0.runtime_handle());
            assert!(matches!(
                store
                    .issue(&ReplicaIssuanceRequest {
                        operation_id: "admit-current-ca".into(),
                        change: ReplicaIssuanceChange::Authority {
                            expected_revision: None,
                            issuer_sha256: Some([8; 32])
                        },
                    })
                    .unwrap(),
                ReplicaIssuanceOutcome::AuthorityChanged(_)
            ));
            if matches!(case, Case::IssuerDisabled) {
                assert!(matches!(
                    store
                        .issue(&ReplicaIssuanceRequest {
                            operation_id: "disable-current-ca".into(),
                            change: ReplicaIssuanceChange::Authority {
                                expected_revision: Some(1),
                                issuer_sha256: None
                            },
                        })
                        .unwrap(),
                    ReplicaIssuanceOutcome::AuthorityChanged(_)
                ));
            }
        }
        Case::Node => {
            let store = RaftReplicaBindingStore::new(node.clone(), runtime.0.runtime_handle());
            assert!(matches!(
                store
                    .reserve_node(&NodeIdentityRequest {
                        operation_id: "original-node".into(),
                        identity: NodeIdentity {
                            node_id: 52,
                            subject_public_key_sha256: [5; 32]
                        },
                    })
                    .unwrap(),
                NodeIdentityOutcome::Reserved(_)
            ));
        }
        Case::Content | Case::ContentDeleted => {
            let store = ZoneMetaStore::new_with_subtree(
                node.clone(),
                runtime.0.runtime_handle(),
                "/".into(),
                "/".into(),
            );
            assert!(matches!(
                store
                    .as_conditional_metadata()
                    .unwrap()
                    .replace_if_version(
                        PATH,
                        FileMetadata {
                            content_id: Some("durable-content".into()),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap(),
                ConditionalMetadataResult::Committed { .. }
            ));
            if matches!(case, Case::ContentDeleted) {
                store.delete(PATH).unwrap();
            }
        }
        Case::Replica | Case::ReplicaRetired => {
            let store = RaftReplicaBindingStore::new(node.clone(), runtime.0.runtime_handle());
            let request = ReplicaBindingRequest {
                operation_id: "original".into(),
                allocation: ReplicaAllocation {
                    owner_id: "owner".into(),
                    allocation_id: "primary".into(),
                },
                change: ReplicaBindingChange::Register {
                    storage: ReplicaStorage {
                        authority: "cluster".into(),
                        uid: "pvc-incarnation".into(),
                    },
                    replica_id: 51,
                },
            };
            let ReplicaBindingOutcome::Applied(binding) = store.apply(&request).unwrap() else {
                panic!("binding was not committed");
            };
            if matches!(case, Case::ReplicaRetired) {
                assert!(matches!(
                    store
                        .apply(&ReplicaBindingRequest {
                            operation_id: "retirement".into(),
                            allocation: request.allocation,
                            change: ReplicaBindingChange::Retire {
                                expected_revision: binding.revision
                            },
                        })
                        .unwrap(),
                    ReplicaBindingOutcome::Applied(_)
                ));
            }
        }
    }
    runtime
        .0
        .runtime_handle()
        .block_on(node.read_linearizable(|_| ()))
        .unwrap();
    runtime.0.node_id()
}

#[test]
fn replica_format_fixtures_for_previous_reader() {
    let temporary = tempfile::tempdir().unwrap();
    let destination = std::env::var_os("NEXUS_REPLICA_FORMAT_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_owned());
    for (name, case, compact, snapshot_name, floor) in [
        (
            "applied",
            Case::Replica,
            false,
            "snapshot",
            b"replica-binding-v1".as_slice(),
        ),
        (
            "compacted",
            Case::ReplicaRetired,
            true,
            "snapshot",
            b"replica-binding-v1".as_slice(),
        ),
        (
            "node-applied",
            Case::Node,
            false,
            "node-snapshot",
            b"node-identity-v1".as_slice(),
        ),
        (
            "node-compacted",
            Case::Node,
            true,
            "node-snapshot",
            b"node-identity-v1".as_slice(),
        ),
        (
            "issuer-applied",
            Case::Issuer,
            false,
            "issuer-snapshot",
            b"replica-issuance-v1".as_slice(),
        ),
        (
            "issuer-compacted",
            Case::IssuerDisabled,
            true,
            "issuer-snapshot",
            b"replica-issuance-v1".as_slice(),
        ),
    ] {
        let path = destination.join(name);
        std::fs::create_dir_all(&path).unwrap();
        populate(&path, case);
        let snapshot = saved_image(&path, compact);
        let persistence = ZonePersistence::open(&path, "root").unwrap();
        let db = RedbStore::open(persistence.sm_path()).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        assert_eq!(
            state
                .get_control_state("content-version-v1", "requires:protected-records-v1")
                .unwrap()
                .as_deref(),
            Some(floor)
        );
        if compact {
            install_snapshot(&path, &destination.join(snapshot_name), &snapshot);
        }
    }
    for reader in [
        Reader::ReplicaControl,
        Reader::Files,
        Reader::MountReferences,
    ] {
        reader_floor_fixtures(&destination, reader);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reader {
    ReplicaControl,
    Files,
    MountReferences,
}

fn reader_floor_fixtures(destination: &Path, reader: Reader) {
    let prefix = match reader {
        Reader::ReplicaControl => "reader",
        Reader::Files => "file-reader",
        Reader::MountReferences => "mount-reader",
    };
    for phase in ["prepared", "compacted", "snapshot"] {
        let directory = destination.join(format!("{prefix}-{phase}"));
        std::fs::create_dir_all(&directory).unwrap();
        let storage = RaftStorage::open(&directory).unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = 3;
        snapshot.mut_metadata().term = 2;
        let donor = RedbStore::open_temporary().unwrap();
        let mut full = FullStateMachine::new(&donor).unwrap();
        let command = if reader == Reader::Files {
            nexus_raft::raft::Command::EnableFileFormat
        } else {
            nexus_raft::raft::Command::Noop
        };
        full.apply(3, &command).unwrap();
        snapshot.data = full.snapshot().unwrap().into();
        snapshot.mut_metadata().mut_conf_state().voters = vec![1, 2];
        storage
            .write(LogWrite::conf_state(
                snapshot.get_metadata().get_conf_state(),
            ))
            .unwrap();
        storage
            .write(LogWrite::entries(
                &(1..=3)
                    .map(|index| Entry {
                        index,
                        term: 2,
                        ..Default::default()
                    })
                    .collect::<Vec<_>>(),
            ))
            .unwrap();
        storage
            .write(LogWrite::hard_state(&HardState {
                term: 2,
                vote: 1,
                commit: 3,
                ..Default::default()
            }))
            .unwrap();
        match reader {
            Reader::ReplicaControl => storage.prepare_replica_control_reader().unwrap(),
            Reader::Files => storage.prepare_file_reader().unwrap(),
            Reader::MountReferences => storage.prepare_mount_reference_reader().unwrap(),
        }
        if phase == "compacted" {
            storage.compact(&snapshot, 4).unwrap();
        } else if phase == "snapshot" {
            storage.apply_snapshot(&snapshot).unwrap();
        }
        drop(storage);

        // Each floor retains its eligible member roles after recovery.
        for witness in [false, true] {
            let storage = RaftStorage::open(&directory).unwrap();
            assert_eq!(
                storage.file_reader_required().unwrap(),
                reader == Reader::Files
            );
            assert_eq!(
                storage.mount_reference_reader_required().unwrap(),
                reader == Reader::MountReferences
            );
            assert_eq!(
                storage.replica_control_reader_required().unwrap(),
                reader == Reader::ReplicaControl
            );
            let config = RaftConfig {
                id: 1,
                is_witness: witness,
                skip_bootstrap: true,
                ..Default::default()
            };
            let state_store =
                RedbStore::open(directory.join(if witness { "witness.redb" } else { "full.redb" }))
                    .unwrap();
            if witness {
                let state = WitnessStateMachine::new(&state_store).unwrap();
                let boot = ZoneConsensus::new(config, storage, state, None);
                if reader != Reader::ReplicaControl {
                    assert!(
                        matches!(boot, Err(nexus_raft::raft::RaftError::Config(reason))
                        if reason.contains("requires a full managed member"))
                    );
                } else {
                    assert!(boot.unwrap().0.is_witness());
                }
            } else {
                let state = FullStateMachine::new(&state_store).unwrap();
                let (node, _driver) = ZoneConsensus::new(config, storage, state, None).unwrap();
                assert!(!node.is_witness());
            }
        }
    }
}

fn refuse_managed(path: &Path, id: u64, case: Case) {
    match ZoneManager::with_node_id(
        "unqualified-mode-change",
        id,
        path.to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
    ) {
        Err(error) => assert!(
            error.to_string().contains(case.namespace()),
            "{case:?}: {error}"
        ),
        Ok(manager) => {
            manager.shutdown();
            panic!("managed startup admitted {case:?}");
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DurableContents {
    control: Vec<(String, Vec<u8>)>,
    metadata: Option<Vec<u8>>,
}

fn contents(path: &Path, case: Case) -> DurableContents {
    let persistence = ZonePersistence::open(path, "root").unwrap();
    let store = RedbStore::open(persistence.sm_path()).unwrap();
    let state = FullStateMachine::new(&store).unwrap();
    let mut control = state.list_control_state(case.namespace()).unwrap();
    control.sort();
    DurableContents {
        control,
        metadata: state.get_metadata(PATH).unwrap(),
    }
}

#[test]
fn applied_and_compacted_records_refuse_mode_changes_and_remain_recoverable() {
    for case in CASES {
        for compact in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let id = populate(directory.path(), case);
            saved_image(directory.path(), compact);
            let before = contents(directory.path(), case);
            assert!(!before.control.is_empty());
            refuse_managed(directory.path(), id, case);
            assert_eq!(contents(directory.path(), case), before);
            {
                let runtime = Runtime::open(directory.path());
                assert_eq!(runtime.0.node_id(), id);
            }
            assert_eq!(contents(directory.path(), case), before);
        }
    }
}

#[test]
fn snapshot_only_restart_refuses_before_restoring_into_an_empty_store() {
    for case in CASES {
        let source = tempfile::tempdir().unwrap();
        let id = populate(source.path(), case);
        let snapshot = saved_image(source.path(), false);
        let expected = contents(source.path(), case);
        let target = tempfile::tempdir().unwrap();
        install_snapshot(source.path(), target.path(), &snapshot);
        let empty = contents(target.path(), case);
        assert!(empty.control.is_empty());
        refuse_managed(target.path(), id, case);
        assert_eq!(contents(target.path(), case), empty);
        // The production local-root constructor admits and restores this image.
        {
            let runtime = Runtime(
                ZoneManager::with_local_root(
                    "qualified-local-root",
                    id,
                    target.path().to_str().unwrap(),
                    vec![],
                    "127.0.0.1:0",
                    None,
                    None,
                    None,
                )
                .unwrap(),
            );
            let root = runtime.0.create_zone("root").unwrap();
            assert!(root.wait_for_leader(Duration::from_secs(5)));
            assert!(
                runtime
                    .0
                    .runtime_handle()
                    .block_on(
                        root.consensus_node()
                            .read_linearizable(|state| state.last_applied_index())
                    )
                    .unwrap()
                    >= snapshot.get_metadata().index
            );
        }
        assert_eq!(contents(target.path(), case), expected);
    }
}

#[tokio::test]
async fn managed_snapshot_ingress_rejects_durable_namespaces_before_enqueue() {
    for case in CASES {
        let snapshot = std::thread::spawn(move || {
            let source = tempfile::tempdir().unwrap();
            populate(source.path(), case);
            saved_image(source.path(), false)
        })
        .join()
        .unwrap();
        let target = tempfile::tempdir().unwrap();
        let storage = RaftStorage::open(target.path().join("raft")).unwrap();
        let store = RedbStore::open(target.path().join("state")).unwrap();
        let state = FullStateMachine::new(&store).unwrap();
        let (node, _driver) =
            ZoneConsensus::new(RaftConfig::default(), storage, state, None).unwrap();
        let before = node.last_index();
        let mut message = Message::default();
        message.set_msg_type(MessageType::MsgSnapshot);
        message.from = 2;
        message.to = 1;
        message.set_snapshot(snapshot);
        assert!(node
            .step(message)
            .await
            .unwrap_err()
            .to_string()
            .contains(case.namespace()));
        assert_eq!(node.last_index(), before);
        assert!(node
            .with_state_machine(|state| state.list_control_state(case.namespace()).unwrap())
            .await
            .is_empty());
    }
}
