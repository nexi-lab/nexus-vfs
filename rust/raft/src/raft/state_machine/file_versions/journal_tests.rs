use super::*;
use crate::raft::state_machine::StateMachine;
use crate::storage::RedbStore;
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use std::path::Path;
use std::process::{Command as Process, ExitCode};

const PATH: &str = "/document";
const ENTRY: &[u8] = b"journal/ordinary-mount-trial";
const PUBLISH_INDEX: u64 = 7;

fn publication(stage: u64, bytes: &[u8]) -> Command {
    Command::FileVersion(Operation::Publish {
        key: PATH.into(),
        attributes: FileMetadata {
            path: PATH.into(),
            ..Default::default()
        }
        .encode_to_vec(),
        stage,
        size: bytes.len() as u64,
        expected: None,
    })
}

fn read_body_and_journal(state: &FullStateMachine) -> (Vec<u8>, Option<Receipt>) {
    let view = state.selected_file_view().unwrap().unwrap();
    let head = FileMetadata::decode(view.metadata(PATH).unwrap().unwrap().as_slice()).unwrap();
    let body = view.file_body(&head.content_id, 0, None).unwrap();
    let rows = view
        .txn
        .open_table(TableDefinition::<&[u8], &[u8]>::new(&view.table_name))
        .unwrap();
    let record = rows
        .get(ENTRY)
        .unwrap()
        .map(|v| bincode::deserialize(v.value()).unwrap());
    (body, record)
}

// Exercise the existing file owner and its actual checkpoint transaction.
fn apply_publication_and_journal(state: &FullStateMachine, stop_at: &str) {
    if state.last_applied_index() >= PUBLISH_INDEX {
        return;
    }
    state.commit_applied(PUBLISH_INDEX, |txn| {
        let op = publication(6, b"tracked replacement");
        let outcome = state
            .execute_metadata_in_txn(PUBLISH_INDEX, txn, &op)
            .unwrap();
        let CommandResult::Value(receipt) = outcome else {
            panic!("publication refused: {outcome:?}");
        };
        if stop_at == "after-selection" {
            std::process::exit(71);
        }
        let mut rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                state.file_versions.name(),
            ))
            .unwrap();
        assert!(rows.insert(ENTRY, receipt.as_slice()).unwrap().is_none());
        if stop_at == "after-journal" {
            std::process::exit(72);
        }
    });
    if stop_at == "after-commit" {
        std::process::exit(73);
    }
}

#[test]
#[ignore = "child process for the physical application interruption test"]
fn interrupted_publication_child() -> ExitCode {
    let db_path = std::env::var_os("NEXUS_TEST_FILE_JOURNAL_DB").unwrap();
    let mode = std::env::var("NEXUS_TEST_FILE_JOURNAL_STOP").unwrap();
    let db = RedbStore::open(Path::new(&db_path)).unwrap();
    let state = FullStateMachine::new(&db).unwrap();
    apply_publication_and_journal(&state, &mode);
    ExitCode::SUCCESS
}

#[test]
fn interrupted_file_publication_preserves_journal_and_applied_index_together() {
    for (stop_at, exit, committed) in [
        ("after-selection", 71, false),
        ("after-journal", 72, false),
        ("after-commit", 73, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state.redb");
        let actual_old_id;
        {
            let db = RedbStore::open(&path).unwrap();
            let mut state = FullStateMachine::new(&db).unwrap();
            state.prepare_format_fixture();
            let activation = Operation::ActivatePublication(ImportManifest::default().digest());
            assert!(matches!(
                state.apply(1, &Command::FileVersion(activation)).unwrap(),
                CommandResult::Success
            ));
            for (stage, bytes) in [(2, b"initial".as_slice()), (4, b"independent".as_slice())] {
                state
                    .apply(
                        stage,
                        &Command::FileVersion(Operation::Start(bytes.to_vec())),
                    )
                    .unwrap();
                let outcome = state.apply(stage + 1, &publication(stage, bytes)).unwrap();
                assert!(matches!(outcome, CommandResult::Value(_)));
            }
            let view = state.selected_file_view().unwrap().unwrap();
            actual_old_id = FileMetadata::decode(view.metadata(PATH).unwrap().unwrap().as_slice())
                .unwrap()
                .content_id;
            state
                .apply(
                    6,
                    &Command::FileVersion(Operation::Start(b"tracked replacement".to_vec())),
                )
                .unwrap();
            assert_eq!(state.last_applied_index(), 6);
        }
        let status = Process::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "raft::state_machine::file_versions::journal_tests::interrupted_publication_child",
            ])
            .env("NEXUS_TEST_FILE_JOURNAL_DB", &path)
            .env("NEXUS_TEST_FILE_JOURNAL_STOP", stop_at)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(exit));
        let db = RedbStore::open(&path).unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        let (bytes, journal) = read_body_and_journal(&state);
        assert_eq!(state.last_applied_index(), if committed { 7 } else { 6 });
        assert_eq!(journal.is_some(), committed);
        assert_eq!(
            bytes,
            if committed {
                b"tracked replacement".as_slice()
            } else {
                b"independent"
            }
        );
        apply_publication_and_journal(&state, "replay");
        apply_publication_and_journal(&state, "replay");
        let (bytes, journal) = read_body_and_journal(&state);
        assert_eq!(bytes, b"tracked replacement");
        let receipt = journal.unwrap();
        let before = FileMetadata::decode(receipt.previous.unwrap().as_slice()).unwrap();
        assert_eq!(before.content_id, actual_old_id);
        let selected = FileMetadata::decode(receipt.selected.as_slice()).unwrap();
        assert_eq!(selected.gen, before.gen + 1);
        assert_eq!(
            state
                .selected_file_view()
                .unwrap()
                .unwrap()
                .file_body(&selected.content_id, 0, None)
                .unwrap(),
            bytes
        );
        assert_eq!(state.last_applied_index(), PUBLISH_INDEX);
        let image = state.snapshot().unwrap();
        let cold = RedbStore::open(temp.path().join("restored.redb")).unwrap();
        let mut restored = FullStateMachine::new(&cold).unwrap();
        restored.restore_snapshot(&image).unwrap();
        let (restored_body, restored_journal) = read_body_and_journal(&restored);
        assert_eq!(restored_body, bytes);
        assert_eq!(restored_journal.unwrap().selected, receipt.selected);
    }
}
