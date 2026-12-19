use super::*;
use crate::raft::state_machine::StateMachine;
use crate::raft::Command;
use crate::storage::RedbStore;
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use std::path::Path;
use std::process::Command as Process;

const PATH: &str = "/document";
const PARTICIPANT: journal::Id = [41; 16];
const EVENT: journal::Id = [0, 0, 0, 0, 0, 5, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1];
const PUBLISH_INDEX: u64 = 8;

fn publication(path: &str, stage: u64, bytes: &[u8], tracked: bool) -> Command {
    Command::FileVersion(Operation::Publish {
        change: journal::Change {
            transaction: tracked.then_some(PARTICIPANT),
            event: EVENT,
        },
        key: path.into(),
        attributes: FileMetadata {
            path: path.into(),
            ..Default::default()
        }
        .encode_to_vec(),
        stage,
        size: bytes.len() as u64,
        expected: None,
    })
}

fn read_body_and_journal(state: &FullStateMachine) -> (Vec<u8>, Vec<journal::Entry>) {
    let view = state.selected_file_view().unwrap().unwrap();
    let head = FileMetadata::decode(view.metadata(PATH).unwrap().unwrap().as_slice()).unwrap();
    let body = view.file_body(&head.content_id, 0, None).unwrap();
    (body, view.journal_entries(&PARTICIPANT).unwrap())
}

fn check_journal_position(markers: [u8; 2], independent_activation: bool) {
    let activate = Operation::activate_publication(ImportManifest::default().digest());
    let mut previous: Option<journal::JournalPosition> = None;
    for (marker, body) in markers
        .into_iter()
        .zip([b"first".as_slice(), b"other".as_slice()])
    {
        let db = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        state.prepare_format_fixture();
        let mut publish = publication(PATH, 3, body, true);
        let Command::FileVersion(Operation::Publish { change, .. }) = &mut publish else {
            unreachable!()
        };
        change.event[15] = marker;
        for (offset, command) in [
            Command::FileVersion(if independent_activation {
                Operation::activate_publication(ImportManifest::default().digest())
            } else {
                activate.clone()
            }),
            Command::FileVersion(Operation::OpenParticipant(PARTICIPANT)),
            Command::FileVersion(Operation::Start(body.to_vec())),
            publish,
        ]
        .iter()
        .enumerate()
        {
            let result = state.apply(offset as u64 + 1, command).unwrap();
            assert!(!matches!(result, CommandResult::Error(_)), "{result:?}");
        }
        let view = state.selected_file_view().unwrap().unwrap();
        let [(position, _)] = view
            .journal_records(&PARTICIPANT)
            .unwrap()
            .try_into()
            .unwrap();
        if let Some(previous) = &previous {
            assert!(view
                .journal_body(&PARTICIPANT, PATH, previous, journal::VersionSide::After)
                .unwrap()
                .is_none());
            let foreign = view
                .prepare_body_restore(
                    PATH,
                    PARTICIPANT,
                    previous.clone(),
                    journal::VersionSide::After,
                    1000,
                )
                .unwrap()
                .unwrap();
            assert!(
                matches!(state.apply(5, &Command::FileVersion(foreign)).unwrap(), CommandResult::Error(reason) if reason == "recorded file image is absent")
            );
            assert_eq!(read_body_and_journal(&state).0, body);
            assert!(journal::FileHistory(view)
                .changes_after(Some(previous), std::num::NonZeroU8::MIN)
                .is_err());
        }
        let retried = Operation::activate_publication(ImportManifest::default().digest());
        assert!(matches!(
            state.apply(6, &Command::FileVersion(retried)).unwrap(),
            CommandResult::Success
        ));
        let view = state.selected_file_view().unwrap().unwrap();
        assert_eq!(
            view.journal_body(&PARTICIPANT, PATH, &position, journal::VersionSide::After)
                .unwrap()
                .as_deref(),
            Some(body)
        );
        assert!(view
            .journal_body(&PARTICIPANT, PATH, &position, journal::VersionSide::Before)
            .unwrap()
            .is_none());
        previous = Some(position);
    }
}

#[test]
fn journal_position_checks_the_recorded_event_before_reading_its_body() {
    check_journal_position([1, 2], false);
}

#[test]
fn independent_file_namespaces_refuse_an_identical_journal_event_and_position() {
    check_journal_position([1, 1], true);
}

pub(in crate::raft::state_machine) fn stop_child(point: &str, exit: i32) {
    if std::env::var("NEXUS_TEST_FILE_JOURNAL_STOP").as_deref() == Ok(point) {
        std::process::exit(exit);
    }
}

fn publish_replacement(state: &mut FullStateMachine) {
    let command = publication(PATH, 6, b"tracked replacement", true);
    let outcome = state.apply(PUBLISH_INDEX, &command).unwrap();
    assert!(matches!(
        outcome,
        CommandResult::Value(_) | CommandResult::Success
    ));
}

#[test]
#[ignore = "child process for the physical application interruption test"]
fn interrupted_publication_child() {
    let db_path = std::env::var_os("NEXUS_TEST_FILE_JOURNAL_DB").unwrap();
    let db = RedbStore::open(Path::new(&db_path)).unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    publish_replacement(&mut state);
    stop_child("after-commit", 73);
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
            let activation = Operation::activate_publication(ImportManifest::default().digest());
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
                let outcome = state
                    .apply(stage + 1, &publication(PATH, stage, bytes, false))
                    .unwrap();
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
            let opened = state
                .apply(
                    7,
                    &Command::FileVersion(Operation::OpenParticipant(PARTICIPANT)),
                )
                .unwrap();
            assert!(matches!(opened, CommandResult::Success));
            assert_eq!(state.last_applied_index(), PUBLISH_INDEX - 1);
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
        let mut state = FullStateMachine::new(&db).unwrap();
        let (bytes, journal) = read_body_and_journal(&state);
        assert_eq!(
            state.last_applied_index(),
            if committed {
                PUBLISH_INDEX
            } else {
                PUBLISH_INDEX - 1
            }
        );
        assert_eq!(journal.len(), usize::from(committed));
        let history = journal::FileHistory(state.selected_file_view().unwrap().unwrap());
        let changes = history
            .changes_after(None, std::num::NonZeroU8::MAX)
            .unwrap();
        assert_eq!(changes.len(), 2 + usize::from(committed));
        for ((position, _), expected) in changes.iter().zip([
            b"initial".as_slice(),
            b"independent",
            b"tracked replacement",
        ]) {
            assert_eq!(
                history
                    .body(PATH, position, journal::VersionSide::After, 0, None)
                    .unwrap()
                    .as_deref(),
                Some(expected)
            );
        }
        drop(history);
        assert_eq!(
            bytes,
            if committed {
                b"tracked replacement".as_slice()
            } else {
                b"independent"
            }
        );
        publish_replacement(&mut state);
        publish_replacement(&mut state);
        let (bytes, journal) = read_body_and_journal(&state);
        assert_eq!(bytes, b"tracked replacement");
        assert_eq!(journal.len(), 1);
        let receipt = &journal[0];
        assert_eq!(receipt.event, EVENT);
        assert_eq!(receipt.path, PATH);
        let before = FileMetadata::decode(receipt.before.as_deref().unwrap()).unwrap();
        assert_eq!(before.content_id, actual_old_id);
        let selected = FileMetadata::decode(receipt.after.as_deref().unwrap()).unwrap();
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
        assert_eq!(restored_journal, journal);
        assert_eq!(restored.last_applied_index(), PUBLISH_INDEX);
    }
}

mod rename;
mod restore;
