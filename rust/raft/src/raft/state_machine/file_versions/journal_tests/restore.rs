use super::*;

const RESTORE: u64 = 7;

fn prepare_restore(sm: &mut FullStateMachine) -> (Command, journal::Entry) {
    sm.prepare_format_fixture();
    let operations = [
        Command::FileVersion(Operation::activate_publication(
            ImportManifest::default().digest(),
        )),
        Command::FileVersion(Operation::Start(b"original".to_vec())),
        publication(PATH, 2, b"original", false),
        Command::FileVersion(Operation::OpenParticipant(PARTICIPANT)),
        Command::FileVersion(Operation::Start(b"next".to_vec())),
        publication(PATH, 5, b"next", true),
    ];
    for (index, cmd) in operations.iter().enumerate() {
        assert!(!matches!(
            sm.apply(index as u64 + 1, cmd).unwrap(),
            CommandResult::Error(_)
        ));
    }
    let view = sm.selected_file_view().unwrap().unwrap();
    let [(position, entry)] = view
        .journal_records(&PARTICIPANT)
        .unwrap()
        .try_into()
        .unwrap();
    let operation = Command::FileVersion(
        view.prepare_body_restore(
            PATH,
            PARTICIPANT,
            position,
            journal::VersionSide::Before,
            4_000,
        )
        .unwrap()
        .unwrap(),
    );
    (operation, entry)
}

#[test]
#[ignore = "child process for the durable body restore test"]
fn interrupted_restore_child() {
    let directory = std::path::PathBuf::from(std::env::var_os("NEXUS_TEST_RESTORE_DIR").unwrap());
    let db = RedbStore::open(directory.join("state.redb")).unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    let command: Command =
        bincode::deserialize(&std::fs::read(directory.join("command")).unwrap()).unwrap();
    assert!(matches!(
        sm.apply(RESTORE, &command).unwrap(),
        CommandResult::Value(_)
    ));
    stop_child("after-commit", 73);
}

#[test]
fn interrupted_restore_recovers_the_selected_body_and_journal_at_one_index() {
    for (point, exit, committed) in [
        ("after-selection", 71, false),
        ("after-journal", 72, false),
        ("after-commit", 73, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let command = {
            let db = RedbStore::open(&path).unwrap();
            let mut sm = FullStateMachine::new(&db).unwrap();
            prepare_restore(&mut sm).0
        };
        std::fs::write(
            dir.path().join("command"),
            bincode::serialize(&command).unwrap(),
        )
        .unwrap();
        let status = Process::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "raft::state_machine::file_versions::journal_tests::restore::interrupted_restore_child",
            ])
            .env("NEXUS_TEST_RESTORE_DIR", dir.path())
            .env("NEXUS_TEST_FILE_JOURNAL_STOP", point)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(exit));
        let db = RedbStore::open(&path).unwrap();
        let mut sm = FullStateMachine::new(&db).unwrap();
        let (bytes, journal) = read_body_and_journal(&sm);
        assert_eq!(
            bytes,
            if committed {
                b"original".as_slice()
            } else {
                b"next"
            }
        );
        assert_eq!(
            sm.last_applied_index(),
            if committed { RESTORE } else { RESTORE - 1 }
        );
        assert_eq!(journal.len(), 1 + usize::from(committed));
        for _ in 0..2 {
            sm.apply(RESTORE, &command).unwrap();
        }
        let (bytes, journal) = read_body_and_journal(&sm);
        assert_eq!(bytes, b"original");
        assert_eq!(journal.len(), 2);
        assert_eq!(journal[0].after, journal[1].before);
        assert!(matches!(
            sm.apply(RESTORE + 1, &command).unwrap(),
            CommandResult::Error(reason) if reason == "restore target changed"
        ));
        let cold = RedbStore::open(dir.path().join("cold.redb")).unwrap();
        let mut restored = FullStateMachine::new(&cold).unwrap();
        restored.restore_snapshot(&sm.snapshot().unwrap()).unwrap();
        assert_eq!(read_body_and_journal(&restored), (bytes, journal));
    }
}

#[test]
fn missing_retained_body_refuses_restore_without_changing_the_live_file() {
    let db = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&db).unwrap();
    let (command, entry) = prepare_restore(&mut sm);
    let view = sm.selected_file_view().unwrap().unwrap();
    let old = FileMetadata::decode(entry.before.as_deref().unwrap()).unwrap();
    let current_row = view.metadata(PATH).unwrap();
    drop(view);
    assert!(sm
        .file_versions
        .delete(&object(&old.content_id))
        .unwrap()
        .is_some());
    assert!(matches!(
        sm.apply(RESTORE, &command).unwrap(),
        CommandResult::Error(reason) if reason == "recorded file body is unavailable"
    ));
    assert_eq!(
        sm.selected_file_view()
            .unwrap()
            .unwrap()
            .metadata(PATH)
            .unwrap(),
        current_row
    );
    assert_eq!(read_body_and_journal(&sm), (b"next".to_vec(), vec![entry]));
}
