use super::*;

fn move_command() -> Command {
    Command::FileVersion(Operation::Rename {
        from: "/archive/from".into(),
        to: "/archive/to".into(),
        event: [0, 0, 0, 0, 0, 17, 0x70, 0, 0x80, 0, 1, 2, 3, 4, 5, 6],
    })
}

#[test]
#[ignore = "subprocess for the committed rename interruption test"]
fn interrupt_move() {
    let db = RedbStore::open(std::env::var_os("NEXUS_TEST_FILE_JOURNAL_DB").unwrap()).unwrap();
    let mut state = FullStateMachine::new(&db).unwrap();
    let index = state.last_applied_index() + 1;
    assert!(matches!(
        state.apply(index, &move_command()).unwrap(),
        CommandResult::Value(_)
    ));
    assert_eq!(
        std::env::var("NEXUS_TEST_FILE_JOURNAL_STOP").unwrap(),
        "rename-after-commit"
    );
    std::process::exit(73)
}

#[test]
fn interrupted_rename_recovers_both_names_and_replays_the_same_two_events() {
    let disk = tempfile::tempdir().unwrap();
    let owner = PARTICIPANT;
    let db = RedbStore::open_temporary().unwrap();
    let mut base = FullStateMachine::new(&db).unwrap();
    base.prepare_format_fixture();
    for (index, op) in [
        (
            1,
            Operation::activate_publication(ImportManifest::default().digest()),
        ),
        (2, Operation::OpenParticipant(owner)),
    ] {
        assert!(matches!(
            base.apply(index, &Command::FileVersion(op)).unwrap(),
            CommandResult::Success
        ));
    }
    let mut write = |stage, path, bytes: &[u8]| {
        base.apply(
            stage,
            &Command::FileVersion(Operation::Start(bytes.to_vec())),
        )
        .unwrap();
        assert!(matches!(
            base.apply(stage + 1, &publication(path, stage, bytes, true))
                .unwrap(),
            CommandResult::Value(_)
        ));
        let view = base.selected_file_view().unwrap().unwrap();
        FileMetadata::decode(view.metadata(path).unwrap().unwrap().as_slice())
            .unwrap()
            .content_id
    };
    let from = write(3, "/archive/from", b"source");
    let to = write(5, "/archive/to", b"target");
    let image = base.snapshot().unwrap();
    let previous_index = base.last_applied_index();
    let mut final_events = None;
    for (point, code, committed) in [
        ("after-journal", 72, false),
        ("rename-after-source-removal", 74, false),
        ("rename-after-commit", 73, true),
    ] {
        let path = disk.path().join(format!("{point}.redb"));
        {
            let db = RedbStore::open(&path).unwrap();
            FullStateMachine::new(&db)
                .unwrap()
                .restore_snapshot(&image)
                .unwrap();
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "raft::state_machine::file_versions::journal_tests::rename::interrupt_move",
            ])
            .env("NEXUS_TEST_FILE_JOURNAL_DB", &path)
            .env("NEXUS_TEST_FILE_JOURNAL_STOP", point)
            .status()
            .unwrap();
        assert_eq!(child.code(), Some(code), "{point}");
        let db = RedbStore::open(&path).unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        let view = state.selected_file_view().unwrap().unwrap();
        let identity = |name| {
            view.metadata(name)
                .unwrap()
                .map(|raw| FileMetadata::decode(raw.as_slice()).unwrap().content_id)
        };
        assert_eq!(
            identity("/archive/from"),
            (!committed).then(|| from.clone())
        );
        assert_eq!(
            identity("/archive/to"),
            Some(if committed { from.clone() } else { to.clone() })
        );
        assert_eq!(
            view.journal_entries(&owner).unwrap().len(),
            if committed { 4 } else { 2 }
        );
        assert_eq!(view.file_body(&from, 0, None).unwrap(), b"source");
        assert_eq!(view.file_body(&to, 0, None).unwrap(), b"target");
        assert_eq!(
            state.last_applied_index(),
            previous_index + u64::from(committed)
        );
        drop(view);
        for _ in 0..2 {
            state.apply(previous_index + 1, &move_command()).unwrap();
        }
        let done = state.selected_file_view().unwrap().unwrap();
        assert!(done.metadata("/archive/from").unwrap().is_none());
        let target = done.metadata("/archive/to").unwrap().unwrap();
        assert_eq!(
            FileMetadata::decode(target.as_slice()).unwrap().content_id,
            from
        );
        let history = done.journal_entries(&owner).unwrap();
        assert_eq!(history.len(), 4);
        if let Some(expected) = &final_events {
            assert_eq!(&history, expected);
        } else {
            final_events = Some(history);
        }
    }
}
