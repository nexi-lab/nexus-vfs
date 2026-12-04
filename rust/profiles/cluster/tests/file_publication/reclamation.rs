use super::workspace::Workspace;
use super::*;
use nexus_raft::raft::file_publication_trials::{journal::Change, PAGE};
use nexus_raft::raft::{FullStateMachine, StateMachine};
use nexus_raft::transport::proto::nexus::core::FileMetadata;
use prost::Message;

fn begin(w: &Workspace, bytes: &[u8]) -> u64 {
    let reply = w.apply(Command::FileVersion(Operation::Start(bytes.to_vec())));
    let CommandResult::Value(id) = reply else {
        panic!("{reply:?}")
    };
    u64::from_be_bytes(id.try_into().unwrap())
}

fn reclaim(stage: u64, observed_size: u64) -> Command {
    Command::FileVersion(Operation::ReclaimStage {
        stage,
        observed_size,
    })
}

fn publish(stage: u64, size: u64) -> Command {
    let path = "/archive/winner";
    Command::FileVersion(Operation::Publish {
        key: path.into(),
        attributes: FileMetadata {
            path: path.into(),
            ..Default::default()
        }
        .encode_to_vec(),
        stage,
        size,
        expected: None,
        change: Change::proposed(None),
    })
}

fn counts(sm: &FullStateMachine) -> (usize, usize, usize) {
    sm.published_file_view()
        .unwrap()
        .unwrap()
        .objects_and_stages()
        .unwrap()
}

#[test]
fn unpublished_stage_fences_a_delayed_writer_and_resumes_from_a_cold_snapshot() {
    let w = Workspace::new();
    let owner = w.new_owner();
    let predecessor = w.track(owner, "/left/keep", b"first");
    let ctx = OperationContext::new("owner", "root", true, None, true);
    assert!(
        w.observer
            .write("/right/keep", &ctx, b"second", 0)
            .unwrap()
            .hit
    );
    let successor = w
        .observer
        .read("/right/keep", &ctx, 0, 0)
        .unwrap()
        .content_id
        .unwrap();
    let page = vec![13; PAGE];
    let stage = begin(&w, &page);
    for n in 1..9 {
        assert!(matches!(
            w.apply(Command::FileVersion(Operation::Extend {
                stage,
                offset: (n * PAGE) as u64,
                bytes: page.clone()
            })),
            CommandResult::Success
        ));
    }
    let total = (9 * PAGE) as u64;
    assert!(matches!(
        w.apply(reclaim(stage, PAGE as u64)),
        CommandResult::Success
    ));
    assert_eq!(counts(&w.cold_image()), (2, 1, 11));
    assert!(matches!(
        w.apply(reclaim(stage, total)),
        CommandResult::Success
    ));
    assert_eq!(counts(&w.cold_image()), (2, 1, 7));

    // Even with the exact remaining prefix, a paused writer cannot expose or extend it.
    let prefix = (5 * PAGE) as u64;
    for delayed in [
        publish(stage, total),
        publish(stage, prefix),
        Command::FileVersion(Operation::Extend {
            stage,
            offset: prefix,
            bytes: page,
        }),
    ] {
        assert!(matches!(w.apply(delayed), CommandResult::Error(_)));
    }
    let mut restored = w.cold_image();
    let command = reclaim(stage, total);
    for expected in [(2, 1, 3), (2, 0, 2), (2, 0, 2)] {
        assert!(matches!(w.apply(command.clone()), CommandResult::Success));
        let next = restored.last_applied_index() + 1;
        assert!(matches!(
            restored.apply(next, &command).unwrap(),
            CommandResult::Success
        ));
        assert_eq!(counts(&restored), expected);
        assert_eq!(counts(&w.cold_image()), expected);
    }
    let view = restored.published_file_view().unwrap().unwrap();
    assert!(view.metadata("/archive/winner").unwrap().is_none());
    assert_eq!(view.file_body(&predecessor, 0, None).unwrap(), b"first");
    assert_eq!(view.file_body(&successor, 0, None).unwrap(), b"second");
    assert_eq!(view.journal_entries(&owner).unwrap().len(), 2);
}

#[test]
fn a_winning_publication_survives_delayed_reclamation_and_empty_stages_can_retire() {
    let w = Workspace::new();
    let empty = begin(&w, b"");
    let stage = begin(&w, b"winner");
    assert!(matches!(
        w.apply(publish(stage, 6)),
        CommandResult::Value(_)
    ));
    assert!(matches!(w.apply(reclaim(empty, 0)), CommandResult::Success));
    assert!(matches!(w.apply(reclaim(stage, 6)), CommandResult::Success));
    assert_eq!(counts(&w.cold_image()), (1, 0, 1));
    let ctx = OperationContext::new("reader", "root", true, None, true);
    assert_eq!(
        w.observer
            .read("/right/winner", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(b"winner".as_slice())
    );
}

#[test]
fn four_refused_mounted_writes_release_only_their_provisional_pages() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = w.new_owner();
    let original = w.track(owner, "/left/guard", b"kept");
    let payload = vec![7; PAGE + 17];
    for _ in 0..4 {
        assert!(w
            .observer
            .write("/right/guard/child", &ctx, &payload, 0)
            .is_err());
    }
    let old = w.cold_image();
    let snapshot = old.published_file_view().unwrap().unwrap();
    assert_eq!(counts(&old), (1, 4, 9));
    let mut cursor = None;
    for _ in 0..4 {
        let (stage, size) = snapshot.next_provisional_stage(cursor).unwrap().unwrap();
        cursor = Some(stage);
        assert_eq!(size, payload.len() as u64);
        assert!(matches!(
            w.apply(reclaim(stage, size)),
            CommandResult::Success
        ));
    }
    assert!(snapshot.next_provisional_stage(cursor).unwrap().is_none());
    let restored = w.cold_image();
    assert_eq!(counts(&restored), (1, 0, 1));
    let view = restored.published_file_view().unwrap().unwrap();
    assert_eq!(view.file_body(&original, 0, None).unwrap(), b"kept");
    assert_eq!(view.journal_entries(&owner).unwrap().len(), 1);
    assert!(view.metadata("/archive/guard/child").unwrap().is_none());
}

pub(super) fn reclaim_next_provisional(manager: &ZoneManager, zone: &str) -> Option<(u64, u64)> {
    let node = manager.get_zone(zone).unwrap().consensus_node();
    manager.runtime_handle().block_on(async {
        let snapshot = node
            .read_linearizable(|state| state.published_file_view().unwrap().unwrap())
            .await
            .unwrap();
        let (stage, size) = snapshot.next_provisional_stage(None).unwrap()?;
        drop(snapshot);
        assert!(matches!(
            node.propose(reclaim(stage, size)).await.unwrap(),
            CommandResult::Success
        ));
        Some((stage, size))
    })
}
