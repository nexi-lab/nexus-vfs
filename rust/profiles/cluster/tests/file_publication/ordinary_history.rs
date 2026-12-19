use super::{workspace::Workspace, *};
use nexus_raft::raft::{FileChangeKind, FileHistory, VersionSide};
use std::num::NonZeroU8;

fn history(w: &Workspace) -> FileHistory {
    let zone = w.manager.get_zone("documents").unwrap();
    w.manager
        .runtime_handle()
        .block_on(zone.file_history())
        .unwrap()
        .unwrap()
}

#[test]
fn a_consumer_resumes_from_the_owner_after_missing_two_ordinary_writes() {
    let w = Workspace::new();
    let ctx = OperationContext::new("writer", "root", true, None, true);
    let path = "/left/file";
    let alias = "/right/file";
    let key = "/archive/file";
    let one = NonZeroU8::MIN;
    assert!(w.caller.write(path, &ctx, b"first", 0).unwrap().hit);
    let pinned = history(&w);
    let [(first, change)] = pinned.changes_after(None, one).unwrap().try_into().unwrap();
    assert_eq!(change.kind, FileChangeKind::Write);
    assert_eq!(change.participant, None);
    assert_eq!(change.path, key);

    for bytes in [b"second".as_slice(), b"third"] {
        assert!(w.observer.write(alias, &ctx, bytes, 0).unwrap().hit);
        assert_eq!(
            w.caller.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(bytes)
        );
    }
    assert!(pinned.changes_after(Some(&first), one).unwrap().is_empty());

    let current = history(&w);
    let [(second, change)] = current
        .changes_after(Some(&first), one)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(change.participant, None);
    let [(third, _)] = current
        .changes_after(Some(&second), one)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(!second.same_mutation(&third));
    assert!(current.changes_after(Some(&third), one).unwrap().is_empty());
    for (position, side, bytes) in [
        (&first, VersionSide::After, b"first".as_slice()),
        (&second, VersionSide::Before, b"first"),
        (&second, VersionSide::After, b"second"),
        (&third, VersionSide::Before, b"second"),
        (&third, VersionSide::After, b"third"),
    ] {
        assert_eq!(
            current
                .body(key, position, side, 0, None)
                .unwrap()
                .as_deref(),
            Some(bytes)
        );
    }
    assert_eq!(
        current
            .body(key, &second, VersionSide::After, 1, Some(3))
            .unwrap()
            .as_deref(),
        Some(b"eco".as_slice())
    );
    assert!(current
        .body("/archive/other", &second, VersionSide::After, 0, None)
        .unwrap()
        .is_none());

    let foreign = Workspace::new();
    assert!(foreign.caller.write(path, &ctx, b"other", 0).unwrap().hit);
    let other = history(&foreign);
    assert!(other.changes_after(Some(&first), one).is_err());
    assert!(other
        .body(key, &first, VersionSide::After, 0, None)
        .unwrap()
        .is_none());
}

#[test]
fn a_rename_across_pages_and_a_recreated_name_replay_in_commit_order() {
    let w = Workspace::new();
    let ctx = OperationContext::new("writer", "root", true, None, true);
    assert!(w.caller.write("/left/a", &ctx, b"from", 0).unwrap().hit);
    let owner = w.new_owner();
    w.track(owner, "/left/b", b"replaced");
    w.caller.sys_rename("/left/a", "/left/b", &ctx).unwrap();
    assert!(w.observer.unlink("/right/b", &ctx, false).unwrap().hit);
    assert!(
        w.observer
            .write("/right/b", &ctx, b"new file", 0)
            .unwrap()
            .hit
    );
    let view = history(&w);
    let changes = view.changes_after(None, NonZeroU8::MAX).unwrap();
    assert_eq!(changes.len(), 6);
    let [(depart, from), (arrive, to)] = &changes[2..4] else {
        unreachable!()
    };
    assert!(depart.same_mutation(arrive));
    assert_eq!(
        from.kind,
        FileChangeKind::MoveFrom {
            to: "/archive/b".into()
        }
    );
    assert_eq!(
        to.kind,
        FileChangeKind::MoveTo {
            from: "/archive/a".into()
        }
    );
    assert_eq!(from.participant, Some(owner));
    assert_eq!(to.participant, Some(owner));
    assert_eq!(
        view.changes_after(Some(depart), NonZeroU8::MIN).unwrap()[0].0,
        *arrive
    );
    assert_eq!(
        view.body("/archive/b", arrive, VersionSide::Before, 0, None)
            .unwrap()
            .as_deref(),
        Some(b"replaced".as_slice())
    );
    assert_eq!(
        view.body("/archive/b", arrive, VersionSide::After, 0, None)
            .unwrap()
            .as_deref(),
        Some(b"from".as_slice())
    );
    assert_eq!(changes[4].1.kind, FileChangeKind::Unlink);
    assert!(changes[4].1.after.is_none());
    assert_eq!(changes[5].1.kind, FileChangeKind::Write);
    assert!(changes[5].1.before.is_none());
    let cold = w.cold_image();
    let recorded = cold
        .published_file_view()
        .unwrap()
        .unwrap()
        .journal_records(&owner)
        .unwrap();
    assert_eq!(recorded.as_slice(), &changes[1..]);
}
