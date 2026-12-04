use super::workspace::{set_mime, Workspace};
use super::*;
use kernel::meta_store::FileMetadata;
use nexus_raft::transport::proto::nexus::core::FileMetadata as WireMetadata;
use prost::Message;

#[test]
fn ordinary_attribute_updates_capture_the_previous_image_once() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = w.new_owner();
    let body = w.track(owner, "/left/book", b"v1");
    assert!(set_mime(&w.caller, &ctx, "/left/book", "text/plain"));
    assert!(set_mime(&w.observer, &ctx, "/right/book", "text/plain"));
    let cold = w.cold_image();
    let view = cold.published_file_view().unwrap().unwrap();
    let events = view.journal_entries(&owner).unwrap();
    assert_eq!(
        events.len(),
        2,
        "one real attribute change must join the active snapshot"
    );
    assert_eq!(events[1].before, events[0].after);
    let row = WireMetadata::decode(events[1].after.as_deref().unwrap()).unwrap();
    assert_eq!(row.content_id, body);
    assert_eq!(row.mime_type, "text/plain");
    assert_eq!(
        view.metadata("/archive/book").unwrap().as_deref(),
        events[1].after.as_deref()
    );
    assert_eq!(view.file_body(&body, 0, None).unwrap(), b"v1");
    w.files.unlink_file("/left/book", Some(owner)).unwrap();
    assert!(set_mime(
        &w.observer,
        &ctx,
        "/right/book/part",
        "text/markdown"
    ));
    assert!(!set_mime(&w.caller, &ctx, "/left/book", "text/plain"));
    let cold = w.cold_image();
    let view = cold.published_file_view().unwrap().unwrap();
    let events = view.journal_entries(&owner).unwrap();
    assert_eq!(events.len(), 4);
    assert_eq!(events[3].path, "/archive/book/part");
    assert!(events[3].before.is_none());
    let leaf = WireMetadata::decode(events[3].after.as_deref().unwrap()).unwrap();
    assert!(view
        .file_body(&leaf.content_id, 0, None)
        .unwrap()
        .is_empty());
}

fn directory(key: &str) -> Command {
    Command::SetMetadata {
        key: key.into(),
        value: WireMetadata {
            path: key.into(),
            entry_type: 1,
            ..Default::default()
        }
        .encode_to_vec(),
    }
}

#[test]
fn reserved_ancestors_and_descendants_share_one_snapshot_owner() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = w.new_owner();
    let rival = w.new_owner();
    w.track(owner, "/left/ledger", b"before");
    w.files.unlink_file("/left/ledger", Some(owner)).unwrap();
    let child = "/left/ledger/one/two";
    let attempted = w.files.replace_file(
        FileMetadata {
            path: child.into(),
            ..Default::default()
        },
        b"rival",
        0,
        Some(rival),
    );
    assert!(
        attempted.is_err(),
        "a competing participant published below a reserved absent name"
    );
    assert!(matches!(
        w.apply(directory("/archive/ledger/deeper/raw")),
        CommandResult::Error(_)
    ));
    w.caller.write(child, &ctx, b"owned", 0).unwrap();
    assert!(w.caller.write("/left/ledger", &ctx, b"cover", 0).is_err());
    w.caller.sys_rename(child, "/left/moved", &ctx).unwrap();
    w.track(rival, "/left/ledgers/unrelated", b"sibling");
    w.track(rival, "/left/second/deleted", b"rival");
    w.files
        .unlink_file("/left/second/deleted", Some(rival))
        .unwrap();
    assert!(w
        .caller
        .sys_rename("/left/moved", "/left/second", &ctx)
        .is_err());
    assert!(
        w.caller
            .sys_rename("/left/moved", "/left/ledger/inside", &ctx)
            .unwrap()
            .success
    );
    let state = w.cold_image();
    let view = state.published_file_view().unwrap().unwrap();
    let paths: Vec<_> = view
        .journal_entries(&owner)
        .unwrap()
        .into_iter()
        .map(|entry| entry.path)
        .collect();
    assert_eq!(
        paths,
        [
            "/archive/ledger",
            "/archive/ledger",
            "/archive/ledger/one/two",
            "/archive/ledger/one/two",
            "/archive/moved",
            "/archive/moved",
            "/archive/ledger/inside"
        ]
    );
    assert_eq!(view.journal_entries(&rival).unwrap().len(), 3);
    assert!(view.metadata("/archive/second").unwrap().is_none());
    assert_eq!(
        w.observer
            .read("/right/ledger/inside", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(&b"owned"[..])
    );
}

#[test]
fn file_creation_preserves_the_directory_shape_across_mount_aliases() {
    let w = Workspace::new();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    w.caller.write("/left/item", &ctx, b"leaf", 0).unwrap();
    let child = w
        .caller
        .write("/left/item/missing/child", &ctx, b"nested", 0);
    assert!(
        child.is_err(),
        "ordinary writes allowed a regular file to become a parent"
    );
    assert!(matches!(
        w.apply(directory("/archive/item/missing/dir")),
        CommandResult::Error(_)
    ));
    w.caller
        .write("/left/items/missing/child", &ctx, b"sibling", 0)
        .unwrap();
    assert!(w
        .caller
        .write("/left/items", &ctx, b"cover directory", 0)
        .is_err());
    assert_eq!(
        w.observer
            .read("/right/item", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(&b"leaf"[..])
    );
    assert_eq!(
        w.observer
            .read("/right/items/missing/child", &ctx, 0, 0)
            .unwrap()
            .data
            .as_deref(),
        Some(&b"sibling"[..])
    );
}
