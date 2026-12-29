use super::*;
use crate::zone_manager::decode_file_metadata;
use kernel::kernel::vfs_proto::ZoneMutationHeader;

#[test]
fn copying_a_selected_mount_rechecks_its_generation_after_remount() {
    use crate::raft::NewZone;
    let home = tempfile::tempdir().unwrap();
    let (backend, _) = open_backend(home.path());
    let manager = &backend.zm;
    let source = manager.create_zone_with("catalog", NewZone::Plain).unwrap();
    let target = manager
        .create_zone_with("books", NewZone::MountTarget)
        .unwrap();
    let destination = manager.create_zone_with("copy", NewZone::Plain).unwrap();
    for zone in [&source, &target, &destination] {
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
    }
    let rt = target.runtime_handle();
    let selected = || {
        rt.block_on(
            source
                .consensus_node()
                .confirmed_read(|sm| sm.select_withdrawal("catalog", "/shelf", Some("books"))),
        )
        .unwrap()
        .unwrap()
    };
    let check = |slot| {
        rt.block_on(
            target
                .consensus_node()
                .confirms_mount_source("catalog", "books", Some(slot)),
        )
        .unwrap()
    };
    let mount = |path| {
        manager
            .mount_subtree("catalog", path, "books", "/", true)
            .unwrap()
    };
    mount("/shelf");
    let first = selected();
    mount("/archive");
    assert!(check(&first));
    manager.unmount("catalog", "/shelf").unwrap();
    mount("/shelf");
    let current = selected();
    assert_eq!(first.target, current.target);
    assert_eq!(first.parent, current.parent);
    assert_ne!(first.generation, current.generation);
    let publish = |slot| {
        rt.block_on(destination.publish_copied_mount("/shelf", &target, "catalog", Some(slot)))
    };
    assert!(matches!(
        publish(&first),
        Err(crate::raft::RaftError::InvalidState(_))
    ));
    assert!(destination.get_metadata("/shelf").unwrap().is_none());
    assert_eq!(
        manager.get_links_count_linearizable("books").unwrap(),
        Some(2)
    );
    assert_eq!(
        publish(&current).unwrap(),
        Some(crate::raft::mount_parent::Status::Mounted)
    );
    assert_eq!(
        manager.get_links_count_linearizable("books").unwrap(),
        Some(3)
    );
    drop((source, target, destination));
    manager.shutdown();
}

#[test]
fn sharing_a_subtree_requires_a_reference_for_each_nested_mount() {
    use crate::raft::NewZone;
    let home = tempfile::tempdir().unwrap();
    let offline = tempfile::tempdir().unwrap();
    let open = |zones: &[&str]| {
        let (backend, _) = open_backend(home.path());
        for name in zones.iter().copied().chain([contracts::CONTROL_ZONE_ID]) {
            assert!(backend
                .zm
                .get_zone(name)
                .unwrap()
                .wait_for_leader(Duration::from_secs(10)));
        }
        backend
    };
    let backend = open(&[]);
    for (zone, format) in [
        ("original", NewZone::Plain),
        ("shared", NewZone::Plain),
        ("books", NewZone::MountTarget),
    ] {
        let zone = backend.zm.create_zone_with(zone, format).unwrap();
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
    }
    backend
        .zm
        .mount_subtree("original", "/tree/shelf", "books", "/editions", true)
        .unwrap();
    backend.zm.shutdown();
    drop(backend);

    let books = home.path().join("books");
    let stopped = offline.path().join("books");
    std::fs::rename(&books, &stopped).unwrap();
    let backend = open(&["original", "shared"]);
    let first_share = backend.zm.share_subtree_core("original", "/tree", "shared");
    let published = backend
        .zm
        .get_zone("shared")
        .unwrap()
        .get_metadata("/shelf")
        .unwrap();
    backend.zm.shutdown();
    drop(backend);
    // A new physical target with the old name cannot satisfy the original source grant.
    // This node began `books` and founds no second zone under the id, so the
    // namesake is one an operator installs after taking the zone out of the
    // node's record of the zones it began.
    let record = crate::node_storage::host_directory(home.path())
        .unwrap()
        .join(crate::node_storage::ZONES_FILE);
    std::fs::remove_file(record).unwrap();
    let backend = open(&["original", "shared"]);
    let other = backend
        .zm
        .create_zone_with("books", NewZone::MountTarget)
        .unwrap();
    assert!(other.wait_for_leader(Duration::from_secs(10)));
    let different = backend.zm.share_subtree_core("original", "/tree", "shared");
    assert!(different.is_err(), "{different:?}");
    assert!(backend
        .zm
        .get_zone("shared")
        .unwrap()
        .get_metadata("/shelf")
        .unwrap()
        .is_none());
    drop(other);
    backend.zm.shutdown();
    drop(backend);
    std::fs::rename(&books, offline.path().join("replacement")).unwrap();
    std::fs::rename(&stopped, &books).unwrap();

    let backend = open(&["original", "shared", "books"]);
    let request = |id: &str| ZoneDeprovisionRequest {
        mutation: Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        }),
        zone_id: "books".into(),
        ..Default::default()
    };
    assert!(first_share.is_err(), "{first_share:?}");
    assert!(
        published.is_none(),
        "a missing target cannot authorize a new mount"
    );
    for _ in 0..2 {
        backend
            .zm
            .share_subtree_core("original", "/tree", "shared")
            .unwrap();
        assert_eq!(
            backend.zm.get_links_count_linearizable("books").unwrap(),
            Some(2)
        );
    }
    backend.zm.unmount("original", "/tree/shelf").unwrap();
    backend.zm.shutdown();
    drop(backend);

    let backend = open(&["original", "shared", "books"]);
    let selected = backend
        .zm
        .get_zone("shared")
        .unwrap()
        .get_metadata("/shelf")
        .unwrap()
        .unwrap();
    let selected = decode_file_metadata(&selected).unwrap();
    assert_eq!(
        (
            selected.target_zone_id.as_str(),
            selected.target_subtree.as_str()
        ),
        ("books", "/editions")
    );
    assert!(matches!(
        backend.zone_deprovision(&request("refuse-retirement")),
        Err(ZoneRuntimeError::Conflict(_))
    ));
    backend.zm.unmount("shared", "/shelf").unwrap();
    assert_eq!(
        backend
            .zone_deprovision(&request("retire-after-release"))
            .unwrap()
            .outcome,
        "DEPROVISIONED"
    );
    backend.zm.shutdown();
}

#[test]
fn copying_an_existing_flat_mount_preserves_attributes_and_counts_its_slot_once() {
    use crate::transport::proto::nexus::core::FileMetadata;
    use crate::zone_handle::Consistency;
    use prost::Message;
    let home = tempfile::tempdir().unwrap();
    let (backend, _) = open_backend(home.path());
    let manager = &backend.zm;
    for zone in ["flat-source", "flat-shared", "archive"] {
        assert!(manager
            .create_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    manager
        .mount_subtree("flat-source", "/docs/papers", "archive", "/corpus", true)
        .unwrap();
    let source = manager.get_zone("flat-source").unwrap();
    let mut image =
        decode_file_metadata(&source.get_metadata("/docs/papers").unwrap().unwrap()).unwrap();
    image.size = 17;
    image.mime_type = "application/test-mount".into();
    // Two occurrences of a field this reader does not know (field 100, varint).
    let with_extension = |image: &FileMetadata, value: u8| {
        let mut bytes = image.encode_to_vec();
        bytes.extend_from_slice(&[0xa0, 0x06, 1, 0xa0, 0x06, value]);
        bytes
    };
    source
        .set_metadata("/docs/papers", with_extension(&image, 7), Consistency::Sc)
        .unwrap();
    let expected = FileMetadata {
        path: "/papers".into(),
        zone_id: "flat-shared".into(),
        ..image.clone()
    };
    for _ in 0..2 {
        assert_eq!(
            manager
                .share_subtree_core("flat-source", "/docs", "flat-shared")
                .unwrap(),
            1
        );
        assert_eq!(
            manager.get_links_count_linearizable("archive").unwrap(),
            Some(2)
        );
        assert_eq!(
            manager
                .get_zone("flat-shared")
                .unwrap()
                .get_metadata("/papers")
                .unwrap(),
            Some(with_extension(&expected, 7))
        );
    }
    source
        .set_metadata("/docs/papers", with_extension(&image, 8), Consistency::Sc)
        .unwrap();
    assert!(manager
        .share_subtree_core("flat-source", "/docs", "flat-shared")
        .is_err());
    assert_eq!(
        manager
            .get_zone("flat-shared")
            .unwrap()
            .get_metadata("/papers")
            .unwrap(),
        Some(with_extension(&expected, 7))
    );
    manager.unmount("flat-shared", "/papers").unwrap();
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(1)
    );
    manager.shutdown();
}

#[test]
fn sharing_validates_namespace_rows_before_writing_and_preserves_file_attributes() {
    use crate::transport::proto::nexus::core::FileMetadata;
    use crate::zone_handle::Consistency;
    use prost::Message;

    let home = tempfile::tempdir().unwrap();
    let (backend, _) = open_backend(home.path());
    let manager = &backend.zm;
    let source = manager.create_zone("source").unwrap();
    let dest = manager.create_zone("dest").unwrap();
    for zone in [&source, &dest] {
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
    }
    let root = FileMetadata {
        path: "/tree".into(),
        ..Default::default()
    };
    let file = FileMetadata {
        path: "/tree/a".into(),
        content_id: "body".into(),
        ..Default::default()
    };
    let wire_image = |row: &FileMetadata| {
        let mut bytes = row.encode_to_vec();
        bytes.extend_from_slice(&[0xa0, 0x06, 7]);
        bytes
    };
    for row in [&root, &file] {
        // Stale earlier occurrence of the singular path field.
        let mut image = vec![0x0a, 1, b'x'];
        image.extend_from_slice(&wire_image(row));
        source
            .set_metadata(&row.path, image, Consistency::Sc)
            .unwrap();
    }
    let share = || manager.share_subtree_core("source", "/tree", "dest");
    source
        .set_metadata("/tree/z", vec![0xff], Consistency::Sc)
        .unwrap();
    assert!(share().unwrap_err().to_string().contains("source:/tree/z"));
    assert!(dest.get_metadata("/a").unwrap().is_none());
    source.delete_metadata("/tree/z", Consistency::Sc).unwrap();
    dest.set_metadata("/a", vec![0xff], Consistency::Sc)
        .unwrap();
    assert!(share()
        .unwrap_err()
        .to_string()
        .contains("destination entry '/a'"));
    assert_eq!(dest.get_metadata("/a").unwrap(), Some(vec![0xff]));
    dest.delete_metadata("/a", Consistency::Sc).unwrap();
    let expected = [
        FileMetadata {
            path: "/".into(),
            zone_id: "dest".into(),
            entry_type: crate::zone_manager::DT_DIR,
            ..root
        },
        FileMetadata {
            path: "/a".into(),
            zone_id: "dest".into(),
            ..file
        },
    ];
    for _ in 0..2 {
        assert_eq!(share().unwrap(), 2);
        for row in &expected {
            assert_eq!(dest.get_metadata(&row.path).unwrap(), Some(wire_image(row)));
        }
    }
    manager.shutdown();
}
