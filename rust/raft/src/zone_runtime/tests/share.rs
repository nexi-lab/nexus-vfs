use super::*;
use crate::zone_manager::decode_file_metadata;
use kernel::kernel::vfs_proto::ZoneMutationHeader;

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
    source
        .set_metadata("/docs/papers", image.encode_to_vec(), Consistency::Sc)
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
            Some(expected.encode_to_vec())
        );
    }
    image.size = 22;
    source
        .set_metadata("/docs/papers", image.encode_to_vec(), Consistency::Sc)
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
        Some(expected.encode_to_vec())
    );
    manager.unmount("flat-shared", "/papers").unwrap();
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(1)
    );
    manager.shutdown();
}
