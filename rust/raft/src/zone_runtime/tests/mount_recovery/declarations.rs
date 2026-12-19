use super::*;
use kernel::kernel::vfs_proto::zone_mount_request::Target::TargetZoneId;

#[test]
fn boot_declaration_and_operator_keep_separate_grants_across_restarts() {
    use crate::raft::StateMachine;
    use crate::zone_manager::{decode_file_metadata, MountDecl, DT_MOUNT};
    const PARENT: &str = "library";
    const TARGET: &str = "teams";
    const PATH: &str = "/public/team";
    let dir = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(dir.path(), PARENT, TARGET);
    let declare = |backend: &ZoneRuntimeBackend, subtree: &str| {
        let declarations = std::collections::BTreeMap::from([(
            PATH.into(),
            MountDecl::subtree_of(TARGET, subtree),
        )]);
        backend.zm.bootstrap_static(&[], &declarations).unwrap();
        backend.zm.apply_topology(PARENT).unwrap()
    };
    let header = |id: &str| {
        Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        })
    };
    let view = |backend: &ZoneRuntimeBackend| {
        let group = backend.zm.get_zone(PARENT).unwrap();
        group
            .runtime_handle()
            .block_on(group.consensus_node().confirmed_read(|sm| {
                let id = sm.mount_parent_identity()?.unwrap().id;
                Ok((
                    id,
                    sm.mount_generation_at(id, "/team")?.unwrap(),
                    sm.mount_generation_at(id, PATH)?,
                    sm.last_applied_index(),
                ))
            }))
            .unwrap()
    };
    let backend = open();
    backend
        .zone_mount(&ZoneMountRequest {
            parent: Some(PARENT.into()),
            mount_path: "/team".into(),
            target: Some(TargetZoneId(TARGET.into())),
            mutation: header("independent-team"),
            ..Default::default()
        })
        .unwrap();
    backend.zm.shutdown();
    drop(backend);

    let backend = open();
    assert!(declare(&backend, "/east"));
    let (parent, original, boot, _) = view(&backend);
    let boot = boot.expect("published boot generation");
    assert_ne!(original, boot);
    let assert_grants = |backend: &ZoneRuntimeBackend, second: u64, live: bool| {
        let group = backend.zm.get_zone(TARGET).unwrap();
        let facts = group
            .runtime_handle()
            .block_on(group.consensus_node().confirmed_read(|sm| {
                Ok((
                    sm.has_mount_grant(parent, original, None)?,
                    sm.has_mount_grant(parent, second, None)?,
                    crate::zone_manager::read_links_count(sm)?,
                ))
            }))
            .unwrap();
        assert_eq!(facts, (true, live, 0));
    };
    assert_grants(&backend, boot, true);
    assert_eq!(
        backend.zm.get_links_count_linearizable(TARGET).unwrap(),
        Some(2)
    );
    backend.zm.shutdown();
    drop(backend);

    let backend = open();
    let initial = view(&backend);
    let target_index = || {
        let group = backend.zm.get_zone(TARGET).unwrap();
        group
            .runtime_handle()
            .block_on(
                group
                    .consensus_node()
                    .confirmed_read(|sm| Ok(sm.last_applied_index())),
            )
            .unwrap()
    };
    let original_index = target_index();
    for _ in 0..8 {
        assert!(declare(&backend, "/east"));
    }
    assert_eq!(
        target_index(),
        original_index,
        "unchanged boot committed a target write"
    );
    assert_eq!(
        view(&backend),
        initial,
        "unchanged boot committed a parent write"
    );
    // Discovery and ordinary mounts cannot revise the founder or the operator's grant.
    assert!(backend
        .zm
        .mount_subtree(PARENT, PATH, TARGET, "/west", true)
        .is_err());
    backend
        .zm
        .bootstrap_static(
            &[],
            &std::collections::BTreeMap::from([(
                "/team".into(),
                MountDecl::subtree_of(TARGET, "/west"),
            )]),
        )
        .unwrap();
    assert!(!backend.zm.apply_topology(PARENT).unwrap());
    assert!(backend
        .zm
        .get_zone(TARGET)
        .unwrap()
        .get_metadata("/west")
        .unwrap()
        .is_none());
    assert_eq!(
        view(&backend),
        initial,
        "conflicting subtree changed a live grant"
    );
    let row = backend
        .zm
        .get_zone(PARENT)
        .unwrap()
        .get_metadata(PATH)
        .unwrap()
        .unwrap();
    let row = decode_file_metadata(&row).unwrap();
    assert_eq!(
        (row.entry_type, row.target_subtree.as_str()),
        (DT_MOUNT, "/east")
    );
    assert!(declare(&backend, "/west"));
    let revised = view(&backend).2.unwrap();
    assert_ne!(revised, boot);
    assert_grants(&backend, boot, false);
    assert_grants(&backend, revised, true);
    assert_eq!(
        backend.zm.get_links_count_linearizable(TARGET).unwrap(),
        Some(2)
    );
    let release = backend
        .zone_unmount(&ZoneUnmountRequest {
            parent: Some(PARENT.into()),
            mount_path: PATH.into(),
            mutation: header("release-declared"),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(release.mount.unwrap().i_links_count, 1);
    assert_grants(&backend, boot, false);
    assert_grants(&backend, revised, false);
    assert!(declare(&backend, "/west"));
    let fresh = view(&backend).2.unwrap();
    assert_ne!(fresh, boot);
    assert_grants(&backend, fresh, true);
    backend.zm.shutdown();
}

#[test]
fn populated_parent_keeps_its_original_slot_while_declaration_awaits_adoption() {
    use crate::zone_manager::MountDecl;
    const PARENT: &str = "library";
    const TARGET: &str = "teams";
    let dir = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(dir.path(), PARENT, TARGET);
    let backend = open();
    // Seed the two independent durable facts written by a scalar publisher.
    let parent = backend.zm.get_zone(PARENT).unwrap();
    parent
        .set_metadata(
            "/team",
            crate::zone_manager::encode_mount_metadata("/team", PARENT, TARGET, "/east"),
            crate::zone_handle::Consistency::Sc,
        )
        .unwrap();
    backend
        .zm
        .get_zone(TARGET)
        .unwrap()
        .adjust_counter(crate::zone_manager::I_LINKS_COUNT_KEY, 1)
        .unwrap();
    drop(parent);
    let original = backend
        .zm
        .get_zone(PARENT)
        .unwrap()
        .get_metadata("/team")
        .unwrap()
        .unwrap();
    assert_eq!(
        backend.zm.get_links_count_linearizable(TARGET).unwrap(),
        Some(1)
    );
    backend.zm.shutdown();
    drop(backend);
    for _ in 0..2 {
        let backend = open();
        let parent = backend.zm.get_zone(PARENT).unwrap();
        let declaration = std::collections::BTreeMap::from([(
            "/public/team".into(),
            MountDecl::subtree_of(TARGET, "/east"),
        )]);
        backend.zm.bootstrap_static(&[], &declaration).unwrap();
        assert!(!backend.zm.apply_topology(PARENT).unwrap());
        let last = parent.consensus_node().last_index();
        for _ in 0..2 {
            assert!(!backend.zm.apply_topology(PARENT).unwrap());
            assert_eq!(
                parent.consensus_node().last_index(),
                last,
                "unresolved adoption committed another proposal"
            );
            assert_eq!(backend.zm.pending_mounts(), declaration);
            assert_eq!(
                parent.get_metadata("/team").unwrap().as_ref(),
                Some(&original)
            );
            assert!(parent.get_metadata("/public/team").unwrap().is_none());
            assert_eq!(
                backend.zm.get_links_count_linearizable(TARGET).unwrap(),
                Some(1)
            );
        }
        backend.zm.shutdown();
    }
}

#[test]
fn boot_resumes_a_committed_target_grant_after_losing_its_reply() {
    use crate::raft::mount_parent::Operation;
    use crate::zone_manager::MountDecl;
    const PARENT: &str = "library";
    const TARGET: &str = "teams";
    const PATH: &str = "/books";
    let dir = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(dir.path(), PARENT, TARGET);
    let (owner, generation) = {
        let backend = open();
        let parent = backend.zm.get_zone(PARENT).unwrap();
        let target = backend.zm.get_zone(TARGET).unwrap().consensus_node();
        let source = parent.consensus_node();
        let ids = parent.runtime_handle().block_on(async {
            let owner = parent.ensure_mount_parent().await.unwrap().id;
            let physical = target
                .confirmed_read(|sm| sm.mount_reference_target())
                .await
                .unwrap()
                .unwrap();
            source
                .commit_parent_mount(Operation::EnableDeclarations { parent: owner })
                .await
                .unwrap();
            let outcome = source
                .commit_parent_mount(Operation::Declare {
                    parent: owner,
                    path: PATH.into(),
                    selection: Selection {
                        target: physical,
                        zone: TARGET.into(),
                        subtree: "/".into(),
                        publication: None,
                    },
                })
                .await
                .unwrap();
            assert_eq!(outcome.status, Status::Pending);
            let work = source
                .confirmed_read(|sm| sm.pending_mount_transfer(physical, TARGET))
                .await
                .unwrap()
                .unwrap();
            target
                .commit_queued_mount(PARENT, TARGET, work, false)
                .await
                .unwrap();
            (owner, outcome.generation.unwrap())
        });
        assert!(parent.get_metadata(PATH).unwrap().is_none());
        assert_eq!(
            backend.zm.get_links_count_linearizable(TARGET).unwrap(),
            Some(1)
        );
        backend.zm.shutdown();
        ids
    };
    let backend = open();
    let parent = backend.zm.get_zone(PARENT).unwrap();
    let declarations =
        std::collections::BTreeMap::from([(PATH.into(), MountDecl::whole_zone(TARGET))]);
    backend.zm.bootstrap_static(&[], &declarations).unwrap();
    assert!(backend.zm.apply_topology(PARENT).unwrap());
    let recovered = parent
        .runtime_handle()
        .block_on(
            parent
                .consensus_node()
                .confirmed_read(|sm| sm.mount_generation_at(owner, PATH)),
        )
        .unwrap();
    assert_eq!(recovered, Some(generation));
    let row = parent.get_metadata(PATH).unwrap().unwrap();
    assert_eq!(
        crate::zone_manager::decode_file_metadata(&row)
            .unwrap()
            .target_zone_id,
        TARGET
    );
    assert_eq!(
        backend.zm.get_links_count_linearizable(TARGET).unwrap(),
        Some(1)
    );
    backend.zm.shutdown();
}
