//! Exercise the durable boundary between a target commit and parent settlement.
use super::*;
use crate::raft::{
    mount_parent::{Intent, Selection, Status},
    NewZone,
};
use crate::zone_op_journal::{NamespaceMount, OperationClaim, STATUS_PENDING};
use kernel::kernel::vfs_proto::zone_mount_request::Target::TargetZoneId;
use kernel::kernel::vfs_proto::ZoneMutationHeader;

fn open_mount_backend(dir: &std::path::Path, parent: &str, target: &str) -> ZoneRuntimeBackend {
    let (backend, _) = open_backend(dir);
    for zone in [parent, target] {
        let handle = backend
            .zm
            .create_zone_with(zone, NewZone::MountTarget)
            .unwrap();
        assert!(handle.wait_for_leader(Duration::from_secs(10)));
    }
    backend
}

#[test]
fn losing_each_target_reply_recovers_the_original_mount_and_release_after_restart() {
    const PARENT: &str = "library-parent";
    const TARGET: &str = "library-target";
    const PATH: &str = "/books";
    let directory = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(directory.path(), PARENT, TARGET);

    for (kind, id, expected_links) in [("mount", "grant-books", 1), ("unmount", "release-books", 0)]
    {
        let granting = kind == "mount";
        {
            let backend = open();
            let source = backend.zm.get_zone(PARENT).unwrap();
            let target = backend.zm.get_zone(TARGET).unwrap().consensus_node();
            let rt = source.runtime_handle();
            let mounts::ParentSlot::Selected(parent, generation) = rt
                .block_on(mounts::select_mount_parent(
                    &source,
                    (!granting).then_some(PATH),
                    None,
                ))
                .unwrap()
            else {
                panic!("expected a selected mount parent")
            };
            let intent = if granting {
                assert!(generation.is_none());
                let target = rt
                    .block_on(target.confirmed_read(|sm| sm.mount_reference_target()))
                    .unwrap()
                    .unwrap();
                Intent::Mount {
                    path: PATH.into(),
                    selection: Selection {
                        target,
                        zone: TARGET.into(),
                        subtree: "/".into(),
                        publication: None,
                    },
                }
            } else {
                assert!(generation.is_some());
                Intent::UnmountAt {
                    path: PATH.into(),
                    generation,
                }
            };
            let binding = NamespaceMount {
                zone: PARENT.into(),
                parent,
                intent,
            };
            let (hash, receipt_zone) = if granting {
                (request_hash(b"mount", &[PARENT, PATH, TARGET]), TARGET)
            } else {
                (request_hash(b"unmount", &[PARENT, PATH]), PARENT)
            };
            assert!(matches!(
                backend.journal.claim(
                    id,
                    hash,
                    kind,
                    receipt_zone,
                    OperationClaim::Namespace(binding.clone())
                ),
                Ok(BeginOutcome::Begin)
            ));
            let result = rt.block_on(source.advance_journaled_mount(
                id,
                &binding,
                None,
                |zone, work| async move {
                    let (receipt, count) = target.resolve_public_mount(PARENT, &zone, work).await?;
                    assert_eq!(receipt.operation, work);
                    assert_eq!(count, expected_links);
                    Err(RaftError::ProposalOutcomeUnknown(
                        "target response lost".into(),
                    ))
                },
            ));
            assert!(
                matches!(result, Err(RaftError::ProposalOutcomeUnknown(ref detail)) if detail == "target response lost")
            );
            let fact = rt
                .block_on(source.journaled_mount_result(id, &binding))
                .unwrap()
                .unwrap();
            assert_eq!(fact.status, Status::Pending);
            assert_eq!(
                backend.journal.lookup(id).unwrap().unwrap().status,
                STATUS_PENDING
            );
            assert_eq!(
                backend.zm.get_links_count_linearizable(TARGET).unwrap(),
                Some(expected_links)
            );
            backend.zm.shutdown();
        }
        let backend = open();
        let header = Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        });
        let receipt = if granting {
            backend.zone_mount(&ZoneMountRequest {
                parent: Some(PARENT.into()),
                mount_path: PATH.into(),
                target: Some(TargetZoneId(TARGET.into())),
                mutation: header,
                ..Default::default()
            })
        } else {
            backend.zone_unmount(&ZoneUnmountRequest {
                parent: Some(PARENT.into()),
                mount_path: PATH.into(),
                mutation: header,
                ..Default::default()
            })
        }
        .unwrap();
        assert!(receipt.replayed);
        assert_eq!(receipt.mount.unwrap().i_links_count, expected_links);
        assert_eq!(
            backend.zm.get_links_count_linearizable(TARGET).unwrap(),
            Some(expected_links)
        );
        backend.zm.shutdown();
    }
}

#[test]
fn two_physical_aliases_keep_independent_grants_across_a_cold_reopen() {
    const PARENT: &str = "library";
    const TARGET: &str = "teams";
    let directory = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(directory.path(), PARENT, TARGET);
    let header = |id: &str| {
        Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        })
    };
    let backend = open();
    let parent = backend.zm.get_zone(PARENT).unwrap();
    let generations = |handle: &crate::ZoneHandle| {
        handle
            .runtime_handle()
            .block_on(handle.consensus_node().confirmed_read(|state| {
                let id = state.mount_parent_identity()?.expect("committed parent").id;
                Ok((
                    id,
                    state.mount_generation_at(id, "/team")?,
                    state.mount_generation_at(id, "/public/team")?,
                ))
            }))
            .unwrap()
    };
    for (id, path, count) in [("standalone", "/team", 1), ("subtree", "/public/team", 2)] {
        let receipt = backend
            .zone_mount(&ZoneMountRequest {
                parent: Some(PARENT.into()),
                mount_path: path.into(),
                target: Some(TargetZoneId(TARGET.into())),
                mutation: header(id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(receipt.mount.unwrap().i_links_count, count);
    }
    let initial = generations(&parent);
    let first = initial.1.unwrap();
    let second = initial.2.unwrap();
    assert_ne!(first, second);
    let grants = |handle: &crate::ZoneHandle| {
        handle
            .runtime_handle()
            .block_on(handle.consensus_node().confirmed_read(|state| {
                Ok((
                    state.has_mount_grant(initial.0, first, None)?,
                    state.has_mount_grant(initial.0, second, None)?,
                ))
            }))
            .unwrap()
    };
    assert_eq!(grants(&backend.zm.get_zone(TARGET).unwrap()), (true, true));
    drop(parent);
    backend.zm.shutdown();
    drop(backend);

    let backend = open();
    let parent = backend.zm.get_zone(PARENT).unwrap();
    assert_eq!(generations(&parent), initial);
    let target = backend.zm.get_zone(TARGET).unwrap();
    assert_eq!(grants(&target), (true, true));
    let original = parent.get_metadata("/team").unwrap().unwrap();
    let release = backend
        .zone_unmount(&ZoneUnmountRequest {
            parent: Some(PARENT.into()),
            mount_path: "/public/team".into(),
            mutation: header("release-subtree"),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(release.mount.unwrap().i_links_count, 1);
    assert_eq!(generations(&parent), (initial.0, initial.1, None));
    assert_eq!(parent.get_metadata("/team").unwrap(), Some(original));
    assert_eq!(
        backend.zm.get_links_count_linearizable(TARGET).unwrap(),
        Some(1)
    );
    assert_eq!(grants(&target), (true, false));
    let legacy = target
        .get_metadata(crate::zone_manager::I_LINKS_COUNT_KEY)
        .unwrap();
    assert_eq!(
        crate::zone_manager::decode_links_count(legacy.as_deref()).unwrap(),
        0
    );
    backend.zm.shutdown();
}

#[test]
fn missing_mount_refusal_survives_restart_and_later_use_of_the_slot() {
    let directory = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(directory.path(), "library", "teams");
    let header = |id: &str| {
        Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        })
    };
    let remove = ZoneUnmountRequest {
        mutation: header("remove-missing"),
        parent: Some("library".into()),
        mount_path: "/books".into(),
        ..Default::default()
    };
    let failed_record = {
        let backend = open();
        assert!(matches!(
            backend.zone_unmount(&remove),
            Err(ZoneRuntimeError::Conflict(_))
        ));
        let record = backend.journal.lookup("remove-missing").unwrap().unwrap();
        assert_eq!(record.status, crate::zone_op_journal::STATUS_REJECTED);
        assert!(record
            .error
            .as_deref()
            .is_some_and(|message| !message.is_empty()));
        backend.zm.shutdown();
        record
    };
    let backend = open();
    let grant = backend
        .zone_mount(&ZoneMountRequest {
            mutation: header("publish-after-refusal"),
            parent: Some("library".into()),
            target: Some(TargetZoneId("teams".into())),
            mount_path: "/books".into(),
            ..Default::default()
        })
        .unwrap()
        .mount
        .unwrap();
    assert_eq!(grant.i_links_count, 1);
    assert!(matches!(
        backend.zone_unmount(&remove),
        Err(ZoneRuntimeError::Conflict(_))
    ));
    let retained = backend.journal.lookup("remove-missing").unwrap().unwrap();
    assert_eq!(retained.error, failed_record.error);
    assert_eq!(retained.status, failed_record.status);
    let row = backend
        .zm
        .get_zone("library")
        .unwrap()
        .get_metadata("/books")
        .unwrap()
        .unwrap();
    assert_eq!(
        crate::zone_manager::decode_file_metadata(&row)
            .unwrap()
            .target_zone_id,
        "teams"
    );
    assert_eq!(
        backend.zm.get_links_count_linearizable("teams").unwrap(),
        Some(1)
    );
    backend.zm.shutdown();
}

#[test]
fn unmounting_a_missing_flat_slot_preserves_the_original_namespace_and_refusal() {
    let directory = tempfile::tempdir().unwrap();
    let open = || {
        let (backend, _) = open_backend(directory.path());
        for zone in ["archive", "files"] {
            let handle = backend.zm.create_zone(zone).unwrap();
            assert!(handle.wait_for_leader(Duration::from_secs(10)));
        }
        backend
    };
    let request = |id: &str, path: &str| ZoneUnmountRequest {
        parent: Some("archive".into()),
        mount_path: path.into(),
        mutation: Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let query = |backend: &ZoneRuntimeBackend, id: &str| {
        backend
            .get_zone_operation(&GetZoneOperationRequest {
                operation_id: id.into(),
                ..Default::default()
            })
            .unwrap()
    };
    let backend = open();
    let parent = backend.zm.get_zone("archive").unwrap();
    for (id, path) in [("empty-refusal", "/empty"), ("sibling-refusal", "/later")] {
        let refusal = backend.zone_unmount(&request(id, path)).unwrap_err();
        assert!(
            matches!(refusal, ZoneRuntimeError::Conflict(_)),
            "{refusal:?}"
        );
        assert_eq!(
            query(&backend, id).status,
            crate::zone_op_journal::STATUS_REJECTED
        );
        assert!(
            parent
                .runtime_handle()
                .block_on(
                    parent
                        .consensus_node()
                        .confirmed_read(|sm| sm.mount_parent_identity())
                )
                .unwrap()
                .is_none(),
            "refusing an absent path enrolled the parent"
        );
        if path == "/empty" {
            backend
                .zm
                .mount("archive", "/sibling", "files", true)
                .unwrap();
        }
    }
    backend
        .zm
        .mount("archive", "/later", "files", true)
        .unwrap();
    let original = parent.get_metadata("/later").unwrap().unwrap();
    let sibling = parent.get_metadata("/sibling").unwrap().unwrap();
    drop(parent);
    backend.zm.shutdown();
    drop(backend);

    let backend = open();
    let parent = backend.zm.get_zone("archive").unwrap();
    let replay = backend
        .zone_unmount(&request("sibling-refusal", "/later"))
        .unwrap_err();
    assert!(matches!(replay, ZoneRuntimeError::Conflict(_)));
    assert_eq!(
        query(&backend, "sibling-refusal").status,
        crate::zone_op_journal::STATUS_REJECTED
    );
    let fresh = backend
        .zone_unmount(&request("remove-existing", "/later"))
        .unwrap_err();
    assert!(matches!(fresh, ZoneRuntimeError::RecoveryRequired(_)));
    assert_eq!(parent.get_metadata("/later").unwrap(), Some(original));
    assert_eq!(parent.get_metadata("/sibling").unwrap(), Some(sibling));
    assert_eq!(
        backend.zm.get_links_count_linearizable("files").unwrap(),
        Some(2)
    );
    backend.zm.shutdown();
}

mod declarations;
mod runtime;
