//! Exercise the durable boundary between a target commit and parent settlement.
use super::*;
use crate::raft::{
    mount_parent::{Intent, Selection, Status},
    NewZone,
};
use crate::zone_op_journal::{ClaimBinding, NamespaceMount, STATUS_PENDING};
use kernel::kernel::vfs_proto::ZoneMutationHeader;

#[test]
fn losing_each_target_reply_recovers_the_original_mount_and_release_after_restart() {
    const PARENT: &str = "library-parent";
    const TARGET: &str = "library-target";
    const PATH: &str = "/books";
    let directory = tempfile::tempdir().unwrap();
    let open = || {
        let (backend, _) = open_backend(directory.path());
        for name in [PARENT, TARGET] {
            let handle = backend
                .zm
                .create_zone_with(name, NewZone::MountTarget)
                .unwrap();
            assert!(handle.wait_for_leader(Duration::from_secs(10)));
        }
        backend
    };

    for (kind, id, expected_links) in [("mount", "grant-books", 1), ("unmount", "release-books", 0)]
    {
        let granting = kind == "mount";
        {
            let backend = open();
            let source = backend.zm.get_zone(PARENT).unwrap();
            let target = backend.zm.get_zone(TARGET).unwrap().consensus_node();
            let rt = source.runtime_handle();
            let (parent, generation) = rt.block_on(source.select_mount_parent(Some(PATH))).unwrap();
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
                    ClaimBinding::Namespace(binding.clone())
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
                parent_zone_id: PARENT.into(),
                mount_path: PATH.into(),
                target_zone_id: TARGET.into(),
                mutation: header,
                ..Default::default()
            })
        } else {
            backend.zone_unmount(&ZoneUnmountRequest {
                parent_zone_id: PARENT.into(),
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
