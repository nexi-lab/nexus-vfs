use super::*;
use crate::raft::{FullStateMachine, RaftStorage, StateMachine, ZonePersistence};
use crate::storage::RedbStore;
use crate::zone_manager::{decode_file_metadata, MountDecl, DT_MOUNT};
use kernel::kernel::vfs_proto::ZoneMutationHeader;

#[path = "../../../tests/common/zone_snapshot.rs"]
mod zone_snapshot;

#[test]
fn an_offline_parent_keeps_its_original_mount_when_the_flat_target_reports_zero() {
    check_retirement_with_an_offline_parent(false);
}

#[test]
fn an_offline_parent_keeps_its_counted_mount_when_the_boot_declaration_was_first() {
    check_retirement_with_an_offline_parent(true);
}

fn check_retirement_with_an_offline_parent(boot_first: bool) {
    let home = tempfile::tempdir().unwrap();
    let offline = tempfile::tempdir().unwrap();
    let (backend, _) = open_backend(home.path());
    for zone in ["parent", "files"] {
        assert!(backend
            .zm
            .create_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    let declarations = std::collections::BTreeMap::from([(
        "/boot".into(),
        MountDecl::subtree_of("files", "/books"),
    )]);
    let boot = || {
        backend.zm.bootstrap_static(&[], &declarations).unwrap();
        assert!(backend.zm.apply_topology("parent").unwrap());
    };
    if boot_first {
        boot();
    }
    backend
        .zm
        .mount("parent", "/manual", "files", true)
        .unwrap();
    if !boot_first {
        boot();
    }
    backend.zm.shutdown();
    drop(backend);

    let (backend, _) = open_backend(home.path());
    for zone in ["parent", "files"] {
        assert!(backend
            .zm
            .get_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    assert_eq!(
        backend.zm.unmount("parent", "/manual").unwrap().as_deref(),
        Some("files")
    );
    let contents = b"retained under the original alias".to_vec();
    backend
        .zm
        .get_zone("files")
        .unwrap()
        .set_metadata(
            "/books/title",
            contents.clone(),
            crate::zone_handle::Consistency::Sc,
        )
        .unwrap();
    let original = backend
        .zm
        .get_zone("parent")
        .unwrap()
        .get_metadata("/boot")
        .unwrap()
        .unwrap();
    let alias = decode_file_metadata(&original).unwrap();
    assert_eq!(
        (
            alias.entry_type,
            alias.target_zone_id.as_str(),
            alias.target_subtree.as_str()
        ),
        (DT_MOUNT, "files", "/books")
    );
    backend.zm.shutdown();
    drop(backend);

    // Only the stopped target and control group are available to the operator.
    let parent_disk = home.path().join("parent");
    let retained = offline.path().join("parent");
    std::fs::rename(&parent_disk, &retained).unwrap();
    let request = ZoneDeprovisionRequest {
        mutation: Some(ZoneMutationHeader {
            operation_id: "retire-files".into(),
            ..Default::default()
        }),
        zone_id: "files".into(),
        ..Default::default()
    };
    let verify_refusal = |path: &std::path::Path| {
        let (backend, journal) = open_backend(path);
        assert!(!backend.zm.hosts_zone("parent"));
        let target = backend.zm.get_zone("files").unwrap();
        assert!(target.wait_for_leader(Duration::from_secs(10)));
        assert_eq!(
            backend.zm.get_links_count_linearizable("files").unwrap(),
            Some(if boot_first { 1 } else { 0 })
        );
        let outcome = backend.zone_deprovision(&request);
        assert!(
            matches!(
                (boot_first, &outcome),
                (true, Err(ZoneRuntimeError::Conflict(_)))
                    | (false, Err(ZoneRuntimeError::RecoveryRequired(_)))
            ),
            "{outcome:?}"
        );
        let record = journal.lookup("retire-files").unwrap();
        let expected_status = boot_first.then_some(crate::zone_op_journal::STATUS_REJECTED);
        assert_eq!(
            record.as_ref().map(|row| row.status.as_str()),
            expected_status
        );
        assert!(backend
            .deletion_authority()
            .unwrap()
            .deletion_info_checked("files")
            .unwrap()
            .is_none());
        assert_eq!(
            target.get_metadata("/books/title").unwrap().as_ref(),
            Some(&contents)
        );
        drop(target);
        backend.zm.shutdown();
    };
    verify_refusal(home.path());
    let restored = tempfile::tempdir().unwrap();
    for zone in [contracts::CONTROL_ZONE_ID, "files"] {
        let snapshot = zone_snapshot::zone_image(home.path(), zone, true);
        zone_snapshot::install_zone_image(restored.path(), zone, &snapshot);
    }
    verify_refusal(restored.path());
    verify_refusal(restored.path());
    std::fs::rename(&retained, &parent_disk).unwrap();
    let (backend, _) = open_backend(home.path());
    let parent = backend.zm.get_zone("parent").unwrap();
    assert!(parent.wait_for_leader(Duration::from_secs(10)));
    assert_eq!(parent.get_metadata("/boot").unwrap(), Some(original));
    assert_eq!(
        backend
            .zm
            .get_zone("files")
            .unwrap()
            .get_metadata("/books/title")
            .unwrap(),
        Some(contents)
    );
    backend.zm.shutdown();
}

#[test]
fn deprovision_preserves_a_zone_with_invalid_reference_evidence() {
    check_repaired_reference_count(crate::raft::NewZone::Plain);
}

#[test]
fn repairing_the_count_on_an_identified_volume_does_not_prove_it_has_no_mounts() {
    check_repaired_reference_count(crate::raft::NewZone::Identified);
}

#[test]
fn repairing_the_count_on_an_enrolled_target_allows_the_original_retirement() {
    check_repaired_reference_count(crate::raft::NewZone::MountTarget);
}

fn check_repaired_reference_count(format: crate::raft::NewZone) {
    use crate::raft::NewZone;
    use crate::zone_handle::Consistency;
    use crate::zone_manager::I_LINKS_COUNT_KEY;

    let (backend, journal, _home) = make_backend();
    let zone = "accounted-target";
    let header = |id: &str| {
        Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        })
    };
    let target = backend.zm.create_zone_with(zone, format).unwrap();
    assert!(target.wait_for_leader(Duration::from_secs(10)));
    assert_eq!(
        backend.zm.get_links_count_linearizable(zone).unwrap(),
        Some(0)
    );
    let request = |id: &str| ZoneDeprovisionRequest {
        mutation: header(id),
        zone_id: zone.into(),
        ..Default::default()
    };
    let registry = backend.deletion_authority().unwrap();
    for (id, value) in [
        ("short-count", vec![1]),
        ("negative-count", (-1_i64).to_be_bytes().to_vec()),
    ] {
        target
            .set_metadata(I_LINKS_COUNT_KEY, value.clone(), Consistency::Sc)
            .unwrap();
        let outcome = backend.zone_deprovision(&request(id));
        assert!(
            matches!(outcome, Err(ZoneRuntimeError::Internal(_))),
            "{outcome:?}"
        );
        assert!(journal.lookup(id).unwrap().is_none());
        assert!(backend.zm.get_links_count(zone).is_err());
        assert!(backend.zm.remove_local_replica(zone, false).is_err());
        assert!(registry.deletion_info_checked(zone).unwrap().is_none());
        assert_eq!(target.get_metadata(I_LINKS_COUNT_KEY).unwrap(), Some(value));
    }
    let zero = 0_i64.to_be_bytes().to_vec();
    target
        .set_metadata(I_LINKS_COUNT_KEY, zero.clone(), Consistency::Sc)
        .unwrap();
    drop(target);
    let retry = request("short-count");
    let outcome = backend.zone_deprovision(&retry);
    match format {
        NewZone::Plain | NewZone::Identified => {
            assert!(
                matches!(outcome, Err(ZoneRuntimeError::RecoveryRequired(_))),
                "{outcome:?}"
            );
            assert!(journal.lookup("short-count").unwrap().is_none());
            assert!(registry.deletion_info_checked(zone).unwrap().is_none());
            let target = backend.zm.get_zone(zone).unwrap();
            assert_eq!(target.get_metadata(I_LINKS_COUNT_KEY).unwrap(), Some(zero));
        }
        NewZone::MountTarget => {
            assert_eq!(outcome.unwrap().outcome, OUTCOME_DEPROVISIONED);
            let record = journal.lookup("short-count").unwrap().unwrap();
            let decision = registry.deletion_info_checked(zone).unwrap().unwrap();
            assert!(record.mount_retirement.is_some());
            assert_eq!(decision.mount_retirement, record.mount_retirement);
            assert!(backend.zone_deprovision(&retry).unwrap().replayed);
        }
    }
    backend.zm.shutdown();
}

/// A node that keeps its stores in the format of the previous release deletes
/// a zone with the journal row and the deletion record that release writes.
/// It removes its own replica as that release does, whatever the replica's
/// creation stamp says about its age.
#[test]
fn a_zone_in_the_released_format_is_deleted_with_the_rows_of_the_previous_release() {
    use std::collections::BTreeSet;

    let home = tempfile::tempdir().unwrap();
    let (backend, journal) = open_backend_as(home.path(), false);
    let zone = "flat-target";
    let operation = "delete-flat-target";
    let target = backend.zm.create_zone(zone).unwrap();
    assert!(target.wait_for_leader(Duration::from_secs(10)));
    drop(target);
    // The clock was ahead when this replica was created.
    crate::raft::ZonePersistence::open(home.path(), zone)
        .unwrap()
        .write_creation_epoch(u64::MAX)
        .unwrap();
    let request = ZoneDeprovisionRequest {
        mutation: Some(ZoneMutationHeader {
            operation_id: operation.into(),
            ..Default::default()
        }),
        zone_id: zone.into(),
        ..Default::default()
    };

    let receipt = backend.zone_deprovision(&request).unwrap();
    assert_eq!(receipt.outcome, OUTCOME_DEPROVISIONED);
    assert!(!receipt.replayed, "{receipt:?}");
    assert!(!backend.zm.hosts_zone(zone));
    assert!(!home.path().join(zone).exists());

    let control = backend.zm.get_zone(contracts::CONTROL_ZONE_ID).unwrap();
    let fields = |namespace: &'static str, key: &str| -> BTreeSet<String> {
        let row = crate::control_state_store::ControlStateStore::new(
            control.consensus_node(),
            control.runtime_handle(),
            namespace,
        )
        .get(key)
        .unwrap()
        .expect("the row is recorded");
        let row: serde_json::Value = serde_json::from_slice(&row).unwrap();
        row.as_object().unwrap().keys().cloned().collect()
    };
    let named = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    assert_eq!(
        fields(
            contracts::CONTROL_NS_ZONE_REGISTRY,
            &format!("deleted/{zone}")
        ),
        named(&[
            "deletion_epoch",
            "deleted_at_ms",
            "initiated_by_node",
            "operation_id"
        ])
    );
    assert_eq!(
        fields(contracts::CONTROL_NS_ZONE_OPS, operation),
        named(&[
            "operation_id",
            "request_hash",
            "kind",
            "zone_id",
            "status",
            "receipt",
            "error",
            "updated_at_ms"
        ])
    );
    assert_eq!(
        journal.lookup(operation).unwrap().unwrap().status,
        crate::zone_op_journal::STATUS_COMPLETED
    );
    assert!(backend.zone_deprovision(&request).unwrap().replayed);
    backend.zm.shutdown();
}
