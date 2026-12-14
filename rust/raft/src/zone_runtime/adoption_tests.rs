use super::*;
use crate::control_state_store::ControlStateStore;
use crate::raft::Command;
use contracts::{CONTROL_NS_ZONE_OPS, CONTROL_NS_ZONE_REGISTRY, CONTROL_ZONE_ID, ROOT_ZONE_ID};
use std::sync::atomic::{AtomicUsize, Ordering};

const NODE: u64 = 7;

/// One node hosting its private root and a control zone, as a founder does.
fn founder() -> (Arc<ZoneManager>, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let manager = ZoneManager::with_node_id(
        "adoption",
        NODE,
        directory.path().to_str().unwrap(),
        Vec::new(),
        "127.0.0.1:0",
        None,
        None,
        None,
    )
    .unwrap();
    for zone in [ROOT_ZONE_ID, CONTROL_ZONE_ID] {
        let zone = manager.create_zone(zone).unwrap();
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
    }
    (manager, directory)
}

fn store(manager: &ZoneManager, zone: &str, namespace: &'static str) -> ControlStateStore {
    let zone = manager.get_zone(zone).unwrap();
    ControlStateStore::new(zone.consensus_node(), zone.runtime_handle(), namespace)
}

fn registry(manager: &ZoneManager, zone: &str) -> ZoneDeletionRegistry {
    let zone = manager.get_zone(zone).unwrap();
    ZoneDeletionRegistry::new(zone.consensus_node(), zone.runtime_handle(), NODE)
}

fn shared_runtime(manager: &Arc<ZoneManager>) -> ZoneRuntimeBackend {
    let control = manager.get_zone(CONTROL_ZONE_ID).unwrap();
    ZoneRuntimeBackend::new(
        Arc::clone(manager),
        ZoneOpJournal::new(control.consensus_node(), control.runtime_handle()),
        Arc::new(registry(manager, CONTROL_ZONE_ID)),
    )
}

/// Counts the zone-runtime records the control zone commits from here on.
/// The zone's log also carries entries of its own, such as its member
/// address, so the log index cannot tell what a takeover wrote.
fn control_writes(manager: &ZoneManager) -> Arc<AtomicUsize> {
    let writes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&writes);
    manager
        .get_zone(CONTROL_ZONE_ID)
        .unwrap()
        .consensus_node()
        .register_apply_observer(Arc::new(move |entry| {
            if let Command::PutControlState { namespace, .. }
            | Command::DeleteControlState { namespace, .. } = entry.command
            {
                if [CONTROL_NS_ZONE_OPS, CONTROL_NS_ZONE_REGISTRY].contains(&namespace.as_str()) {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    writes
}

fn operation(id: &str, zone: &str, status: &str) -> Vec<u8> {
    serde_json::to_vec(&JournalRecord {
        operation_id: id.into(),
        request_hash: request_hash(b"create", &[zone]),
        kind: "create".into(),
        zone_id: zone.into(),
        status: status.into(),
        receipt: (status == "COMPLETED").then(|| zone.as_bytes().to_vec()),
        error: (status == "REJECTED").then(|| "refused".into()),
        updated_at_ms: 1,
        mount_retirement: None,
        namespace_mount: None,
        pending_membership: None,
    })
    .unwrap()
}

/// Places a record as an earlier daemon left it. The journal admits a new
/// row from any writer and a change to one only as a leader's decision.
fn seed(store: &ControlStateStore, key: &str, value: &[u8]) {
    assert!(store.put_if_absent(key, value).unwrap());
}

fn deletion(epoch: u64) -> Vec<u8> {
    format!(r#"{{"deletion_epoch":{epoch},"deleted_at_ms":{epoch},"initiated_by_node":{NODE}}}"#)
        .into_bytes()
}

#[test]
fn a_shared_runtime_takes_over_the_local_root_records_once() {
    let (manager, _directory) = founder();
    let private = store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_OPS);
    let statuses = [
        ("finished", "COMPLETED"),
        ("waiting", "PENDING"),
        ("refused", "REJECTED"),
    ];
    for (id, status) in statuses {
        seed(&private, id, &operation(id, "library", status));
    }
    let epoch = 5;
    seed(
        &store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_REGISTRY),
        "deleted/retired",
        &deletion(epoch),
    );

    let writes = control_writes(&manager);
    let runtime = shared_runtime(&manager);
    assert_eq!(runtime.adopt_local_root().unwrap(), 4);
    assert_eq!(writes.load(Ordering::SeqCst), 4);

    let shared = store(&manager, CONTROL_ZONE_ID, CONTROL_NS_ZONE_OPS);
    for (id, status) in statuses {
        assert_eq!(shared.get(id).unwrap(), private.get(id).unwrap());
        assert_eq!(runtime.journal.get(id).unwrap().unwrap().status, status);
    }
    let deletions = registry(&manager, CONTROL_ZONE_ID);
    assert_eq!(
        deletions.deletion_epoch_checked("retired").unwrap(),
        Some(epoch)
    );

    assert_eq!(runtime.adopt_local_root().unwrap(), 0);
    assert_eq!(writes.load(Ordering::SeqCst), 4);
    manager.shutdown();
}

#[test]
fn a_founder_whose_root_holds_no_records_proposes_nothing() {
    let (manager, _directory) = founder();
    let writes = control_writes(&manager);
    assert_eq!(shared_runtime(&manager).adopt_local_root().unwrap(), 0);
    assert_eq!(writes.load(Ordering::SeqCst), 0);
    manager.shutdown();
}

#[test]
fn a_takeover_stopped_between_two_records_finishes_on_the_next_attempt() {
    let (manager, _directory) = founder();
    let private = store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_OPS);
    let shared = store(&manager, CONTROL_ZONE_ID, CONTROL_NS_ZONE_OPS);
    for id in ["first", "second", "third"] {
        seed(&private, id, &operation(id, "library", "COMPLETED"));
    }
    seed(
        &shared,
        "first",
        &operation("first", "library", "COMPLETED"),
    );

    assert_eq!(shared_runtime(&manager).adopt_local_root().unwrap(), 2);
    for id in ["first", "second", "third"] {
        assert_eq!(shared.get(id).unwrap(), private.get(id).unwrap());
    }
    manager.shutdown();
}

#[test]
fn the_shared_journal_keeps_its_record_of_an_operation_both_hold() {
    let (manager, _directory) = founder();
    let private = store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_OPS);
    let shared = store(&manager, CONTROL_ZONE_ID, CONTROL_NS_ZONE_OPS);
    seed(
        &private,
        "reused",
        &operation("reused", "private-volume", "COMPLETED"),
    );
    seed(
        &private,
        "resumed",
        &operation("resumed", "library", "PENDING"),
    );
    let retained = [
        ("reused", operation("reused", "shared-volume", "COMPLETED")),
        ("resumed", operation("resumed", "library", "COMPLETED")),
    ];
    for (id, record) in &retained {
        seed(&shared, id, record);
    }

    let runtime = shared_runtime(&manager);
    assert_eq!(runtime.adopt_local_root().unwrap(), 0);
    for (id, record) in &retained {
        assert_eq!(shared.get(id).unwrap().as_ref(), Some(record));
    }
    let private_request = request_hash(b"create", &["private-volume"]);
    assert!(matches!(
        runtime
            .journal
            .begin("reused", private_request, "create", "private-volume"),
        Err(JournalError::Conflict(_))
    ));
    manager.shutdown();
}

#[test]
fn a_takeover_that_cannot_commit_reports_the_failure() {
    let directory = tempfile::tempdir().unwrap();
    let manager = ZoneManager::with_node_id(
        "adoption",
        NODE,
        directory.path().to_str().unwrap(),
        Vec::new(),
        "127.0.0.1:0",
        None,
        None,
        None,
    )
    .unwrap();
    let root = manager.create_zone(ROOT_ZONE_ID).unwrap();
    assert!(root.wait_for_leader(Duration::from_secs(10)));
    // No group has admitted this control replica, so nothing commits there.
    let control = manager.join_zone(CONTROL_ZONE_ID, true).unwrap();
    assert!(control.consensus_node().voters().is_empty());
    seed(
        &store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_OPS),
        "finished",
        &operation("finished", "library", "COMPLETED"),
    );

    shared_runtime(&manager).adopt_local_root().unwrap_err();
    manager.shutdown();
}

#[test]
fn a_pending_operation_takes_the_outcome_its_earlier_journal_recorded() {
    let (manager, _directory) = founder();
    let private = store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_OPS);
    let shared = store(&manager, CONTROL_ZONE_ID, CONTROL_NS_ZONE_OPS);
    for (id, status) in [("finished", "COMPLETED"), ("refused", "REJECTED")] {
        seed(&private, id, &operation(id, "library", status));
        seed(&shared, id, &operation(id, "library", "PENDING"));
    }

    let runtime = shared_runtime(&manager);
    assert_eq!(runtime.adopt_local_root().unwrap(), 2);
    let finished = runtime.journal.get("finished").unwrap().unwrap();
    assert_eq!(finished.status, "COMPLETED");
    assert_eq!(finished.receipt.as_deref(), Some(b"library".as_slice()));
    let refused = runtime.journal.get("refused").unwrap().unwrap();
    assert_eq!(refused.status, "REJECTED");
    assert_eq!(refused.error.as_deref(), Some("refused"));
    assert_eq!(runtime.adopt_local_root().unwrap(), 0);
    manager.shutdown();
}

#[test]
fn a_pending_membership_operation_is_settled_only_by_its_member() {
    let (manager, _directory) = founder();
    let private = store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_OPS);
    let shared = store(&manager, CONTROL_ZONE_ID, CONTROL_NS_ZONE_OPS);
    let payload = request_hash(b"create", &["library"]);
    // A pending create or join is recorded under the member chosen to run it.
    let addressed_to = |id: &str, member: u64| {
        let mut record: serde_json::Value =
            serde_json::from_slice(&operation(id, "library", "PENDING")).unwrap();
        record["request_hash"] = request_hash(
            b"member-operation",
            &[&member.to_string(), &payload.to_string()],
        )
        .into();
        record["pending_membership"] =
            serde_json::json!({ "member": member, "request_hash": payload });
        serde_json::to_vec(&record).unwrap()
    };
    let elsewhere = addressed_to("elsewhere", NODE + 1);
    for (id, pending) in [
        ("here", &addressed_to("here", NODE)),
        ("elsewhere", &elsewhere),
    ] {
        seed(&private, id, &operation(id, "library", "COMPLETED"));
        seed(&shared, id, pending);
    }

    let writes = control_writes(&manager);
    let runtime = shared_runtime(&manager);
    assert_eq!(runtime.adopt_local_root().unwrap(), 1);
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    let here = runtime.journal.get("here").unwrap().unwrap();
    assert_eq!(here.status, "COMPLETED");
    assert_eq!(here.receipt.as_deref(), Some(b"library".as_slice()));
    assert_eq!(shared.get("elsewhere").unwrap(), Some(elsewhere));
    manager.shutdown();
}

#[test]
fn the_shared_registry_keeps_its_record_of_a_zone_both_record() {
    let (manager, _directory) = founder();
    let private = store(&manager, ROOT_ZONE_ID, CONTROL_NS_ZONE_REGISTRY);
    let shared = store(&manager, CONTROL_ZONE_ID, CONTROL_NS_ZONE_REGISTRY);
    seed(&private, "deleted/twice", &deletion(20));
    seed(&shared, "deleted/twice", &deletion(10));

    assert_eq!(shared_runtime(&manager).adopt_local_root().unwrap(), 0);
    let deletions = registry(&manager, CONTROL_ZONE_ID);
    assert_eq!(deletions.deletion_epoch_checked("twice").unwrap(), Some(10));
    manager.shutdown();
}
