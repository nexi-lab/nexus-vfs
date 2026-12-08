use super::*;
use crate::zone_handle::Consistency;
use crate::zone_manager::{encode_mount_metadata, I_LINKS_COUNT_KEY};
use kernel::kernel::vfs_proto::ZoneMutationHeader;

fn header(id: &str) -> Option<ZoneMutationHeader> {
    Some(ZoneMutationHeader {
        operation_id: id.into(),
        ..Default::default()
    })
}

#[test]
fn a_zero_legacy_count_cannot_retire_a_zone_with_a_surviving_alias() {
    let dir = tempfile::tempdir().unwrap();
    let parent = contracts::ROOT_ZONE_ID;
    let target = "archive";
    let operation = "retire-legacy-archive";
    let request = ZoneDeprovisionRequest {
        zone_id: target.into(),
        mutation: header(operation),
        ..Default::default()
    };
    let surviving = {
        let (backend, _) = open_backend(dir.path());
        let directory = backend
            .zm
            .create_zone_with(parent, crate::raft::NewZone::Plain)
            .unwrap();
        let archive = backend
            .zm
            .create_zone_with(target, crate::raft::NewZone::Plain)
            .unwrap();
        for handle in [&directory, &archive] {
            assert!(handle.wait_for_leader(Duration::from_secs(10)));
        }
        archive
            .set_metadata("/proof", b"archived".to_vec(), Consistency::Sc)
            .unwrap();
        // On the old writer, removing the first of two aliases left this row
        // in the parent and an explicit zero in a separate Raft group.
        let row = encode_mount_metadata("/second", parent, target, "/");
        directory
            .set_metadata("/second", row.clone(), Consistency::Sc)
            .unwrap();
        archive
            .set_metadata(
                I_LINKS_COUNT_KEY,
                0_i64.to_be_bytes().to_vec(),
                Consistency::Sc,
            )
            .unwrap();
        assert_eq!(
            backend.zm.get_links_count_linearizable(target).unwrap(),
            Some(0)
        );
        backend.zm.shutdown();
        row
    };

    for _ in 0..2 {
        let (backend, journal) = open_backend(dir.path());
        let target_handle = backend.zm.get_zone(target).unwrap();
        assert!(target_handle.wait_for_leader(Duration::from_secs(10)));
        let refusal = backend.zone_deprovision(&request);
        assert!(
            matches!(refusal, Err(ZoneRuntimeError::RecoveryRequired(_))),
            "{refusal:?}"
        );
        assert!(journal.lookup(operation).unwrap().is_none());
        assert!(backend
            .deletion_authority()
            .unwrap()
            .deletion_info_checked(target)
            .unwrap()
            .is_none());
        assert_eq!(
            target_handle.get_metadata("/proof").unwrap().as_deref(),
            Some(b"archived".as_slice())
        );
        assert_eq!(
            backend
                .zm
                .get_zone(parent)
                .unwrap()
                .get_metadata("/second")
                .unwrap(),
            Some(surviving.clone())
        );
        backend.zm.shutdown();
    }
}

#[test]
fn a_freshly_created_target_publishes_and_replays_its_own_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let zone = "fresh-archive";
    let request = ZoneDeprovisionRequest {
        zone_id: zone.into(),
        mutation: header("retire-fresh"),
        ..Default::default()
    };
    let (mut expected, original) = {
        let (backend, _) = open_backend(dir.path());
        let control = backend.zm.get_zone(contracts::CONTROL_ZONE_ID).unwrap();
        assert!(control.wait_for_leader(Duration::from_secs(10)));
        backend
            .zone_create(&ZoneCreateRequest {
                zone_id: zone.into(),
                mutation: header("create-fresh"),
                ..Default::default()
            })
            .unwrap();
        let handle = backend.zm.get_zone(zone).unwrap();
        assert!(handle.wait_for_leader(Duration::from_secs(10)));
        let original = handle
            .runtime_handle()
            .block_on(
                handle
                    .consensus_node()
                    .confirmed_read(|sm| sm.mount_reference_target()),
            )
            .unwrap()
            .unwrap();
        let receipt = backend.zone_deprovision(&request).unwrap();
        assert_eq!(receipt.outcome, OUTCOME_DEPROVISIONED);
        assert!(!backend.zm.hosts_zone(zone));
        backend.zm.shutdown();
        (receipt, original)
    };
    let (backend, journal) = open_backend(dir.path());
    assert!(backend
        .zm
        .get_zone(contracts::CONTROL_ZONE_ID)
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    expected.replayed = true;
    assert_eq!(backend.zone_deprovision(&request).unwrap(), expected);
    let binding = journal
        .lookup("retire-fresh")
        .unwrap()
        .unwrap()
        .mount_retirement
        .unwrap();
    assert_eq!(binding.target, original);
    assert!(backend
        .deletion_authority()
        .unwrap()
        .deletion_for_operation(zone, "retire-fresh", Some(binding))
        .unwrap()
        .is_some());
    backend.zm.shutdown();
}
