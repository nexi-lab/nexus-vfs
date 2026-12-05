use super::*;

#[test]
fn upgraded_membership_replays_only_the_recorded_request() {
    let (backend, probe, _dir) = make_backend();
    let peers = ["127.0.0.3:42160".into(), "127.0.0.2:42160".into()];
    // Request hashes observed on the released v0.8.26 daemon via GetZoneOperation.
    for (kind, zone, operation, role, addresses, hash, outcome) in [
        (
            "create",
            "tenant-a",
            "op-empty",
            None,
            &[][..],
            2_168_539_922_555_280_317,
            "CREATED",
        ),
        (
            "create",
            "tenant-b",
            "op-create",
            None,
            &peers[..],
            16_219_604_362_549_781_333,
            "CREATED",
        ),
        (
            "join",
            "tenant-c",
            "op-join",
            Some(true),
            &peers[..],
            10_854_700_847_390_353_874,
            "JOINED",
        ),
    ] {
        let mut receipt = base_receipt(operation, zone, kind, outcome);
        let record = JournalRecord {
            operation_id: operation.into(),
            request_hash: hash,
            kind: kind.into(),
            zone_id: zone.into(),
            status: crate::zone_op_journal::STATUS_COMPLETED.into(),
            receipt: Some(receipt.encode_to_vec()),
            error: None,
            updated_at_ms: 1,
        };
        store_put_record(&backend, operation, &record);
        receipt.replayed = true;
        assert_eq!(
            backend
                .begin_membership(operation, zone, role, addresses)
                .unwrap(),
            Some(receipt)
        );
        for (target, requested_role, requested_addresses) in [
            ("other-zone", role, addresses),
            (zone, role, &peers[..1]),
            (zone, Some(false), addresses),
        ] {
            assert!(matches!(
                backend.begin_membership(operation, target, requested_role, requested_addresses),
                Err(ZoneRuntimeError::Conflict(_))
            ));
        }
        let stored = probe.lookup(operation).unwrap().unwrap();
        assert_eq!(
            serde_json::to_vec(&stored).unwrap(),
            serde_json::to_vec(&record).unwrap()
        );
    }
    let result = backend.begin_membership("op-fresh", "tenant-d", None, &peers);
    assert!(matches!(result, Err(ZoneRuntimeError::Invalid(_))));
    assert!(probe.lookup("op-fresh").unwrap().is_none());
}

#[test]
fn a_completed_record_requires_its_original_receipt_on_query_and_replay() {
    let record = JournalRecord {
        status: crate::zone_op_journal::STATUS_COMPLETED.into(),
        ..record_stamped(1)
    };
    let different = base_receipt(
        "another-operation",
        &record.zone_id,
        &record.kind,
        "MOUNTED",
    );
    for receipt in [
        None,
        Some(vec![255]),
        Some(Vec::new()),
        Some(different.encode_to_vec()),
    ] {
        let unusable = JournalRecord {
            receipt,
            ..record.clone()
        };
        assert!(matches!(
            terminal_receipt(&unusable),
            Err(ZoneRuntimeError::RecoveryRequired(_))
        ));
        assert!(matches!(
            record_from_journal(unusable),
            Err(ZoneRuntimeError::RecoveryRequired(_))
        ));
    }
}

#[test]
fn upgraded_pending_membership_keeps_its_original_configuration() {
    let (backend, probe, _dir) = make_backend();
    let operation = "op-pending-upgrade";
    let record = JournalRecord {
        operation_id: operation.into(),
        kind: "create".into(),
        request_hash: 2_168_539_922_555_280_317,
        ..record_stamped(1)
    };
    store_put_record(&backend, operation, &record);
    let error = backend
        .begin_membership(operation, "tenant-a", None, &[])
        .unwrap_err();
    assert!(matches!(error, ZoneRuntimeError::RecoveryRequired(_)));
    let after = probe.lookup(operation).unwrap().unwrap();
    assert_eq!(after.updated_at_ms, record.updated_at_ms);
    assert_eq!(after.status, crate::zone_op_journal::STATUS_PENDING);
    assert!(!backend.zm.hosts_zone("tenant-a"));
}
