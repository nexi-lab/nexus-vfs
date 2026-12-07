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

#[test]
fn recovering_a_pending_unmount_preserves_a_reused_path() {
    use kernel::kernel::vfs_proto::ZoneMutationHeader;

    let parent_id = contracts::ROOT_ZONE_ID;
    let path = "/books";
    let operation = "remove-original";
    let header = |id: &str| {
        Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        })
    };
    let mount = |id: &str, target: &str| ZoneMountRequest {
        mutation: header(id),
        parent_zone_id: parent_id.into(),
        mount_path: path.into(),
        target_zone_id: target.into(),
        ..Default::default()
    };
    let directory = tempfile::TempDir::new().unwrap();
    let open = |target: &str| {
        let (backend, _) = open_backend(directory.path());
        for id in [contracts::CONTROL_ZONE_ID, parent_id, target] {
            let zone = backend.zm.create_zone(id).unwrap();
            assert!(zone.wait_for_leader(Duration::from_secs(10)));
        }
        backend
    };
    {
        let backend = open("original");
        // Materialize the on-disk interval after each namespace effect and
        // before its executor records a terminal receipt.
        let record_pending = |id: &str, kind: &str, zone: &str, hash: u64| {
            let pending = JournalRecord {
                operation_id: id.into(),
                request_hash: hash,
                kind: kind.into(),
                zone_id: zone.into(),
                ..record_stamped(0)
            };
            store_put_record(&backend, id, &pending);
        };
        record_pending(
            "mount-original",
            "mount",
            "original",
            request_hash(b"mount", &[parent_id, path, "original"]),
        );
        backend.zm.mount(parent_id, path, "original", true).unwrap();
        record_pending(
            operation,
            "unmount",
            parent_id,
            request_hash(b"unmount", &[parent_id, path]),
        );
        assert_eq!(
            backend.zm.unmount(parent_id, path).unwrap().as_deref(),
            Some("original")
        );
        backend.zm.shutdown();
    }

    let backend = open("replacement");
    backend
        .zone_mount(&mount("mount-replacement", "replacement"))
        .unwrap();
    let parent = backend.zm.get_zone(parent_id).unwrap();
    let before = parent.get_metadata(path).unwrap().unwrap();
    assert_eq!(
        decode_file_metadata(&before).unwrap().target_zone_id,
        "replacement"
    );
    let count = backend
        .zm
        .get_links_count_linearizable("replacement")
        .unwrap();
    assert_eq!(count, Some(1));

    let retry = backend.zone_unmount(&ZoneUnmountRequest {
        mutation: header(operation),
        parent_zone_id: parent_id.into(),
        mount_path: path.into(),
        ..Default::default()
    });
    let after = parent.get_metadata(path).unwrap();
    let remaining = backend
        .zm
        .get_links_count_linearizable("replacement")
        .unwrap();
    assert!(
        after.as_ref() == Some(&before) && count == remaining,
        "old unmount changed the new declaration or its references ({count:?} -> {remaining:?}): {retry:?}"
    );
    assert!(matches!(retry, Err(ZoneRuntimeError::RecoveryRequired(_))));

    backend
        .zone_unmount(&ZoneUnmountRequest {
            mutation: header("remove-replacement"),
            parent_zone_id: parent_id.into(),
            mount_path: path.into(),
            ..Default::default()
        })
        .unwrap();
    let vacant = parent.get_metadata(path).unwrap();
    let completed = backend
        .zone_mount(&mount("mount-replacement", "replacement"))
        .unwrap();
    assert!(completed.replayed);
    assert_eq!(completed.mount.unwrap().target_zone_id, "replacement");
    let retry = backend.zone_mount(&mount("mount-original", "original"));
    assert!(matches!(retry, Err(ZoneRuntimeError::RecoveryRequired(_))));
    assert_eq!(parent.get_metadata(path).unwrap(), vacant);
    for id in [operation, "mount-original"] {
        let intent = backend.journal.lookup(id).unwrap().unwrap();
        assert_eq!(intent.status, crate::zone_op_journal::STATUS_PENDING);
        assert_eq!(intent.updated_at_ms, 0);
    }
    backend.zm.shutdown();
}
