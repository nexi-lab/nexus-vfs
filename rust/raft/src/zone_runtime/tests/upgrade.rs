use super::*;
use kernel::kernel::vfs_proto::zone_mount_request::Target::TargetZoneId;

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
            mount_retirement: None,
            namespace_mount: None,
            pending_membership: None,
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
fn the_control_leader_protects_a_pending_join_and_keeps_its_role() {
    let (backend, journal, _dir) = make_backend();
    let id = "join-scoped";
    let zone = "tenant-a";
    assert!(backend
        .begin_membership(id, zone, Some(true), &[])
        .unwrap()
        .is_none());
    assert!(matches!(
        backend.begin_membership(id, zone, Some(false), &[]),
        Err(ZoneRuntimeError::Conflict(_))
    ));
    let pending = journal.lookup(id).unwrap().unwrap();
    let group = backend.zm.get_zone(contracts::CONTROL_ZONE_ID).unwrap();
    let node = group.consensus_node();
    let owner = backend.zm.node_id();
    assert_eq!(pending.pending_membership.unwrap().member, owner);
    let hash = request_hash(b"join", &[zone, "true"]);
    assert_eq!(pending.payload_hash(), hash);
    assert_ne!(pending.request_hash, hash);
    group.runtime_handle().block_on(async {
        for update in [
            JournalUpdate::Refresh(pending.updated_at_ms),
            JournalUpdate::Reject("different node"),
            JournalUpdate::Complete(b"incorrect"),
        ] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            assert!(matches!(
                node.decide_zone_operation_here(id, update, deadline, Some(owner + 1), None)
                    .await,
                Err(RaftError::ProposalRejected(_))
            ));
        }
    });
    let retained = journal.lookup(id).unwrap().unwrap();
    assert_eq!(retained.updated_at_ms, pending.updated_at_ms);
    assert_eq!(retained.status, crate::zone_op_journal::STATUS_PENDING);
    let rejection = backend.fail(
        id,
        ZoneRuntimeError::Conflict("invalid join".into()),
        "join",
        zone,
    );
    assert!(matches!(rejection, Err(ZoneRuntimeError::Conflict(_))));
    let terminal = journal.lookup(id).unwrap().unwrap();
    assert_eq!(terminal.status, crate::zone_op_journal::STATUS_REJECTED);
    assert_eq!(terminal.request_hash, hash);
    assert!(terminal.pending_membership.is_none());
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
fn journaled_mount_selection_preserves_an_existing_parent_identity() {
    use crate::raft::mount_parent::{Operation, Parent, Status};
    use crate::raft::NewZone;

    let (backend, _, _dir) = make_backend();
    let zone = "ordinary-parent";
    let handle = backend
        .zm
        .create_zone_with(zone, NewZone::MountTarget)
        .unwrap();
    assert!(handle.wait_for_leader(Duration::from_secs(10)));
    let node = handle.consensus_node();
    handle.runtime_handle().block_on(async {
        let physical = node
            .confirmed_read(|sm| sm.mount_reference_target())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            mounts::select_mount_parent(&handle, None, None)
                .await
                .unwrap(),
            mounts::ParentSlot::Selected(physical, None)
        );
        let mut earlier_parent = physical;
        earlier_parent[0] ^= 1;
        assert!(handle
            .qualify_mount_parent(earlier_parent, None)
            .await
            .is_err());
        assert!(node
            .confirmed_read(|sm| sm.mount_parent_identity())
            .await
            .unwrap()
            .is_none());

        // Earlier readers could found a separate namespace identity on this target.
        let founded = node
            .commit_parent_mount(Operation::Found(Parent {
                zone: zone.into(),
                id: earlier_parent,
            }))
            .await
            .unwrap();
        assert_eq!(founded.status, Status::Founded);
        assert_eq!(
            mounts::select_mount_parent(&handle, Some("/absent"), None)
                .await
                .unwrap(),
            mounts::ParentSlot::Selected(earlier_parent, None)
        );
        assert_eq!(
            node.confirmed_read(|sm| Ok(sm.mount_namespace(zone)?.id()))
                .await
                .unwrap(),
            Some(earlier_parent)
        );
        assert!(matches!(
            mounts::select_mount_parent(
                &handle,
                Some("/absent"),
                Some(uuid::Uuid::from_bytes(physical))
            )
            .await,
            Err(ZoneRuntimeError::Conflict(_))
        ));
        assert!(handle.qualify_mount_parent(physical, None).await.is_err());
        assert!(!node.confirmed_read(|sm| sm.reports_mounts()).await.unwrap());
        handle
            .qualify_mount_parent(earlier_parent, None)
            .await
            .unwrap();
        assert_eq!(
            handle.ensure_mount_parent().await.unwrap().id,
            earlier_parent
        );
    });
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
        parent: Some(parent_id.into()),
        mount_path: path.into(),
        target: Some(TargetZoneId(target.into())),
        ..Default::default()
    };
    let directory = tempfile::TempDir::new().unwrap();
    {
        let (backend, _) = open_backend(directory.path());
        for id in [parent_id, "original"] {
            let zone = backend.zm.create_zone(id).unwrap();
            assert!(zone.wait_for_leader(Duration::from_secs(10)));
        }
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

    let (backend, _) = open_backend(directory.path());
    let parent = backend.zm.get_zone(parent_id).unwrap();
    assert!(parent.wait_for_leader(Duration::from_secs(10)));
    let created = backend
        .zone_create(&ZoneCreateRequest {
            mutation: header("create-replacement"),
            zone_id: "replacement".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(created.outcome, OUTCOME_CREATED);
    backend
        .zone_mount(&mount("mount-replacement", "replacement"))
        .unwrap();
    let before = parent.get_metadata(path).unwrap().unwrap();
    assert_eq!(
        crate::zone_manager::decode_file_metadata(&before)
            .unwrap()
            .target_zone_id,
        "replacement"
    );
    let count = backend
        .zm
        .get_links_count_linearizable("replacement")
        .unwrap();
    assert_eq!(count, Some(1));

    let retry = backend.zone_unmount(&ZoneUnmountRequest {
        mutation: header(operation),
        parent: Some(parent_id.into()),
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
            parent: Some(parent_id.into()),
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

fn install_old_deletion(backend: &ZoneRuntimeBackend, zone: &str, record: serde_json::Value) {
    let control = backend.zm.get_zone(contracts::CONTROL_ZONE_ID).unwrap();
    let store = crate::control_state_store::ControlStateStore::new(
        control.consensus_node(),
        control.runtime_handle(),
        contracts::CONTROL_NS_ZONE_REGISTRY,
    );
    store
        .put(
            &format!("deleted/{zone}"),
            &serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
}

#[test]
fn deletion_recovery_uses_the_published_decision_across_cold_reopen() {
    let dir = tempfile::TempDir::new().unwrap();
    let zone = "archive";
    let operation = "retire-original";
    let other = "retire-unproven";
    let remove = "remove-original-replica";
    let request = |id: &str| ZoneDeprovisionRequest {
        mutation: Some(kernel::kernel::vfs_proto::ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        }),
        zone_id: zone.into(),
        ..Default::default()
    };
    let expected = {
        let (backend, _) = open_backend(dir.path());
        let control = backend.zm.get_zone(contracts::CONTROL_ZONE_ID).unwrap();
        assert!(control.wait_for_leader(Duration::from_secs(10)));
        for (id, kind, hash) in [
            (
                operation,
                "deprovision",
                request_hash(b"deprovision", &[zone]),
            ),
            (other, "deprovision", request_hash(b"deprovision", &[zone])),
            (
                remove,
                "remove_replica",
                request_hash(b"remove_replica", &[zone, "force=true"]),
            ),
        ] {
            store_put_record(
                &backend,
                id,
                &JournalRecord {
                    operation_id: id.into(),
                    request_hash: hash,
                    kind: kind.into(),
                    zone_id: zone.into(),
                    ..record_stamped(if id == operation { wall_now_ms() } else { 0 })
                },
            );
        }
        install_old_deletion(
            &backend,
            zone,
            serde_json::json!({
                "deletion_epoch": 3, "deleted_at_ms": 3, "initiated_by_node": 1, "operation_id": operation
            }),
        );
        let decision = backend
            .deletion_authority()
            .unwrap()
            .deletion_info_checked(zone)
            .unwrap()
            .unwrap();
        let receipt = deprovision_receipt(operation, zone, &decision);
        backend.zm.shutdown();
        receipt
    };
    let (backend, journal) = open_backend(dir.path());
    let replacement = backend.zm.create_zone(zone).unwrap();
    assert!(replacement.wait_for_leader(Duration::from_secs(10)));
    replacement
        .set_metadata(
            "/proof",
            b"replacement".to_vec(),
            crate::zone_handle::Consistency::Sc,
        )
        .unwrap();

    let gate = std::sync::Barrier::new(2);
    let recover = || {
        gate.wait();
        backend.zone_deprovision(&request(operation)).unwrap()
    };
    let (recovered, concurrent) = std::thread::scope(|scope| {
        let other_caller = scope.spawn(recover);
        (recover(), other_caller.join().unwrap())
    });
    let mut expected_replay = expected;
    expected_replay.replayed = true;
    assert_eq!(recovered, expected_replay);
    assert_eq!(concurrent, recovered);
    assert_eq!(
        backend.zone_deprovision(&request(operation)).unwrap(),
        recovered
    );
    assert_eq!(
        journal.lookup(operation).unwrap().unwrap().status,
        crate::zone_op_journal::STATUS_COMPLETED
    );
    assert!(matches!(
        backend.zone_deprovision(&request(other)),
        Err(ZoneRuntimeError::RecoveryRequired(_))
    ));
    let refused = backend.zone_remove_replica(&ZoneRemoveReplicaRequest {
        mutation: request(remove).mutation,
        zone_id: zone.into(),
        force: true,
        ..Default::default()
    });
    assert!(matches!(
        refused,
        Err(ZoneRuntimeError::RecoveryRequired(_))
    ));
    for id in [other, remove] {
        let record = journal.lookup(id).unwrap().unwrap();
        assert_eq!(record.status, crate::zone_op_journal::STATUS_PENDING);
        assert_eq!(record.updated_at_ms, 0);
    }
    let live = backend
        .zm
        .get_zone(zone)
        .expect("the replacement still exists");
    assert_eq!(
        live.get_metadata("/proof").unwrap().as_deref(),
        Some(&b"replacement"[..])
    );

    // An existing untagged epoch still protects this name, but cannot prove
    // which operation committed. The completed original receipt survives it.
    let registry = backend.deletion_authority().unwrap();
    install_old_deletion(
        &backend,
        zone,
        serde_json::json!({
            "deletion_epoch": 4, "deleted_at_ms": 4, "initiated_by_node": 1
        }),
    );
    assert_eq!(registry.deletion_epoch_checked(zone).unwrap(), Some(4));
    assert!(registry
        .deletion_for_operation(zone, operation, None)
        .unwrap()
        .is_none());
    assert!(matches!(
        backend.zone_deprovision(&request(other)),
        Err(ZoneRuntimeError::RecoveryRequired(_))
    ));
    assert_eq!(
        backend.zone_deprovision(&request(operation)).unwrap(),
        recovered
    );
    backend.zm.shutdown();
}

#[test]
fn restating_an_older_whole_zone_mount_keeps_its_exact_row_and_reference_count() {
    use crate::zone_handle::Consistency;
    use crate::zone_manager::{encode_mount_metadata, MountDecl};
    use kernel::kernel::vfs_proto::ZoneMutationHeader;

    let (backend, journal, dir) = make_backend();
    let parent = backend.zm.create_zone("parent").unwrap();
    let target = backend.zm.create_zone("target").unwrap();
    for group in [&parent, &target] {
        assert!(group.wait_for_leader(Duration::from_secs(10)));
    }
    let path = "/books";
    backend.zm.mount("parent", path, "target", true).unwrap();
    let mut original = encode_mount_metadata(path, "parent", "target", "");
    // A later writer's unknown length-delimited field 99 must also survive.
    original.extend_from_slice(&[0x9a, 0x06, 0x01, b'x']);
    parent
        .set_metadata(path, original.clone(), Consistency::Sc)
        .unwrap();

    let mounts = [(path.into(), MountDecl::whole_zone("target"))].into();
    backend.zm.bootstrap_static(&[], &mounts).unwrap();
    assert!(backend.zm.apply_topology("parent").unwrap());
    assert_eq!(parent.get_metadata(path).unwrap().as_ref(), Some(&original));

    backend.zm.mount("parent", path, "target", true).unwrap();
    let request = ZoneMountRequest {
        parent: Some("parent".into()),
        mount_path: path.into(),
        target: Some(TargetZoneId("target".into())),
        mutation: Some(ZoneMutationHeader {
            operation_id: "confirm-books".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let driver = encode_mount_metadata("/disk", "parent", "parent", "");
    parent
        .set_metadata("/disk", driver.clone(), Consistency::Sc)
        .unwrap();
    assert!(matches!(
        backend.zone_mount(&request),
        Err(ZoneRuntimeError::RecoveryRequired(_))
    ));
    drop((parent, target, journal));
    backend.zm.shutdown();
    drop(backend);

    use crate::raft::{
        mount_backup::MountBackup, mount_parent::VerifiedMountReplica, RaftStorage, ZonePersistence,
    };
    use sha2::{Digest, Sha256};
    let stopped = |zone: &str| {
        let replica = ZonePersistence::open(dir.path(), zone).unwrap();
        let digest = |file| Sha256::digest(std::fs::read(file).unwrap()).into();
        let backup = MountBackup {
            raft_sha256: digest(RaftStorage::database_path(&replica.raft_path())),
            state_sha256: digest(replica.sm_path()),
        };
        (replica, backup)
    };
    let (replica, parent_cut) = stopped("parent");
    let (_, target_cut) = stopped("target");
    let source =
        VerifiedMountReplica::read(&replica, parent_cut.raft_sha256, parent_cut.state_sha256)
            .unwrap();
    let (backend, _journal) = open_backend(dir.path());
    let rt = backend.zm.runtime_handle();
    let registry = backend.zm.registry();
    let voter = registry
        .open_verified_mount_target("target", target_cut, &rt)
        .unwrap();
    let verified = registry.open_verified_mount_parent(source, &rt).unwrap();
    let parent = backend.zm.get_zone("parent").unwrap();
    let target = backend.zm.get_zone("target").unwrap();
    for group in [&parent, &target] {
        assert!(group.wait_for_leader(Duration::from_secs(10)));
    }
    let id = uuid::Uuid::now_v7();
    rt.block_on(async {
        assert_eq!(
            voter.enroll(id).await.unwrap().decision,
            crate::raft::mount_references::Decision::Accepted
        );
        assert_eq!(
            verified
                .adopt(path, &target, id, target_cut)
                .await
                .unwrap()
                .status,
            crate::raft::mount_parent::Status::Mounted
        );
    });
    let original_receipt = backend.zone_mount(&request).unwrap();
    assert_eq!(original_receipt.outcome, OUTCOME_MOUNTED);
    assert_eq!(original_receipt.mount.as_ref().unwrap().i_links_count, 1);
    let mut replay = backend.zone_mount(&request).unwrap();
    assert!(replay.replayed);
    replay.replayed = false;
    assert_eq!(replay, original_receipt);
    assert!(backend
        .zm
        .mount_subtree("parent", path, "target", "/other", true)
        .is_err());
    assert_eq!(parent.get_metadata(path).unwrap().as_ref(), Some(&original));
    assert_eq!(
        backend.zm.get_links_count_linearizable("target").unwrap(),
        Some(1)
    );

    assert!(backend.zm.mount("parent", "/disk", "parent", true).is_err());
    assert_eq!(parent.get_metadata("/disk").unwrap(), Some(driver));
    backend.zm.shutdown();
}

/// A mount needs both zones in one form. With one side already in the newer
/// form and the other held in the released one, a node that may not upgrade
/// refuses the request before anything is recorded, and names the store it
/// would have to take out of the released format.
#[test]
fn a_mount_between_a_released_zone_and_a_newer_one_waits_for_the_released_zone() {
    use crate::raft::NewZone;
    use kernel::kernel::vfs_proto::ZoneMutationHeader;
    const ZONES: [(&str, NewZone); 5] = [
        ("owner", NewZone::Plain),
        ("volume", NewZone::MountTarget),
        ("raised", NewZone::Plain),
        ("plain", NewZone::Plain),
        ("other", NewZone::Plain),
    ];
    let dir = tempfile::tempdir().unwrap();
    let open = |storage_upgrade| {
        let (backend, probe) = open_backend_as(dir.path(), storage_upgrade);
        for (zone, origin) in ZONES {
            let group = backend.zm.create_zone_with(zone, origin).unwrap();
            assert!(group.wait_for_leader(Duration::from_secs(10)));
        }
        (backend, probe)
    };
    let mount = |backend: &ZoneRuntimeBackend, parent: &str, path: &str, target: &str, id: &str| {
        backend.zone_mount(&ZoneMountRequest {
            parent: Some(parent.into()),
            mount_path: path.into(),
            target: Some(TargetZoneId(target.into())),
            mutation: Some(ZoneMutationHeader {
                operation_id: id.into(),
                ..Default::default()
            }),
            ..Default::default()
        })
    };
    let upgradable = |backend: &ZoneRuntimeBackend, zone: &str| {
        let group = backend.zm.get_zone(zone).unwrap();
        group.consensus_node().storage_upgradable()
    };
    {
        // Allowed to upgrade, the node gives `owner` a namespace of its own
        // and a grant from the enrolled `volume`. `raised` leaves the released
        // format with a create and owns nothing.
        let (backend, _) = open(true);
        let mounted = mount(&backend, "owner", "/volume", "volume", "mount-volume").unwrap();
        assert_eq!(mounted.outcome, "MOUNTED");
        let raised = backend.zm.get_zone("raised").unwrap();
        raised
            .cas_set_metadata("/made", b"{}".to_vec(), 0, crate::Consistency::Sc)
            .unwrap();
        backend.zm.shutdown();
    }

    // It comes back without the permission. `plain` and `other` were never
    // taken out of the released format.
    let (backend, probe) = open(false);
    assert!(upgradable(&backend, "owner") && upgradable(&backend, "volume"));
    for (parent, path, target, id) in [
        ("plain", "/volume", "volume", "mount-enrolled-target"),
        ("owner", "/plain", "plain", "mount-under-owned-parent"),
    ] {
        let refused = mount(&backend, parent, path, target, id).unwrap_err();
        assert!(
            matches!(&refused, ZoneRuntimeError::RecoveryRequired(reason)
                if reason.contains("this node's store of 'plain'")
                    && reason.contains("--allow-storage-upgrade")),
            "{refused:?}"
        );
        assert!(probe.lookup(id).unwrap().is_none());
        let group = backend.zm.get_zone(parent).unwrap();
        assert_eq!(group.get_metadata(path).unwrap(), None);
    }
    assert!(!upgradable(&backend, "plain"));

    // A request that names the enrolled volume asks for the newer form by
    // itself. `plain` would have to found a namespace for it, so the request
    // is refused and nothing is recorded.
    let volume = backend.zm.get_zone("volume").unwrap();
    let volume_id = backend
        .zm
        .runtime_handle()
        .block_on(
            volume
                .consensus_node()
                .confirmed_read(|sm| sm.volume_identity()),
        )
        .unwrap()
        .expect("an enrolled volume")
        .id();
    let named = backend.zone_mount(&ZoneMountRequest {
        parent: Some("plain".into()),
        mount_path: "/named".into(),
        target: Some(
            kernel::kernel::vfs_proto::zone_mount_request::Target::TargetVolume(
                kernel::kernel::vfs_proto::PhysicalMountTarget {
                    zone_id: "volume".into(),
                    target_id: uuid::Uuid::from_bytes(volume_id).to_string(),
                },
            ),
        ),
        mutation: Some(ZoneMutationHeader {
            operation_id: "mount-named-volume".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let refused = format!("{:?}", named.unwrap_err());
    assert!(refused.contains("--allow-storage-upgrade"), "{refused}");
    assert!(probe.lookup("mount-named-volume").unwrap().is_none());
    let plain = backend.zm.get_zone("plain").unwrap();
    assert_eq!(plain.get_metadata("/named").unwrap(), None);
    assert!(!upgradable(&backend, "plain"));

    // Two zones in the released form mount as the previous release mounts.
    let mounted = mount(&backend, "plain", "/other", "other", "mount-released").unwrap();
    assert_eq!(mounted.outcome, "MOUNTED");
    assert!(!upgradable(&backend, "plain") && !upgradable(&backend, "other"));

    // So does a parent that may upgrade and owns nothing, with a target that
    // may not. The mount it made that way leaves that way.
    assert!(upgradable(&backend, "raised"));
    let mounted = mount(&backend, "raised", "/plain", "plain", "mount-flat").unwrap();
    assert_eq!(mounted.outcome, "MOUNTED");
    let unmounted = backend
        .zone_unmount(&ZoneUnmountRequest {
            parent: Some("raised".into()),
            mount_path: "/plain".into(),
            mutation: Some(ZoneMutationHeader {
                operation_id: "unmount-flat".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(unmounted.outcome, "UNMOUNTED");
    assert_eq!(backend.zm.get_links_count("plain").unwrap(), Some(0));
    assert!(!upgradable(&backend, "plain"));
    backend.zm.shutdown();
}
