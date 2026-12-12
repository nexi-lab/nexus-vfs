use super::*;
use kernel::kernel::vfs_proto::zone_mount_request::Target::TargetZoneId;

#[test]
fn runtime_mounts_share_grants_with_operator_release_across_restart() {
    const PARENT: &str = "library";
    const TARGET: &str = "teams";
    let dir = tempfile::tempdir().unwrap();
    let open = || open_mount_backend(dir.path(), PARENT, TARGET);
    let backend = open();
    let zm = &backend.zm;
    let plain = zm.create_zone_with("plain", NewZone::Plain).unwrap();
    assert!(plain.wait_for_leader(Duration::from_secs(10)));
    let parent_group = zm.get_zone(PARENT).unwrap();
    let target_group = zm.get_zone(TARGET).unwrap();
    zm.runtime_handle().block_on(async {
        zm.mount_async(PARENT, "/all", TARGET, true).await.unwrap();
        zm.mount_subtree_async(PARENT, "/east", TARGET, "/team/east", true)
            .await
            .unwrap();
        let indices = || (parent_group.last_log_index(), target_group.last_log_index());
        let before = indices();
        zm.mount_subtree_async(PARENT, "/east", TARGET, "/team/east", false)
            .await
            .unwrap();
        assert!(zm
            .mount_subtree_async(PARENT, "/east", TARGET, "/team/west", true)
            .await
            .is_err());
        assert!(zm
            .mount_async(PARENT, "/plain", "plain", true)
            .await
            .is_err());
        assert_eq!(before, indices(), "a repeat or refusal wrote a Raft entry");
    });
    assert!(parent_group.get_metadata("/plain").unwrap().is_none());
    assert_eq!(zm.get_links_count_linearizable("plain").unwrap(), Some(0));
    drop((plain, parent_group, target_group));
    let physical = |backend: &ZoneRuntimeBackend, path: &str| {
        let zone = backend.zm.get_zone(PARENT).unwrap();
        zone.runtime_handle()
            .block_on(zone.consensus_node().confirmed_read(|sm| {
                let owner = sm
                    .mount_parent_identity()?
                    .expect("published mount parent")
                    .id;
                Ok((
                    owner,
                    sm.mount_generation_at(owner, path)?
                        .expect("published generation"),
                ))
            }))
            .unwrap()
    };
    let (parent, all) = physical(&backend, "/all");
    let (_, east) = physical(&backend, "/east");
    assert_ne!(all, east);
    let grants = |backend: &ZoneRuntimeBackend, generation| {
        let zone = backend.zm.get_zone(TARGET).unwrap();
        zone.runtime_handle()
            .block_on(zone.consensus_node().confirmed_read(|sm| {
                Ok((
                    sm.has_mount_grant(parent, all, None)?,
                    sm.has_mount_grant(parent, generation, None)?,
                    crate::zone_manager::read_links_count(sm)?,
                ))
            }))
            .unwrap()
    };
    assert_eq!(grants(&backend, east), (true, true, 0));
    backend.zm.shutdown();
    drop(backend);
    let backend = open();
    let release = ZoneUnmountRequest {
        parent_zone_id: PARENT.into(),
        mount_path: "/east".into(),
        mutation: Some(ZoneMutationHeader {
            operation_id: "release-runtime-east".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert_eq!(
        backend
            .zone_unmount(&release)
            .unwrap()
            .mount
            .unwrap()
            .i_links_count,
        1
    );
    assert_eq!(grants(&backend, east), (true, false, 0));
    backend
        .zm
        .mount_subtree(PARENT, "/east", TARGET, "/team/west", false)
        .unwrap();
    let (_, west) = physical(&backend, "/east");
    assert_ne!(west, east);
    backend.zm.shutdown();
    drop(backend);
    let backend = open();
    let replay = backend.zone_unmount(&release).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount.unwrap().i_links_count, 1);
    assert_eq!(physical(&backend, "/east"), (parent, west));
    assert_eq!(grants(&backend, west), (true, true, 0));
    assert_eq!(grants(&backend, east), (true, false, 0));
    assert_eq!(
        backend.zm.get_links_count_linearizable(TARGET).unwrap(),
        Some(2)
    );
    backend.zm.shutdown();
}

#[test]
fn flat_parent_keeps_its_original_alias_and_operation_ids() {
    check_original_alias(NewZone::Plain);
}

#[test]
fn physical_parent_keeps_its_original_alias_and_operation_ids() {
    check_original_alias(NewZone::MountTarget);
}

fn check_original_alias(layout: NewZone) {
    const OLD: &str = "original-target";
    const NEW: &str = "replacement-target";
    let dir = tempfile::tempdir().unwrap();
    let parent_zone = "parent-zone";
    let open = || {
        let (backend, _) = open_backend(dir.path());
        for (zone, origin) in [
            (parent_zone, layout),
            (OLD, NewZone::Plain),
            (NEW, NewZone::MountTarget),
        ] {
            let group = backend.zm.create_zone_with(zone, origin).unwrap();
            assert!(group.wait_for_leader(Duration::from_secs(10)));
        }
        backend
    };
    let mount = ZoneMountRequest {
        mutation: Some(ZoneMutationHeader {
            operation_id: "new-alias".into(),
            ..Default::default()
        }),
        parent_zone_id: parent_zone.into(),
        mount_path: "/new".into(),
        target: Some(TargetZoneId(NEW.into())),
        ..Default::default()
    };
    let unmount = ZoneUnmountRequest {
        mutation: Some(ZoneMutationHeader {
            operation_id: "old-alias".into(),
            ..Default::default()
        }),
        parent_zone_id: parent_zone.into(),
        mount_path: "/original".into(),
        ..Default::default()
    };
    let original = {
        let backend = open();
        backend
            .zm
            .mount_subtree(parent_zone, "/original", OLD, "/kept", true)
            .unwrap();
        let raw = backend
            .zm
            .get_zone(parent_zone)
            .unwrap()
            .get_metadata("/original")
            .unwrap()
            .unwrap();
        backend.zm.shutdown();
        raw
    };
    for _ in 0..2 {
        let backend = open();
        let parent = backend.zm.get_zone(parent_zone).unwrap();
        let before = parent.last_log_index();
        for (id, result) in [
            ("new-alias", backend.zone_mount(&mount)),
            ("old-alias", backend.zone_unmount(&unmount)),
        ] {
            let error = result.unwrap_err();
            let record = backend.journal.lookup(id).unwrap();
            assert!(
                record.is_none(),
                "{id} was claimed before enrollment: {record:?}"
            );
            assert!(
                matches!(error, ZoneRuntimeError::RecoveryRequired(_)),
                "{error:?}"
            );
            assert!(error.to_string().contains("/original"), "{error:?}");
        }
        assert_eq!(
            parent.get_metadata("/original").unwrap(),
            Some(original.clone())
        );
        assert!(parent.get_metadata("/new").unwrap().is_none());
        assert_eq!(
            backend.zm.get_links_count_linearizable(OLD).unwrap(),
            Some(1)
        );
        assert_eq!(parent.last_log_index(), before);
        backend.zm.shutdown();
    }
    let backend = open();
    backend.zm.unmount(parent_zone, "/original").unwrap();
    assert_eq!(
        backend.zm.get_links_count_linearizable(OLD).unwrap(),
        Some(0)
    );
    let receipt = backend.zone_mount(&mount).unwrap();
    assert_eq!(receipt.outcome, "MOUNTED");
    assert_eq!(receipt.mount.unwrap().i_links_count, 1);
    assert!(backend.zone_mount(&mount).unwrap().replayed);
    backend.zm.shutdown();
}
