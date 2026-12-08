use super::*;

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
                    sm.has_mount_grant(parent, all)?,
                    sm.has_mount_grant(parent, generation)?,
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
