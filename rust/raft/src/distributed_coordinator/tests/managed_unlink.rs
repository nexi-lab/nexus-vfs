use super::fake_arc;
use crate::distributed_coordinator::RaftDistributedCoordinator;
use crate::zone_manager::{decode_file_metadata, ZoneManager, DT_MOUNT};
use crate::zone_meta_store::ZoneMetaStore;
use crate::{ZoneDeletionRegistry, ZoneOpJournal, ZoneRuntimeBackend};
use kernel::kernel::vfs_proto::{ZoneCreateRequest, ZoneMutationHeader, ZoneUnmountRequest};
use kernel::kernel::{Kernel, OperationContext, UnlinkRequest};
use std::{sync::Arc, time::Duration};

#[test]
fn kernel_unlink_releases_only_the_selected_federation_mount() {
    let dir = tempfile::tempdir().unwrap();
    let manager = ZoneManager::with_node_id(
        "unlink-test",
        7,
        dir.path().to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
    )
    .unwrap();
    let runtime = manager.runtime_handle();
    let control = manager.create_zone(contracts::CONTROL_ZONE_ID).unwrap();
    let root = manager.create_zone(contracts::ROOT_ZONE_ID).unwrap();
    for group in [&root, &control] {
        assert!(group.wait_for_leader(Duration::from_secs(10)));
    }
    let journal = ZoneOpJournal::new(control.consensus_node(), runtime.clone());
    let deletions = ZoneDeletionRegistry::new(control.consensus_node(), runtime.clone(), 7);
    let api = ZoneRuntimeBackend::new(manager.clone(), journal, Arc::new(deletions));
    let header = |id: &str| {
        Some(ZoneMutationHeader {
            operation_id: id.into(),
            ..Default::default()
        })
    };
    api.zone_create(&ZoneCreateRequest {
        zone_id: "archive".into(),
        mutation: header("create-archive"),
        ..Default::default()
    })
    .unwrap();
    assert!(manager
        .get_zone("archive")
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    for path in ["/east", "/all"] {
        manager.mount("root", path, "archive", true).unwrap();
    }

    let kernel = Arc::new(Kernel::new());
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", None, false);
    router.install_metastore(
        &Kernel::canonical_mount_key("/", "root"),
        Arc::new(ZoneMetaStore::new(
            root.consensus_node(),
            runtime.clone(),
            "/".into(),
        )),
    );
    let (_, peers) = fake_arc();
    Arc::new(RaftDistributedCoordinator::new()).install_with_kernel(
        manager.clone(),
        runtime,
        "127.0.0.1:0",
        &kernel,
        peers,
    );
    let context = OperationContext::new("librarian", "root", true, None, true);
    let row = |path: &str| {
        root.get_metadata(path)
            .unwrap()
            .map(|bytes| decode_file_metadata(&bytes).unwrap())
            .filter(|row| row.entry_type == DT_MOUNT)
    };
    let survivor = row("/all").expect("second alias published");
    assert!(row("/east").is_some());
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(2)
    );
    let result = kernel
        .sys_unlink(
            &[UnlinkRequest {
                path: "/east".into(),
                recursive: false,
            }],
            &context,
        )
        .pop()
        .unwrap()
        .unwrap();
    assert!(result.hit);
    assert_eq!(result.entry_type, kernel::meta_store::DT_MOUNT);
    assert!(row("/east").is_none());
    assert_eq!(row("/all"), Some(survivor));
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(1)
    );
    let last = api
        .zone_unmount(&ZoneUnmountRequest {
            parent_zone_id: "root".into(),
            mount_path: "/all".into(),
            mutation: header("release-survivor"),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(last.mount.unwrap().i_links_count, 0);
    manager.shutdown();
}
