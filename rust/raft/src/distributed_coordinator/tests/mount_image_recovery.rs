use super::fake_arc;
use crate::distributed_coordinator::RaftDistributedCoordinator;
use crate::zone_manager::ZoneManager;
use kernel::kernel::Kernel;
use kernel::meta_store::MetaStoreError;
use redb::TableDefinition;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn first_ordinary_lookup_recovers_a_mount_image_after_a_failed_storage_scan() {
    let dir = tempfile::tempdir().unwrap();
    let manager = ZoneManager::with_node_id(
        "test",
        7,
        dir.path().to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
    )
    .unwrap();
    let root = manager.create_zone("root").unwrap();
    let child = manager.create_zone("child").unwrap();
    for group in [&root, &child] {
        assert!(group.wait_for_leader(Duration::from_secs(10)));
    }
    manager.mount("root", "/nested", "child", true).unwrap();
    let runtime = manager.runtime_handle();
    let node = root.consensus_node();
    let tree = runtime.block_on(node.with_state_machine(|sm| sm.metadata_tree_for_test()));
    let good: TableDefinition<&[u8], &[u8]> = TableDefinition::new(tree.name());
    let saved: TableDefinition<&[u8], &[u8]> = TableDefinition::new("saved_metadata");
    let incompatible: TableDefinition<u64, u64> = TableDefinition::new(tree.name());
    let write = tree.raw_db().begin_write().unwrap();
    write.rename_table(good, saved).unwrap();
    drop(write.open_table(incompatible).unwrap());
    write.commit().unwrap();

    let kernel = Arc::new(Kernel::new());
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", None, false);
    let (_, peers) = fake_arc();
    Arc::new(RaftDistributedCoordinator::new()).install_with_kernel(
        manager.clone(),
        runtime,
        "127.0.0.1:0",
        &kernel,
        peers,
    );
    assert!(matches!(
        router.try_route("/nested/probe", "root"),
        Err(MetaStoreError::Unavailable(_))
    ));

    let write = tree.raw_db().begin_write().unwrap();
    write.delete_table(incompatible).unwrap();
    write.rename_table(saved, good).unwrap();
    write.commit().unwrap();
    assert!(router.route_resident("/nested/probe", "root").is_none());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let route = router
                    .try_route("/nested/probe", "root")
                    .expect("retry on the same kernel after repair")
                    .unwrap();
                assert_eq!(route.zone_id, "child");
            });
        }
    });
    manager.mount("root", "/another", "child", true).unwrap();
    assert_eq!(
        router
            .try_route("/another/probe", "root")
            .unwrap()
            .unwrap()
            .zone_id,
        "child"
    );
}
