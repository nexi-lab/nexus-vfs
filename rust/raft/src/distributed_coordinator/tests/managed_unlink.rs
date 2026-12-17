use super::fake_arc;
use crate::distributed_coordinator::RaftDistributedCoordinator;
use crate::zone_manager::{decode_file_metadata, ZoneManager, DT_MOUNT};
use crate::zone_meta_store::ZoneMetaStore;
use crate::{ZoneDeletionRegistry, ZoneOpJournal, ZoneRuntimeBackend};
use kernel::kernel::vfs_proto::{
    zone_mount_request, ZoneCreateRequest, ZoneMountRequest, ZoneMutationHeader, ZoneUnmountRequest,
};
use kernel::kernel::{Kernel, OperationContext, UnlinkRequest};
use kernel::meta_store::{FileMetadata, MetaStore, DT_DIR, DT_REG};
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
    manager.allow_storage_upgrade();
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
    let archive = manager.get_zone("archive").unwrap();
    let archive_store = ZoneMetaStore::new(archive.consensus_node(), runtime.clone(), "/".into());
    for (path, entry_type) in [("/docs", DT_DIR), ("/docs/keep", DT_REG)] {
        archive_store
            .put(
                path,
                FileMetadata {
                    path: path.into(),
                    entry_type,
                    zone_id: Some("archive".into()),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let original_child = archive.get_metadata("/docs/keep").unwrap().unwrap();
    let public_mount = |path: &str, target: &str, operation: &str| {
        let request = ZoneMountRequest {
            parent: Some("root".into()),
            mount_path: path.into(),
            target: Some(zone_mount_request::Target::TargetZoneId(target.into())),
            mutation: header(operation),
            ..Default::default()
        };
        let receipt = api.zone_mount(&request).unwrap();
        assert_eq!(receipt.outcome, "MOUNTED");
        assert!(api.zone_mount(&request).unwrap().replayed);
    };
    public_mount("/east", "archive", "mount-east");
    public_mount("/all", "archive", "mount-all");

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
    assert!(root.get_metadata("/east").unwrap().is_none());
    assert_eq!(row("/all"), Some(survivor));
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(1)
    );
    // Reuse the visible name for a different subtree of the same physical target.
    manager
        .mount_subtree("root", "/east", "archive", "/docs", true)
        .unwrap();
    // Stat answers with the directory the target keeps there. The unlink
    // below still releases the mount and leaves that directory alone.
    assert_eq!(
        kernel
            .try_stat("/east", "root")
            .unwrap()
            .unwrap()
            .entry_type,
        DT_DIR
    );
    let unlink = kernel
        .sys_unlink(
            &[UnlinkRequest {
                path: "/east/".into(),
                recursive: true,
            }],
            &context,
        )
        .pop()
        .unwrap()
        .unwrap();
    assert!(unlink.hit);
    assert_eq!(unlink.entry_type, kernel::meta_store::DT_MOUNT);
    assert!(root.get_metadata("/east").unwrap().is_none());
    assert!(row("/all").is_some());
    assert!(archive_store.exists("/docs").unwrap());
    assert_eq!(
        archive.get_metadata("/docs/keep").unwrap(),
        Some(original_child)
    );
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(1)
    );
    // /desk/shelf is owned by archive:/docs/shelf. root:/shelf is a different grant.
    api.zone_create(&ZoneCreateRequest {
        zone_id: "library".into(),
        mutation: header("create-library"),
        ..Default::default()
    })
    .unwrap();
    assert!(manager
        .get_zone("library")
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    manager
        .mount_subtree("root", "/desk", "archive", "/docs", true)
        .unwrap();
    public_mount("/shelf", "library", "mount-shelf");
    manager
        .mount("archive", "/docs/shelf", "library", true)
        .unwrap();
    let original_shelf = row("/shelf").unwrap();
    let result = kernel
        .sys_unlink(
            &[UnlinkRequest {
                path: "/desk/shelf".into(),
                recursive: false,
            }],
            &context,
        )
        .pop()
        .unwrap()
        .unwrap();
    assert!(result.hit);
    assert!(archive.get_metadata("/docs/shelf").unwrap().is_none());
    assert_eq!(row("/shelf"), Some(original_shelf));
    assert_eq!(
        manager.get_links_count_linearizable("library").unwrap(),
        Some(1)
    );
    assert_eq!(
        manager.unmount("root", "/desk").unwrap().as_deref(),
        Some("archive")
    );
    let directory = root.get_metadata("/desk").unwrap().unwrap();
    assert_eq!(
        decode_file_metadata(&directory).unwrap().entry_type,
        i32::from(DT_DIR)
    );
    let last = api
        .zone_unmount(&ZoneUnmountRequest {
            parent: Some("root".into()),
            mount_path: "/all".into(),
            mutation: header("release-survivor"),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(last.mount.unwrap().i_links_count, 0);
    manager.shutdown();
}

#[test]
fn a_cold_parent_finishes_an_interrupted_kernel_release_without_a_caller() {
    use crate::raft::{
        mount_parent::{Operation, Status},
        NewZone, ZoneRaftRegistry,
    };
    use crate::ZoneHandle;
    let dir = tempfile::tempdir().unwrap();
    let (parent_id, generation) = {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let registry = ZoneRaftRegistry::new(dir.path().to_owned(), 7);
        registry.allow_storage_upgrade();
        let source = registry.create_zone("root", rt.handle()).unwrap();
        let destination = registry
            .create_zone_with("archive", rt.handle(), NewZone::MountTarget)
            .unwrap();
        let parent = ZoneHandle::new(source.clone(), rt.handle().clone(), "root".into());
        let target = ZoneHandle::new(destination.clone(), rt.handle().clone(), "archive".into());
        for node in [&parent, &target] {
            assert!(node.wait_for_leader(Duration::from_secs(10)));
        }
        let selected = rt.block_on(async {
            for path in ["/all", "/east"] {
                assert_eq!(
                    parent
                        .publish_mount(
                            path,
                            &target,
                            "/",
                            crate::zone_handle::DeclarationMode::Create
                        )
                        .await
                        .unwrap(),
                    Some(Status::Mounted)
                );
            }
            let s = source
                .confirmed_read(|sm| sm.select_withdrawal("root", "/east", None))
                .await
                .unwrap()
                .unwrap();
            source
                .commit_parent_mount(Operation::EnableWithdrawals { parent: s.parent })
                .await
                .unwrap();
            assert_eq!(
                source
                    .commit_parent_mount(Operation::Withdraw {
                        parent: s.parent,
                        path: "/east".into(),
                        generation: s.generation,
                    })
                    .await
                    .unwrap()
                    .status,
                Status::Pending
            );
            // The target committed, but the parent never received the decision.
            let transfer = source
                .confirmed_read(|sm| sm.pending_mount_transfer(s.target.target, "archive"))
                .await
                .unwrap()
                .unwrap();
            destination
                .commit_queued_mount("root", "archive", transfer, false)
                .await
                .unwrap();
            assert!(!source
                .confirmed_read(|sm| sm.mount_release_settled(
                    s.parent,
                    s.generation,
                    crate::raft::mount_parent::Disposition::RestoreDirectory
                ))
                .await
                .unwrap());
            (s.parent, s.generation)
        });
        rt.block_on(registry.shutdown().released());
        selected
    };
    let manager = ZoneManager::with_node_id(
        "resume",
        7,
        dir.path().to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
    )
    .unwrap();
    manager.allow_storage_upgrade();
    let parent = manager.create_zone("root").unwrap();
    assert!(parent.wait_for_leader(Duration::from_secs(10)));
    let source = parent.consensus_node();
    manager.runtime_handle().block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if source
                    .confirmed_read(|sm| {
                        sm.mount_release_settled(
                            parent_id,
                            generation,
                            crate::raft::mount_parent::Disposition::RestoreDirectory,
                        )
                    })
                    .await
                    .unwrap()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the new leader must settle the original release on its own");
    });
    assert_eq!(
        manager.get_links_count_linearizable("archive").unwrap(),
        Some(1)
    );
    assert_eq!(
        decode_file_metadata(&parent.get_metadata("/all").unwrap().unwrap())
            .unwrap()
            .entry_type,
        DT_MOUNT
    );
    manager.shutdown();
}
