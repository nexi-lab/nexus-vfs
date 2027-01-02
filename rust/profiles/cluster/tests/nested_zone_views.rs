//! Directory views come from distinct replicated zones and nested mounts.
//! Uses native Raft transport and kernel routing; the alias test also installs
//! the zone-grant permission provider.
//! Does not claim scoped admission, cold content retention or runtime handoff.

mod common;

/// Declares each named test once for stores that keep the format the previous
/// release reads and once for stores that may leave it.
macro_rules! in_each_store_format {
    ($($test:ident),* $(,)?) => {
        mod released_format {
            $(
                #[test]
                fn $test() {
                    super::$test(false)
                }
            )*
        }
        mod upgradable_format {
            $(
                #[test]
                fn $test() {
                    super::$test(true)
                }
            )*
        }
    };
}

#[path = "nested_zone_views/driver_registration.rs"]
mod driver_registration;

use kernel::kernel::syscall::ReaddirOpts;
use kernel::kernel::Kernel;
use kernel::meta_store::{FileMetadata, MetaStore, DT_MOUNT, DT_STREAM};
use nexus_raft::distributed_coordinator::{bootstrap_or_join_zone, RaftDistributedCoordinator};
use nexus_raft::transport::NodeAddress;
use nexus_raft::zone_meta_store::ZoneMetaStore;
use nexus_raft::ZoneManager;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn address() -> String {
    format!("127.0.0.1:{}", common::free_port())
}

in_each_store_format!(
    stream_aliases_share_content_and_offsets,
    stream_registry_separates_zones_and_uses_the_callers_namespace,
    replicated_stream_append_wakes_a_reader_under_a_different_mount,
    legacy_alias_wal_is_reported_instead_of_opening_an_empty_stream,
    addressed_file_read_follows_the_surviving_nested_mount,
    listed_lock_follows_the_surviving_nested_mount,
    mount_registry_tracks_nested_aliases_and_explicit_zone_bindings,
    native_driver_uses_the_same_disk_through_a_surviving_zone_alias,
    driver_binding_belongs_to_one_kernel_and_one_live_zone,
    mounting_through_a_nested_alias_persists_in_its_parent_zone,
    orderly_federation_shutdown_releases_kernel_and_reopens_the_root,
    public_discovery_can_exclude_private_zones_but_subtree_mounts_cannot_filter_replication,
    hidden_declarations_are_neither_armed_nor_acknowledged_as_visible_mounts,
    attaching_a_disk_at_a_cross_zone_mount_reaches_the_declared_backend,
    a_log_in_a_home_zone_is_found_once_the_zone_is_mounted,
    a_home_log_keeps_its_offsets_when_its_inode_is_recreated,
    first_contact_wakes_a_replica_after_its_last_empty_read,
);

fn home_kernel(manager: &Arc<ZoneManager>, addr: &str, dir: &Path) -> Arc<Kernel> {
    let kernel = build_kernel(manager, addr);
    // As in the daemon, where the zones mounted below the root use its storage.
    let disk = backends::storage::path_local::PathLocalBackend::new(&dir.join("files"), false);
    let root_key = kernel::core::vfs_router::canonicalize_mount_path("/", "root");
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", Some(Arc::new(disk.unwrap())), false);
    router.install_metastore(&root_key, Arc::new(store(manager, "root")));
    kernel
}

fn a_log_in_a_home_zone_is_found_once_the_zone_is_mounted(storage_upgrade: bool) {
    let dir = tempfile::tempdir().unwrap();
    let addr = address();
    let manager = node(41, dir.path(), &addr, storage_upgrade);
    let home = contracts::home_zone_id(41);
    manager.create_zone("root").unwrap();
    manager.found_federation_zone(&home).unwrap();
    let kernel = home_kernel(&manager, &addr, dir.path());
    let alice = kernel::kernel::OperationContext::new("alice", "root", false, Some("alice"), false);
    let look = || a2a::received_logs(&kernel, &alice, "alice").unwrap();

    let before = look();
    assert!(before.logs.is_empty(), "{before:?}");
    assert_eq!(before.unsettled.len(), 1, "{before:?}");
    assert!(before.unsettled[0].contains("not mounted"), "{before:?}");

    manager
        .mount("root", &contracts::home_path(41), &home, true)
        .unwrap();
    assert_eq!(look(), a2a::ReceivedLogs::default());

    let bob = kernel::kernel::OperationContext::new("bob", "root", true, Some("bob"), true);
    let path = a2a::sent_log_path(41, "bob", 1, "alice");
    a2a::ensure_mailbox_stream(kernel.as_ref(), &bob, &path).unwrap();
    let found = look();
    assert!(found.unsettled.is_empty(), "{found:?}");
    let [log] = &found.logs[..] else {
        panic!("one log: {found:?}");
    };
    assert_eq!(
        (log.sender.as_str(), log.generation, log.node_id),
        ("bob", 1, 41)
    );
    assert_eq!(log.path, path);
}

fn a_home_log_keeps_its_offsets_when_its_inode_is_recreated(storage_upgrade: bool) {
    let dir = tempfile::tempdir().unwrap();
    let addr = address();
    let manager = node(41, dir.path(), &addr, storage_upgrade);
    let home = contracts::home_zone_id(41);
    manager.create_zone("root").unwrap();
    manager.found_federation_zone(&home).unwrap();
    let kernel = home_kernel(&manager, &addr, dir.path());
    manager
        .mount("root", &contracts::home_path(41), &home, true)
        .unwrap();
    let bob = kernel::kernel::OperationContext::new("bob", "root", true, Some("bob"), true);
    let path = a2a::sent_log_path(41, "bob", 1, "alice");
    let create = |path| a2a::ensure_mailbox_stream(kernel.as_ref(), &bob, path).unwrap();
    let append = |path, data| kernel.stream_write_nowait(path, data, &bob).unwrap();
    create(&path);
    assert_eq!(append(&path, b"before"), 0);
    kernel.destroy_stream(&path).unwrap();
    assert!(kernel.sys_stat(&path, "root").is_none());
    create(&path);
    assert_eq!(append(&path, b"after"), 1);
    let other = a2a::sent_log_path(41, "bob", 2, "alice");
    create(&other);
    assert_eq!(append(&other, b"moved"), 0);
    let read = |path, at| {
        kernel
            .sys_stream_read_at(path, at, 0, &bob)
            .unwrap()
            .unwrap()
    };
    assert_eq!(read(&path, 0), (b"before".to_vec(), 1));
    assert_eq!(read(&path, 1), (b"after".to_vec(), 2));
    assert_eq!(read(&other, 0), (b"moved".to_vec(), 1));
}

fn first_contact_wakes_a_replica_after_its_last_empty_read(storage_upgrade: bool) {
    let source_dir = tempfile::tempdir().unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let source = address();
    let target = address();
    let owner = node(41, source_dir.path(), &source, storage_upgrade);
    let replica = node(42, target_dir.path(), &target, storage_upgrade);
    let home = contracts::home_zone_id(41);
    owner.create_zone("root").unwrap();
    replica.create_zone("root").unwrap();
    owner.found_federation_zone(&home).unwrap();
    join(&replica, &home, 42, &target, &source);
    let writer = home_kernel(&owner, &source, source_dir.path());
    let reader = home_kernel(&replica, &target, target_dir.path());
    let mount = contracts::home_path(41);
    for manager in [&owner, &replica] {
        manager.mount("root", &mount, &home, false).unwrap();
    }
    nexus_raft::stream_wakeup::install_stream_wakeup_observer(
        &replica.get_zone(&home).unwrap().consensus_node(),
        Arc::downgrade(&reader),
        &home,
    );
    let alice = kernel::kernel::OperationContext::new("alice", "root", false, Some("alice"), false);
    let bob = kernel::kernel::OperationContext::new("bob", "root", true, Some("bob"), true);
    let path = a2a::sent_log_path(41, "bob", 1, "alice");
    let pattern = a2a::sent_logs_pattern("alice");
    let look = || a2a::received_logs(&reader, &alice, "alice").unwrap();
    let event = reader
        .watch_with_recheck(&pattern, 10_000, || {
            assert_eq!(look(), a2a::ReceivedLogs::default());
            // Publish after the last empty read, before the waiter parks.
            a2a::ensure_mailbox_stream(writer.as_ref(), &bob, &path).unwrap();
            let offset = writer.stream_write_nowait(&path, b"first", &bob).unwrap();
            assert_eq!(offset, 0);
            None::<()>
        })
        .continue_value()
        .flatten()
        .expect("the replicated append must wake the first-contact watch");
    assert_eq!(event.zone_id.as_deref(), Some(home.as_str()));
    assert_eq!(event.path(), path.strip_prefix(&mount).unwrap());
    let found = look();
    assert!(found.unsettled.is_empty(), "{found:?}");
    assert_eq!(found.logs.len(), 1);
    assert_eq!(found.logs[0].path, path);
    let frame = reader.sys_stream_read_at(&path, 0, 0, &alice).unwrap();
    assert_eq!(frame, Some((b"first".to_vec(), 1)));
    replica.shutdown();
    owner.shutdown();
}

fn stream_aliases_share_content_and_offsets(storage_upgrade: bool) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let addr = address();
    let manager = node(41, dir.path(), &addr, storage_upgrade);
    rt.block_on(async {
        for zone in ["root", "contact-probe"] {
            manager.create_zone_async(zone).await.unwrap();
        }
    });
    let canonical = a2a::conversation_transcript_path(&a2a::conversation_id("alice", "bob"));
    let alias = "/aliases/inbox";
    manager
        .mount_subtree(
            "root",
            "/conversations",
            "contact-probe",
            "/conversations",
            false,
        )
        .unwrap();
    manager
        .mount_subtree("root", alias, "contact-probe", &canonical, false)
        .unwrap();
    let kernel = build_kernel(&manager, &addr);
    let ctx = kernel::kernel::OperationContext::new("bob", "root", true, Some("bob"), true);
    a2a::ensure_mailbox_stream(kernel.as_ref(), &ctx, &canonical).unwrap();
    let body = b"one existing conversation record";
    kernel.stream_write_nowait(&canonical, body, &ctx).unwrap();
    let direct = kernel
        .sys_stream_read_at(&canonical, 0, 1_000, &ctx)
        .unwrap()
        .unwrap();
    assert_eq!(direct.0, body);
    assert_eq!(
        kernel.sys_stat(alias, "root").unwrap().entry_type,
        DT_STREAM
    );
    assert_eq!(
        kernel.sys_stream_read_at(alias, 0, 0, &ctx).unwrap(),
        Some(direct.clone())
    );
    let second = b"written through another mount";
    assert_eq!(
        kernel.stream_write_nowait(alias, second, &ctx).unwrap(),
        direct.1
    );
    let via_original = kernel
        .sys_stream_read_at(&canonical, direct.1, 0, &ctx)
        .unwrap()
        .unwrap();
    assert_eq!(via_original.0, second);
    assert_eq!(kernel.stream_tail(alias).unwrap(), via_original.1);
    assert_eq!(
        kernel.sys_stat(alias, "root").unwrap().size,
        via_original.1 as u64
    );
    assert_eq!(
        kernel.sys_stream_collect_all(alias, &ctx).unwrap(),
        [body.as_slice(), second.as_slice()].concat()
    );
    // A fresh kernel has no registry handles. It reconstructs the same WAL
    // from the committed inode, without proposing a replacement inode.
    let cold = build_kernel(&manager, &addr);
    assert_eq!(
        cold.sys_stream_read_at(alias, 0, 0, &ctx).unwrap(),
        Some(direct)
    );
    assert_eq!(
        cold.stream_read_batch(alias, 0, 3).unwrap().0,
        vec![body.to_vec(), second.to_vec()]
    );

    // An alias without the transcript suffix must still run the canonical
    // conversation hook. The authenticated actor wins over a forged envelope.
    let contact = alias;
    a2a::install_a2a_stamp_hook(&kernel, true).unwrap();
    let payload = br#"{"from":"mallory","to":"alice","body":"hello"}"#;
    let at = kernel.stream_write_nowait(contact, payload, &ctx).unwrap();
    let stamped = kernel
        .sys_stream_read_at(&canonical, at, 0, &ctx)
        .unwrap()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&stamped.0).unwrap();
    assert_eq!(envelope["from"], "bob");

    kernel.set_permission_provider(Arc::new(Box::new(permission::ZonePermsProvider::new())));
    let mut reader =
        kernel::kernel::OperationContext::new("bob", "root", false, Some("bob"), false);
    reader.zone_perms = vec![("contact-probe".into(), "r".into())];
    for visible in [alias, canonical.as_str()] {
        let mut results = kernel.sys_read(
            &[kernel::kernel::ReadRequest {
                path: visible.into(),
                offset: 0,
                len: None,
                timeout_ms: 0,
            }],
            &reader,
        );
        assert_eq!(results.remove(0).unwrap().data.unwrap(), body);
        assert_eq!(
            kernel
                .sys_stream_read_at(visible, 0, 0, &reader)
                .unwrap()
                .unwrap()
                .0,
            body
        );
        assert!(
            matches!(
                kernel.stream_write_nowait(visible, payload, &reader),
                Err(kernel::kernel::KernelError::PermissionDenied(_))
            ),
            "a successful read must not grant write access"
        );
        assert!(matches!(
            kernel
                .sys_write(
                    &[kernel::kernel::WriteRequest {
                        path: visible.into(),
                        content: payload.to_vec(),
                        offset: 0,
                    }],
                    &reader
                )
                .remove(0),
            Err(kernel::kernel::KernelError::PermissionDenied(_))
        ));
    }
    reader.zone_perms = vec![("root".into(), "rw".into())];
    for visible in [alias, canonical.as_str()] {
        assert!(
            matches!(
                kernel.sys_stream_collect_all(visible, &reader),
                Err(kernel::kernel::KernelError::PermissionDenied(_))
            ),
            "the mount's zone grant is required, including after a previous read"
        );
    }
    manager.shutdown();
}

fn stream_registry_separates_zones_and_uses_the_callers_namespace(storage_upgrade: bool) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let addr = address();
    let manager = node(41, dir.path(), &addr, storage_upgrade);
    rt.block_on(async {
        for zone in ["root", "alice-data", "bob-data"] {
            manager.create_zone_async(zone).await.unwrap();
        }
    });
    let kernel = build_kernel(&manager, &addr);
    let router = kernel.vfs_router_arc();
    let path = "/conversations/same/transcript";
    for (zone, bytes) in [
        ("alice-data", b"alice".as_slice()),
        ("bob-data", b"bob".as_slice()),
    ] {
        router.add_mount("/", zone, None, false);
        router.install_metastore(
            &kernel::core::vfs_router::canonicalize_mount_path("/", zone),
            Arc::new(store(&manager, zone)),
        );
        let ctx = kernel::kernel::OperationContext::new(zone, zone, true, Some(zone), true);
        kernel
            .sys_setattr(
                path,
                &ctx,
                i32::from(DT_STREAM),
                "",
                None,
                None,
                None,
                "wal",
                zone,
                false,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(kernel.stream_write_nowait(path, bytes, &ctx).unwrap(), 0);
    }
    for (zone, expected) in [
        ("alice-data", b"alice".as_slice()),
        ("bob-data", b"bob".as_slice()),
    ] {
        let ctx = kernel::kernel::OperationContext::new(zone, zone, true, Some(zone), true);
        assert_eq!(kernel.sys_stream_collect_all(path, &ctx).unwrap(), expected);
        assert_eq!(kernel.sys_stat(path, zone).unwrap().size, 1);
    }
    let root = kernel::kernel::OperationContext::new("system", "root", true, None, true);
    assert!(kernel.sys_stream_read_at(path, 0, 0, &root).is_err());
    manager.shutdown();
}

fn replicated_stream_append_wakes_a_reader_under_a_different_mount(storage_upgrade: bool) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let founder_dir = tempfile::tempdir().unwrap();
    let replica_dir = tempfile::tempdir().unwrap();
    let founder_addr = address();
    let replica_addr = address();
    let founder = node(41, founder_dir.path(), &founder_addr, storage_upgrade);
    let replica = node(42, replica_dir.path(), &replica_addr, storage_upgrade);
    rt.block_on(async {
        for (manager, zones) in [
            (&founder, vec!["root", "messages"]),
            (&replica, vec!["root"]),
        ] {
            for zone in zones {
                manager.create_zone_async(zone).await.unwrap();
            }
        }
    });
    let original = "/conversations/pair/transcript";
    let alias = "/mounted/inbox";
    founder
        .mount_subtree(
            "root",
            "/conversations",
            "messages",
            "/conversations",
            false,
        )
        .unwrap();
    join(&replica, "messages", 42, &replica_addr, &founder_addr);
    replica
        .mount_subtree("root", alias, "messages", original, false)
        .unwrap();
    let writer = build_kernel(&founder, &founder_addr);
    let reader = build_kernel(&replica, &replica_addr);
    nexus_raft::stream_wakeup::install_stream_wakeup_observer(
        &replica.get_zone("messages").unwrap().consensus_node(),
        Arc::downgrade(&reader),
        "messages",
    );
    let writer_ctx =
        kernel::kernel::OperationContext::new("alice", "root", true, Some("alice"), true);
    a2a::ensure_mailbox_stream(writer.as_ref(), &writer_ctx, original).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while reader.sys_stat(alias, "root").is_none() {
        assert!(
            Instant::now() < deadline,
            "replica did not apply stream inode"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let reading = Arc::clone(&reader);
    let waiter = std::thread::spawn(move || {
        let ctx = kernel::kernel::OperationContext::new("bob", "root", true, Some("bob"), true);
        reading.sys_stream_read_at(alias, 0, 10_000, &ctx)
    });
    while reader.stream_parked_readers(alias, "root") == 0 {
        assert!(Instant::now() < deadline, "replica reader never parked");
        std::thread::sleep(Duration::from_millis(5));
    }
    let ctx = kernel::kernel::OperationContext::new("alice", "root", true, Some("alice"), true);
    let started = Instant::now();
    writer
        .stream_write_nowait(original, b"from another node", &ctx)
        .unwrap();
    let received = waiter.join().unwrap().unwrap().unwrap();
    assert_eq!(received.0, b"from another node");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "reader only observed the append at its timeout"
    );
    replica.shutdown();
    founder.shutdown();
}

fn legacy_alias_wal_is_reported_instead_of_opening_an_empty_stream(storage_upgrade: bool) {
    use kernel::core::stream::wal::WalStreamCore;
    use kernel::stream::StreamBackend;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let addr = address();
    let manager = node(41, dir.path(), &addr, storage_upgrade);
    rt.block_on(async {
        for zone in ["root", "legacy"] {
            manager.create_zone_async(zone).await.unwrap();
        }
    });
    let path = "/conversations/legacy/transcript";
    let alias = "/old/inbox";
    manager
        .mount_subtree("root", "/conversations", "legacy", "/conversations", false)
        .unwrap();
    manager
        .mount_subtree("root", alias, "legacy", path, false)
        .unwrap();
    let metadata = FileMetadata {
        path: path.into(),
        entry_type: DT_STREAM,
        zone_id: Some("legacy".into()),
        ..Default::default()
    };
    let backing = Arc::new(store(&manager, "legacy"));
    backing.put(path, metadata).unwrap();
    let legacy = WalStreamCore::new(backing, alias.into());
    legacy.push(b"existing history").unwrap();
    let kernel = build_kernel(&manager, &addr);
    let ctx = kernel::kernel::OperationContext::new("system", "root", true, None, true);
    for visible in [path, alias] {
        let error = kernel.sys_stream_read_at(visible, 0, 0, &ctx).unwrap_err();
        assert!(format!("{error:?}").contains("migrate"), "{error:?}");
        assert!(kernel
            .stream_write_nowait(visible, b"must not fork", &ctx)
            .is_err());
    }
    assert_eq!(legacy.read_at(0).unwrap().unwrap(), b"existing history");
    assert_eq!(legacy.tail_offset(), 1);
    manager.shutdown();
}

fn addressed_file_read_follows_the_surviving_nested_mount(storage_upgrade: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(dir.path(), storage_upgrade);
    let cache =
        backends::storage::path_local::PathLocalBackend::new(&dir.path().join("cache"), false)
            .unwrap();
    kernel.set_federation_cache(Arc::new(cache));
    let body = b"a book written through the first mount";
    let ctx = kernel::kernel::OperationContext::new("system", "root", true, None, true);
    let write = kernel
        .sys_write(
            &[kernel::kernel::WriteRequest {
                path: "/old/manual/check".into(),
                content: body.to_vec(),
                offset: 0,
            }],
            &ctx,
        )
        .remove(0)
        .unwrap();
    assert!(write.hit);
    let key = "/editions/check";
    assert_eq!(kernel.read_local_zone_content("books", key).unwrap(), body);

    manager.mount("root", "/current", "library", true).unwrap();
    manager.unmount("root", "/old").unwrap();
    let current = "/current/manual/check";
    assert_eq!(
        kernel.vfs_router_arc().project_zone_path("books", key),
        [("root".into(), current.into())]
    );
    assert_eq!(
        kernel.stat_for_peer(current, "root").unwrap().unwrap().size,
        body.len() as u64
    );
    assert_eq!(kernel.read_local_zone_content("books", key).unwrap(), body);
    manager.shutdown();
}

fn listed_lock_follows_the_surviving_nested_mount(storage_upgrade: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(dir.path(), storage_upgrade);
    let old = "/old/manual/check";
    let id = kernel.sys_lock(old, "", 1, 120, "reader").unwrap().unwrap();
    let listed = |prefix: &str| {
        kernel
            .readdir_paged(
                &format!("{}{prefix}", contracts::LOCKS_PATH_PREFIX),
                "root",
                true,
                0,
                None,
            )
            .items
            .into_iter()
            .map(|(path, _)| path)
            .collect::<Vec<_>>()
    };
    let current = "/current/manual/check";
    manager.mount("root", "/current", "library", true).unwrap();
    assert_eq!(listed(""), [current, old]);
    manager.unmount("root", "/old").unwrap();
    assert_eq!(
        kernel
            .sys_lock(current, &id, 1, 120, "reader")
            .unwrap()
            .as_ref(),
        Some(&id)
    );
    assert_eq!(listed("/curr"), [current]);
    assert_eq!(listed("/current/manual/ch"), [current]);
    assert!(listed("/old").is_empty());
    assert!(kernel.sys_unlock(current, &id, false).unwrap());
    assert!(listed("").is_empty());
    manager.shutdown();
}

fn mount_registry_tracks_nested_aliases_and_explicit_zone_bindings(storage_upgrade: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(dir.path(), storage_upgrade);
    kernel
        .vfs_router_arc()
        .add_mount("/scratch", "local-tools", None, false);
    manager.mount("root", "/current", "library", true).unwrap();
    assert_eq!(
        kernel.get_mount_points(),
        [
            "/local-tools/scratch",
            "/root",
            "/root/current",
            "/root/current/manual",
            "/root/old",
            "/root/old/manual",
        ]
    );
    manager.unmount("root", "/old").unwrap();
    assert_eq!(
        kernel.get_mount_points(),
        [
            "/local-tools/scratch",
            "/root",
            "/root/current",
            "/root/current/manual",
        ]
    );
    assert!(kernel.has_mount("/current/manual", "root"));
    assert!(!kernel.has_mount("/old/manual", "root"));
    assert!(!kernel.has_mount("/current/manual/check", "root"));
    assert!(kernel.has_mount("/scratch", "local-tools"));
    assert!(!kernel.has_mount("/scratch", "root"));
    assert_eq!(
        kernel.vfs_router_arc().mount_points(),
        ["/", "/current", "/current/manual", "/scratch"]
    );
    manager.shutdown();
}

fn native_driver_uses_the_same_disk_through_a_surviving_zone_alias(storage_upgrade: bool) {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::KernelConvenience;

    let dir = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(dir.path(), storage_upgrade);
    let disk = tempfile::tempdir().unwrap();
    let backend = Arc::new(PathLocalBackend::new(disk.path(), false).unwrap());
    let ctx = kernel::kernel::OperationContext::new("system", "root", true, None, true);
    let unknown = "unprovisioned";
    assert!(!manager.hosts_zone(unknown));
    let refused = kernel.attach_backend("/old/shelf", &ctx, unknown, "path-local", backend.clone());
    assert!(matches!(
        refused,
        Err(kernel::kernel::KernelError::Federation(_))
    ));
    assert!(!manager.hosts_zone(unknown));
    assert!(store(&manager, "library").get("/shelf").unwrap().is_none());
    kernel
        .attach_backend("/old/shelf", &ctx, "library", "path-local", backend)
        .unwrap();
    let old = "/old/shelf/yearbook";
    let surviving = "/current/shelf/yearbook";
    let physical = disk.path().join("yearbook");
    let bytes = b"bound library disk";
    assert!(kernel.write(old, &ctx, bytes, 0).unwrap().hit);
    assert_eq!(std::fs::read(&physical).unwrap(), bytes);
    manager.mount("root", "/current", "library", true).unwrap();
    for path in [old, surviving] {
        assert_eq!(
            kernel.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(bytes.as_slice()),
            "{path}"
        );
    }
    let router = kernel.vfs_router_arc();
    let owner_view = router.try_route(surviving, "library").unwrap().unwrap();
    assert_eq!(owner_view.backend_path, "yearbook");
    assert!(owner_view.backend.is_some());
    assert_eq!(
        kernel
            .read_local_zone_content("library", "/shelf/yearbook")
            .unwrap(),
        bytes
    );
    let lock = kernel
        .sys_lock(old, "", 1, 120, "librarian")
        .unwrap()
        .unwrap();
    assert!(kernel.sys_unlock(surviving, &lock, false).unwrap());
    manager.unmount("root", "/old").unwrap();
    assert_eq!(
        kernel.read(surviving, &ctx, 0, 0).unwrap().data.as_deref(),
        Some(bytes.as_slice())
    );
    let next = b"updated library content";
    assert!(kernel.write(surviving, &ctx, next, 0).unwrap().hit);
    assert_eq!(std::fs::read(physical).unwrap(), next);
    assert_eq!(
        router.project_zone_path("library", "/shelf/yearbook"),
        [("root".to_string(), surviving.to_string())]
    );
    assert_eq!(
        kernel
            .read_local_zone_content("library", "/shelf/yearbook")
            .unwrap(),
        next
    );
    kernel.unlink("/current/shelf", &ctx, false).unwrap();
    assert!(store(&manager, "library").get("/shelf").unwrap().is_none());
    manager.shutdown();
}

fn driver_binding_belongs_to_one_kernel_and_one_live_zone(storage_upgrade: bool) {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    let dir = tempfile::tempdir().unwrap();
    let (manager, host) = mounted_library(dir.path(), storage_upgrade);
    let other = build_kernel(&manager, &address());
    let disk = tempfile::tempdir().unwrap();
    let backend = Arc::new(PathLocalBackend::new(disk.path(), false).unwrap());
    let weak = Arc::downgrade(&backend);
    let ctx = kernel::kernel::OperationContext::new("owner", "root", true, None, true);
    let parent = host
        .vfs_router_arc()
        .try_route("/old", "root")
        .unwrap()
        .unwrap();
    host.mount(
        "/old/shelf",
        MountOptions::new(&ctx, "path-local")
            .with_zone("library")
            .with_backend(backend)
            .with_metastore(parent.metastore.unwrap()),
    )
    .unwrap();
    let second = other
        .vfs_router_arc()
        .try_route("/old/shelf/book", "root")
        .unwrap()
        .unwrap();
    assert!(second.is_federation_peer_mount());
    assert!(host
        .sys_readdir_peer_dispatch("/old/shelf", "root", true)
        .unwrap()
        .is_empty());
    assert!(
        host.write("/old/shelf/known", &ctx, b"known", 0)
            .unwrap()
            .hit
    );
    std::fs::write(disk.path().join("external"), b"external").unwrap();
    let entries = host
        .sys_readdir_peer_dispatch("/old/shelf", "root", true)
        .unwrap();
    assert!(entries
        .iter()
        .any(|(name, _)| name == "/old/shelf/external"));
    let incomplete = other.sys_readdir_peer_dispatch("/old/shelf", "root", true);
    assert!(
        incomplete.is_err(),
        "a member without this disk served {incomplete:?}"
    );
    assert!(host
        .vfs_router_arc()
        .try_route("/old/shelf/book", "root")
        .unwrap()
        .unwrap()
        .backend
        .is_some());
    manager.unmount("root", "/old").unwrap();
    manager.remove_zone("library", true).unwrap();
    assert!(
        weak.upgrade().is_none(),
        "retired library retained its local disk"
    );
    manager.create_zone("library").unwrap();
    manager.mount("root", "/new", "library", true).unwrap();
    store(&manager, "library")
        .put(
            "/shelf",
            FileMetadata {
                path: "/shelf".into(),
                entry_type: DT_MOUNT,
                zone_id: Some("library".into()),
                target_zone_id: Some("library".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let fresh = host
        .vfs_router_arc()
        .try_route("/new/shelf/book", "root")
        .unwrap()
        .unwrap();
    assert!(fresh.is_federation_peer_mount());
    manager.shutdown();
}

fn mounting_through_a_nested_alias_persists_in_its_parent_zone(storage_upgrade: bool) {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};

    let dir = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(dir.path(), storage_upgrade);
    manager.mount("root", "/current", "library", true).unwrap();
    let disk = tempfile::tempdir().unwrap();
    let backend = Arc::new(PathLocalBackend::new(disk.path(), false).unwrap());
    let ctx = kernel::kernel::OperationContext::new("system", "root", true, None, true);
    kernel
        .mount(
            "/current/manual/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_backend(backend)
                .with_zone("books"),
        )
        .unwrap();
    let backing = store(&manager, "books");
    let declaration = backing
        .get("/editions/shelf")
        .unwrap()
        .expect("committed driver declaration");
    assert_eq!(declaration.entry_type, DT_MOUNT);
    assert_eq!(declaration.target_zone_id.as_deref(), Some("books"));
    let bytes = b"from the mounted disk";
    assert!(
        kernel
            .write("/current/manual/shelf/index", &ctx, bytes, 0)
            .unwrap()
            .hit
    );
    assert_eq!(std::fs::read(disk.path().join("index")).unwrap(), bytes);
    let row = backing
        .get("/editions/shelf/index")
        .unwrap()
        .expect("file registered at its zone key");
    assert_eq!(row.size, bytes.len() as u64);
    for alias in ["/old/manual/shelf/index", "/current/manual/shelf/index"] {
        assert!(
            backing.get(alias).unwrap().is_none(),
            "{alias} leaked into the data zone"
        );
        assert_eq!(
            kernel.read(alias, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(bytes.as_slice())
        );
    }
    assert_eq!(
        kernel
            .read_local_zone_content("books", "/editions/shelf/index")
            .unwrap(),
        bytes
    );
    assert!(kernel.has_mount("/old/manual/shelf", "books"));
    kernel.unlink("/current/manual/shelf", &ctx, false).unwrap();
    assert!(backing.get("/editions/shelf").unwrap().is_none());
    assert!(!kernel.has_mount("/old/manual/shelf", "books"));
    manager.shutdown();
}

fn mounted_library(dir: &Path, storage_upgrade: bool) -> (Arc<ZoneManager>, Arc<Kernel>) {
    let addr = address();
    let manager = node(41, dir, &addr, storage_upgrade);
    for zone in ["root", "library", "books"] {
        manager.create_zone(zone).unwrap();
    }
    manager.mount("root", "/old", "library", true).unwrap();
    manager
        .mount_subtree("library", "/manual", "books", "/editions", true)
        .unwrap();
    let kernel = build_kernel(&manager, &addr);
    (manager, kernel)
}

fn orderly_federation_shutdown_releases_kernel_and_reopens_the_root(storage_upgrade: bool) {
    let data = tempfile::tempdir().unwrap();
    let addr = address();
    let manager = node(41, data.path(), &addr, storage_upgrade);
    assert!(manager
        .create_zone("root")
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    let kernel = build_kernel(&manager, &addr);
    let peer_service = manager.blob_fetcher_slot().read().clone().unwrap();
    let kernel_lifetime = Arc::downgrade(&kernel);
    let manager_lifetime = Arc::downgrade(&manager);
    store(&manager, "root")
        .put(
            "/saved",
            FileMetadata {
                path: "/saved".into(),
                size: 17,
                ..Default::default()
            },
        )
        .unwrap();
    manager.shutdown();
    drop((kernel, manager));
    assert!(
        kernel_lifetime.upgrade().is_none(),
        "peer serving retained the stopped kernel"
    );
    assert!(
        manager_lifetime.upgrade().is_none(),
        "the stopped manager retained a strong owner"
    );
    let recovered = node(41, data.path(), &addr, storage_upgrade);
    assert!(recovered
        .get_zone("root")
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    assert_eq!(
        store(&recovered, "root")
            .get("/saved")
            .unwrap()
            .unwrap()
            .size,
        17
    );
    let retired = recovered
        .runtime_handle()
        .block_on(peer_service.read_in_zone("root", "/saved"));
    assert!(retired.is_err());
    recovered.shutdown();
}

/// A node whose stores keep the format the previous release reads, or may
/// leave it when `storage_upgrade` is set.
fn node(id: u64, dir: &Path, addr: &str, storage_upgrade: bool) -> Arc<ZoneManager> {
    ZoneManager::with_node_id_opts(
        "nested-zone-views",
        id,
        dir.to_str().unwrap(),
        vec![],
        addr,
        None,
        Some(format!("http://{addr}")),
        None,
        nexus_raft::ZoneLoadPolicy::OnDemand,
        storage_upgrade,
    )
    .unwrap_or_else(|error| panic!("open node: {error}"))
}

fn store(manager: &ZoneManager, zone: &str) -> ZoneMetaStore {
    let handle = manager.get_zone(zone).unwrap();
    ZoneMetaStore::new(handle.consensus_node(), handle.runtime_handle(), "/".into())
}

fn join(manager: &Arc<ZoneManager>, zone: &str, id: u64, addr: &str, source: &str) {
    bootstrap_or_join_zone(
        manager,
        zone,
        id,
        addr,
        &[NodeAddress::parse(&format!("41@{source}"), false).unwrap()],
        false,
        Some(3),
        true,
    )
    .unwrap();
}

fn build_kernel(manager: &Arc<ZoneManager>, addr: &str) -> Arc<Kernel> {
    let kernel = Arc::new(Kernel::new());
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", None, false);
    router.install_metastore(
        &kernel::core::vfs_router::canonicalize_mount_path("/", "root"),
        Arc::new(store(manager, "root")),
    );
    let ops = Arc::new(transport::federation::FederationClient::new(
        kernel.runtime().handle().clone(),
        None,
    ));
    Arc::new(RaftDistributedCoordinator::new()).install_with_kernel(
        Arc::clone(manager),
        manager.runtime_handle(),
        addr,
        &kernel,
        ops,
    );
    kernel
}

fn seed_agent(manager: &ZoneManager, name: &str) {
    let zone = format!("data-{name}");
    let store = store(manager, &zone);
    for (path, entry_type) in [
        (format!("/agents/{name}"), 1),
        (format!("/agents/{name}/memory.md"), 0),
        (format!("/agents/{name}/sessions/sid-{name}"), 6),
        (format!("/sessions/sid-{name}"), 1),
        (format!("/sessions/sid-{name}/transcript.jsonl"), 4),
    ] {
        let mut meta = FileMetadata {
            path: path.clone(),
            entry_type,
            zone_id: Some(zone.clone()),
            owner_id: Some(name.into()),
            ..Default::default()
        };
        if entry_type == 6 {
            meta.link_target = Some(format!("/sessions/sid-{name}"));
        }
        store.put(&path, meta).unwrap();
    }
}

fn assert_view(kernel: &Kernel, manager: &ZoneManager, user: &str, other: &str) {
    let route = kernel
        .vfs_router_arc()
        .try_route("/agents", "root")
        .unwrap()
        .unwrap();
    assert_eq!(
        route.target_zone_id.as_deref(),
        Some(format!("directory-{user}").as_str())
    );
    assert_eq!(
        route
            .metastore
            .as_ref()
            .unwrap()
            .list("/agents/")
            .unwrap()
            .len(),
        2
    );
    let mut expected = vec![format!("/agents/{user}"), "/agents/team".into()];
    expected.sort();
    let actual: Vec<_> = kernel
        .sys_readdir_checked("/agents", "root", false, ReaddirOpts::default())
        .unwrap()
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(actual, expected);
    let limited = kernel
        .sys_readdir_checked(
            "/agents",
            "root",
            false,
            ReaddirOpts {
                limit: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].0, expected[0]);
    let recursive = kernel
        .sys_readdir_checked(
            "/agents",
            "root",
            false,
            ReaddirOpts {
                recursive: true,
                limit: None,
            },
        )
        .unwrap();
    assert!(recursive
        .iter()
        .any(|(p, _)| p == &format!("/agents/{user}/memory.md")));
    assert!(recursive.iter().any(|(p, _)| p == "/agents/team/memory.md"));
    assert!(!recursive.iter().any(|(p, _)| p.contains(other)));
    assert!(kernel
        .sys_stat(&format!("/agents/{other}/memory.md"), "root")
        .is_none());
    assert!(kernel
        .sys_stat(&format!("/sessions/sid-{other}"), "root")
        .is_none());
    for name in [user, "team"] {
        let link = format!("/agents/{name}/sessions/sid-{name}");
        let route = kernel
            .vfs_router_arc()
            .try_route(&link, "root")
            .unwrap()
            .unwrap();
        assert_eq!(
            route.target_zone_id.as_deref(),
            Some(format!("data-{name}").as_str())
        );
        let metadata = route.metastore.unwrap().get(&link).unwrap().unwrap();
        assert_eq!(metadata.entry_type, 6);
        assert_eq!(metadata.owner_id.as_deref(), Some(name));
        assert_eq!(metadata.link_target, Some(format!("/sessions/sid-{name}")));
        assert!(kernel
            .sys_stat(&format!("/sessions/sid-{name}/transcript.jsonl"), "root")
            .is_some());
    }
    let directory = store(manager, &format!("directory-{user}"));
    assert!(directory
        .list("/")
        .unwrap()
        .iter()
        .all(|m| !m.path.contains(other)));
    assert_eq!(manager.list_zones().len(), 4);
    assert!(!manager.hosts_zone(&format!("directory-{other}")));
    assert!(!manager.hosts_zone(&format!("data-{other}")));
    for zone in [
        format!("directory-{user}"),
        format!("data-{user}"),
        "data-team".into(),
    ] {
        assert_eq!(
            manager.get_zone(&zone).unwrap().consensus_node().voters(),
            vec![41]
        );
    }
}

#[test]
fn replicated_directory_zones_keep_separate_views_after_source_loss_and_restart() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let source_dir = tempfile::tempdir().unwrap();
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let source_addr = address();
    // The devices restart after the only voter of their zones is gone. They
    // route where they have applied, as a store does while it keeps the
    // format the previous release reads.
    let source = node(41, source_dir.path(), &source_addr, false);
    rt.block_on(async {
        for zone in [
            "root",
            "directory-alice",
            "directory-bob",
            "data-alice",
            "data-bob",
            "data-team",
        ] {
            source.create_zone_async(zone).await.unwrap();
        }
        for name in ["alice", "bob", "team"] {
            seed_agent(&source, name);
        }
        for user in ["alice", "bob"] {
            for agent in [user, "team"] {
                for path in [format!("/agents/{agent}"), format!("/sessions/sid-{agent}")] {
                    source
                        .mount_subtree_async(
                            &format!("directory-{user}"),
                            &path,
                            &format!("data-{agent}"),
                            &path,
                            true,
                        )
                        .await
                        .unwrap();
                }
            }
        }
    });
    for (dir, user) in [(alice_dir.path(), "alice"), (bob_dir.path(), "bob")] {
        run_device(dir, user, Some(&source_addr));
    }
    source.shutdown();
    drop(source);
    for (dir, user) in [(alice_dir.path(), "alice"), (bob_dir.path(), "bob")] {
        run_device(dir, user, None);
    }
}

/// A separate process gives restart its real meaning: no kernel, route,
/// consensus handle or cache from the first device run survives.
fn run_device(dir: &Path, user: &str, source: Option<&str>) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "nested_view_device_worker", "--nocapture"])
        .env("NEXUS_NESTED_VIEW_DIR", dir)
        .env("NEXUS_NESTED_VIEW_USER", user)
        .env("NEXUS_NESTED_VIEW_SOURCE", source.unwrap_or_default())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{user} device (source={source:?}):\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn nested_view_device_worker() {
    let Some(dir) = std::env::var_os("NEXUS_NESTED_VIEW_DIR") else {
        return;
    };
    let user = std::env::var("NEXUS_NESTED_VIEW_USER").unwrap();
    let source = std::env::var("NEXUS_NESTED_VIEW_SOURCE").unwrap();
    let (id, other) = if user == "alice" {
        (42, "bob")
    } else {
        (43, "alice")
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let addr = address();
    let manager = node(id, Path::new(&dir), &addr, false);
    let kernel = if !source.is_empty() {
        rt.block_on(async {
            manager.create_zone_async("root").await.unwrap();
        });
        let directory = format!("directory-{user}");
        join(&manager, &directory, id, &addr, &source);
        rt.block_on(async {
            for path in ["/agents", "/sessions"] {
                manager
                    .mount_subtree_async("root", path, &directory, path, false)
                    .await
                    .unwrap();
            }
        });
        let kernel = build_kernel(&manager, &addr);
        // Replaying the parent's declarations must not enroll their children.
        assert_eq!(manager.list_zones().len(), 2);
        assert!(!manager.hosts_zone(&format!("data-{user}")));
        assert!(!manager.hosts_zone("data-team"));
        for zone in [format!("data-{user}"), "data-team".into()] {
            join(&manager, &zone, id, &addr, &source);
        }
        kernel
    } else {
        build_kernel(&manager, &addr)
    };
    assert_view(&kernel, &manager, &user, other);
    manager.shutdown();
}

/// A subtree mount limits paths, while zone membership determines which
/// metadata is replicated. The public directory uses synthetic stream dirents;
/// the single-entry mount also reads real replicated WAL records. No user
/// authorization or agent runtime is installed in this topology probe.
fn public_discovery_can_exclude_private_zones_but_subtree_mounts_cannot_filter_replication(
    storage_upgrade: bool,
) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let source_dir = tempfile::tempdir().unwrap();
    let source_addr = address();
    let source = node(41, source_dir.path(), &source_addr, storage_upgrade);
    rt.block_on(async {
        for zone in ["root", "discovery", "data-alice", "data-bob"] {
            source.create_zone_async(zone).await.unwrap();
        }
    });
    for name in ["alice", "bob"] {
        seed_agent(&source, name);
        let public_path = format!("/agents/{name}/chat-with-me");
        store(&source, "discovery")
            .put(
                &public_path,
                FileMetadata {
                    path: public_path.clone(),
                    entry_type: DT_STREAM,
                    zone_id: Some("discovery".into()),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    // An alternative layout: the public child is in the same data zone as
    // the agent's private sessions. Project ONLY that child onto the peer.
    let child_path = "/agents/alice/public/chat-with-me";
    store(&source, "data-alice")
        .put(
            child_path,
            FileMetadata {
                path: child_path.into(),
                entry_type: DT_STREAM,
                zone_id: Some("data-alice".into()),
                ..Default::default()
            },
        )
        .unwrap();

    source
        .mount_subtree(
            "root",
            "/agents/alice",
            "data-alice",
            "/agents/alice",
            false,
        )
        .unwrap();
    let source_kernel = build_kernel(&source, &source_addr);
    let inbox = "/agents/alice/chat-with-me";
    let context = kernel::kernel::OperationContext::new("alice", "root", true, None, true);
    a2a::ensure_mailbox_stream(source_kernel.as_ref(), &context, inbox).unwrap();
    let messages: [&[u8]; 2] = [
        br#"{"from":"bob","to":"alice","body":"only for alice"}"#,
        br#"{"from":"carol","to":"alice","body":"also only for alice"}"#,
    ];
    for message in messages {
        source_kernel
            .stream_write_nowait(inbox, message, &context)
            .unwrap();
    }
    assert_eq!(
        source_kernel
            .stream_read_at_blocking(inbox, 0, 1_000)
            .unwrap()
            .0,
        messages[0]
    );

    for (id, zone, mount, subtree) in [
        (42, "discovery", "/agents", "/agents"),
        (43, "data-alice", "/agents/alice", "/agents/alice/public"),
        (
            44,
            "data-alice",
            "/agents/alice/chat-with-me",
            "/agents/alice/chat-with-me",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let addr = address();
        let target = node(id, dir.path(), &addr, storage_upgrade);
        rt.block_on(async {
            target.create_zone_async("root").await.unwrap();
        });
        join(&target, zone, id, &addr, &source_addr);
        target
            .mount_subtree("root", mount, zone, subtree, false)
            .unwrap();
        let kernel = build_kernel(&target, &addr);
        let listed = kernel.sys_readdir("/agents/alice", "root", false, ReaddirOpts::default());
        if id == 44 {
            assert_eq!(listed, vec![(inbox.into(), DT_MOUNT)]);
            let stat = kernel.sys_stat(inbox, "root").unwrap();
            assert_eq!(stat.entry_type, DT_STREAM);
            assert!(!stat.is_directory);
            // A single stream can be mounted, but all its senders' records
            // remain readable by the replica. Mounting is not append-only access.
            let mut offset = 0;
            for expected in messages {
                let (data, next) = kernel
                    .stream_read_at_blocking(inbox, offset, 1_000)
                    .unwrap();
                assert_eq!(data, expected);
                offset = next;
            }
        } else {
            assert_eq!(
                listed,
                vec![("/agents/alice/chat-with-me".into(), DT_STREAM)]
            );
        }
        assert!(kernel.sys_stat("/agents/alice/memory.md", "root").is_none());
        assert!(kernel
            .sys_stat("/sessions/sid-alice/transcript.jsonl", "root")
            .is_none());

        let names: Vec<_> = kernel
            .sys_readdir("/agents", "root", false, ReaddirOpts::default())
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        if zone == "discovery" {
            assert_eq!(names, vec!["/agents/alice", "/agents/bob"]);
            assert!(!target.hosts_zone("data-alice"));
            assert!(!target.hosts_zone("data-bob"));
        } else {
            assert_eq!(names, vec!["/agents/alice"]);
            // Hidden from the mounted view, but PRESENT in the target's Raft
            // state: a valid narrow subtree mount is not a privacy boundary.
            let replica = store(&target, "data-alice");
            assert!(replica.get("/agents/alice/memory.md").unwrap().is_some());
            assert!(replica
                .get("/sessions/sid-alice/transcript.jsonl")
                .unwrap()
                .is_some());
        }
        target.shutdown();
    }
    source.shutdown();
}

fn verify_local_native_read_hook(
    kernel: &Arc<Kernel>,
    ctx: &kernel::kernel::OperationContext,
    disk: &Path,
    receipt: kernel::abc::meta_store::NativeMountReceipt,
) {
    use kernel::kernel::{NativeSourcePath, PreparedRead};
    use kernel::{HookContext, HookOutcome, NativeInterceptHook};
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct ReadLog(Arc<Mutex<Vec<(String, String)>>>);
    impl NativeInterceptHook for ReadLog {
        fn name(&self) -> &str {
            "native-read-log"
        }
        fn on_pre(&self, hook: &HookContext) -> Result<HookOutcome, String> {
            if let HookContext::Read(read) = hook {
                if read.path.ends_with("/hook-note") {
                    self.0
                        .lock()
                        .unwrap()
                        .push((read.path.clone(), read.identity.zone_id.clone()));
                }
            }
            Ok(HookOutcome::Pass)
        }
    }
    let log = ReadLog::default();
    let service = kernel.enlist_hook_only_service("native-read-log").unwrap();
    kernel.register_service_hook(&service, Box::new(log.clone()));
    std::fs::write(disk.join("hook-note"), b"page").unwrap();
    let source = NativeSourcePath {
        zone: "library",
        key: "/shelf/hook-note",
        relative: "hook-note",
        receipt,
    };
    assert_eq!(
        kernel
            .read_selected_native_file(source, ctx, 1, 2)
            .unwrap()
            .unwrap()
            .bytes,
        b"ag"
    );
    let source_checks = std::mem::take(&mut *log.0.lock().unwrap());
    let [(visible, zone)] = source_checks.as_slice() else {
        panic!("source read hooks: {source_checks:?}");
    };
    let mut caller = ctx.clone();
    caller.zone_id.clone_from(zone);
    let PreparedRead::Native { origin, .. } = kernel
        .prepare_shared_read(
            visible,
            &caller,
            0,
            contracts::FileRange {
                offset: 1,
                length: Some(2),
            },
        )
        .unwrap()
    else {
        panic!("expected a registered file");
    };
    assert_eq!(
        origin.read_local(source, 1, 2).unwrap().unwrap().bytes,
        b"ag"
    );
    assert_eq!(*log.0.lock().unwrap(), source_checks);
    assert!(kernel.unregister_service("native-read-log"));
}

#[test]
fn native_disk_and_registered_source_follow_the_driver_after_an_alias_is_removed() {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};

    let dir = tempfile::tempdir().unwrap();
    // The file format below is one the previous release cannot read.
    let (manager, kernel) = mounted_library(dir.path(), true);
    let disk = tempfile::tempdir().unwrap();
    let node = manager.get_zone("library").unwrap().consensus_node();
    let runtime = manager.runtime_handle();
    assert!(matches!(
        runtime.block_on(node.enable_file_format()).unwrap(),
        nexus_raft::raft::CommandResult::Success
    ));
    let ctx = kernel::kernel::OperationContext::new("librarian", "root", true, None, true);
    let parent = kernel
        .vfs_router_arc()
        .try_route("/old", "root")
        .unwrap()
        .unwrap();
    kernel
        .mount(
            "/old/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_zone("library")
                .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap()))
                .with_metastore(parent.metastore.unwrap()),
        )
        .unwrap();
    std::fs::write(disk.path().join("inventory"), b"initial").unwrap();
    kernel.arm_metadata_sync("/old/shelf", "library");
    let deadline = Instant::now() + Duration::from_secs(12);
    let revision = loop {
        if let Some(revision) = kernel
            .vfs_router_arc()
            .try_route("/old/shelf", "root")
            .unwrap()
            .unwrap()
            .observer
            .confirmed_revision()
        {
            break revision;
        }
        assert!(
            Instant::now() < deadline,
            "initial native installation was not confirmed"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let sources = || runtime.block_on(node.native_sources_at("/shelf")).unwrap();
    let expected = sources();
    assert_eq!(expected.len(), 1);
    assert_eq!(expected[&node.id()].revision, revision);
    verify_local_native_read_hook(&kernel, &ctx, disk.path(), expected[&node.id()]);
    let receipt = |path: &str| kernel.peer_directory(path, "empty", &ctx).unwrap().native;
    std::fs::create_dir(disk.path().join("empty")).unwrap();
    let initial = receipt("/old/shelf/empty");
    assert_eq!(initial.receipt, expected[&node.id()]);
    assert!(initial.present);
    let read = |path| kernel.read(path, &ctx, 0, 0).unwrap().data.unwrap();
    assert_eq!(read("/old/shelf/inventory"), b"initial");
    manager.mount("root", "/current", "library", true).unwrap();
    manager.unmount("root", "/old").unwrap();
    std::fs::write(disk.path().join("yearbook"), b"after unmount").unwrap();
    let listed = kernel
        .sys_readdir_checked("/current/shelf", "root", true, ReaddirOpts::default())
        .unwrap();
    assert!(listed
        .iter()
        .any(|(path, _)| path == "/current/shelf/yearbook"));
    assert_eq!(
        kernel
            .try_stat("/current/shelf/yearbook", "root")
            .unwrap()
            .unwrap()
            .size,
        13
    );
    assert_eq!(read("/current/shelf/yearbook"), b"after unmount");
    std::fs::write(disk.path().join("periodical"), b"on disk").unwrap();
    assert_eq!(read("/current/shelf/periodical"), b"on disk");
    std::fs::remove_file(disk.path().join("inventory")).unwrap();
    assert!(kernel
        .try_stat("/current/shelf/inventory", "root")
        .unwrap()
        .is_none());
    assert_eq!(
        kernel
            .vfs_router_arc()
            .try_route("/current/shelf", "root")
            .unwrap()
            .unwrap()
            .observer
            .confirmed_revision(),
        Some(revision)
    );
    assert_eq!(sources(), expected);
    let alias = receipt("/current/shelf/empty");
    assert_eq!(alias.receipt, initial.receipt);
    assert!(alias.present);
    let books = store(&manager, "library");
    let root = store(&manager, "root");
    for name in ["inventory", "yearbook", "periodical"] {
        assert!(books.get(&format!("/shelf/{name}")).unwrap().is_none());
        for alias in ["old", "current"] {
            assert!(root
                .get(&format!("/{alias}/shelf/{name}"))
                .unwrap()
                .is_none());
        }
    }
    manager.shutdown();
}

#[test]
#[ignore = "measures local and zone-addressed access to externally changed files"]
fn measure_native_catalog_through_serving_calls() {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::KernelConvenience;
    use kernel::kernel::OperationContext;

    let state = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(state.path(), false);
    let disk = tempfile::tempdir().unwrap();
    let native = disk.path().join("ledger");
    let mount = "/old/shelf";
    let path = "/old/shelf/ledger";
    let key = "/shelf/ledger";
    let ctx = OperationContext::new("librarian", "root", true, None, true);
    kernel
        .attach_backend(
            mount,
            &ctx,
            "library",
            "path-local",
            Arc::new(PathLocalBackend::new(disk.path(), false).unwrap()),
        )
        .unwrap();
    kernel.arm_metadata_sync(mount, "library");
    let catalog = store(&manager, "library");
    for payload in [b"first".as_slice(), b"a longer external replacement"] {
        std::fs::write(&native, payload).unwrap();
        let entries = kernel
            .sys_readdir_checked(mount, "root", true, ReaddirOpts::default())
            .unwrap();
        assert!(entries.iter().any(|(name, _)| name == path));
        assert_eq!(
            kernel.try_stat(path, "root").unwrap().unwrap().size,
            payload.len() as u64
        );
        assert_eq!(
            kernel.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(payload)
        );
        assert_eq!(
            kernel.read_local_zone_content("library", key).unwrap(),
            payload
        );
        let catalog_size = catalog.get(key).unwrap().map(|entry| entry.size);
        println!(
            "NATIVE_SERVING_CALLS disk_bytes={} catalog_size={catalog_size:?}",
            payload.len()
        );
    }
    std::fs::remove_file(native).unwrap();
    let listed = kernel
        .sys_readdir_checked(mount, "root", true, ReaddirOpts::default())
        .unwrap();
    let deleted_listed = listed.iter().any(|(name, _)| name == path);
    let deleted_stat = kernel.try_stat(path, "root").unwrap().is_some();
    let deleted_peer_read = kernel.read_local_zone_content("library", key).is_ok();
    println!("NATIVE_SERVING_CALLS after_delete listed={deleted_listed} stat={deleted_stat} peer_read={deleted_peer_read}");
    assert!(!deleted_listed && !deleted_stat && !deleted_peer_read);
    manager.shutdown();
}

fn hidden_declarations_are_neither_armed_nor_acknowledged_as_visible_mounts(storage_upgrade: bool) {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    let data = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(data.path(), storage_upgrade);
    let ctx = kernel::kernel::OperationContext::new("librarian", "root", true, None, true);
    let disk = tempfile::tempdir().unwrap();
    std::fs::create_dir(disk.path().join("annex")).unwrap();
    std::fs::write(disk.path().join("annex/ledger"), b"outer disk").unwrap();
    let view = kernel
        .vfs_router_arc()
        .try_route("/old", "root")
        .unwrap()
        .unwrap()
        .metastore
        .unwrap();
    kernel
        .mount(
            "/old/shelf",
            MountOptions::new(&ctx, "path-local")
                .with_zone("library")
                .with_metastore(view)
                .with_backend(Arc::new(PathLocalBackend::new(disk.path(), false).unwrap())),
        )
        .unwrap();

    let backing = store(&manager, "library");
    let hidden = "/old/shelf/annex";
    let inner = tempfile::tempdir().unwrap();
    let inner_backend = Arc::new(PathLocalBackend::new(inner.path(), false).unwrap());
    for target in ["library", "books"] {
        let attempted = kernel.mount(
            hidden,
            MountOptions::new(&ctx, "path-local")
                .with_zone(target)
                .with_backend(inner_backend.clone()),
        );
        assert!(matches!(
            attempted,
            Err(kernel::kernel::KernelError::InvalidPath(_))
        ));
        assert!(backing.get("/shelf/annex").unwrap().is_none());
    }

    // A durable row can predate the overlay. Its metadata is still in the
    // parent zone and must be preserved if the overlay is later removed.
    manager
        .mount("library", "/shelf/annex", "books", true)
        .unwrap();
    let declaration = backing.get("/shelf/annex").unwrap().unwrap();
    kernel.arm_metadata_sync("/old/shelf", "library");
    manager.mount("root", "/current", "library", true).unwrap();
    manager.unmount("root", "/old").unwrap();
    kernel.arm_metadata_sync("/current/shelf/annex", "library");
    std::fs::create_dir(disk.path().join("annex/branch")).unwrap();
    std::fs::write(disk.path().join("annex/branch/note"), b"outer note").unwrap();
    let _ = kernel.readdir("/current/shelf/annex/branch", "root", true);
    assert!(backing.get("/shelf/annex/branch/note").unwrap().is_none());
    assert_eq!(backing.get("/shelf/annex").unwrap(), Some(declaration));
    assert!(backing.get("/shelf/annex/ledger").unwrap().is_none());
    assert!(!kernel.has_mount("/current/shelf/annex", "root"));
    assert!(store(&manager, "books").get("/ledger").unwrap().is_none());
    manager.shutdown();
}

fn attaching_a_disk_at_a_cross_zone_mount_reaches_the_declared_backend(storage_upgrade: bool) {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::kernel::convenience::KernelConvenience;

    let data = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let (manager, kernel) = mounted_library(data.path(), storage_upgrade);
    let ctx = kernel::kernel::OperationContext::new("owner", "root", true, None, true);
    let backend = Arc::new(PathLocalBackend::new(disk.path(), true).unwrap());
    kernel
        .attach_backend("/bookshelf", &ctx, "books", "path-local", backend)
        .unwrap();
    kernel
        .vfs_router_arc()
        .add_mount("/private", "root", None, false);
    let private = kernel.attach_backend(
        "/private/hidden",
        &ctx,
        "books",
        "path-local",
        Arc::new(PathLocalBackend::new(disk.path(), true).unwrap()),
    );
    assert!(private.is_err());
    assert!(store(&manager, "root")
        .get("/private/hidden")
        .unwrap()
        .is_none());
    let other_disk = tempfile::tempdir().unwrap();
    let other = Arc::new(PathLocalBackend::new(other_disk.path(), true).unwrap());
    assert!(kernel
        .attach_backend("/competing", &ctx, "books", "path-local", other)
        .is_err());
    assert!(store(&manager, "root").get("/competing").unwrap().is_none());
    manager.mount("root", "/another", "books", true).unwrap();
    let bytes = b"stored on the declared physical disk";
    assert!(kernel.write("/another/entry", &ctx, bytes, 0).unwrap().hit);
    assert_eq!(std::fs::read(disk.path().join("entry")).unwrap(), bytes);
    assert_eq!(
        store(&manager, "books")
            .get("/entry")
            .unwrap()
            .unwrap()
            .size,
        bytes.len() as u64
    );
    assert!(store(&manager, "root").get("/entry").unwrap().is_none());
    for path in ["/another/entry", "/bookshelf/entry"] {
        assert_eq!(
            kernel.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(bytes.as_slice())
        );
    }
    assert_eq!(
        kernel.read_local_zone_content("books", "/entry").unwrap(),
        bytes
    );

    // An alias of a subtree starts inside the disk. A sibling kernel shares
    // the Raft groups but does not have this kernel's local disk.
    std::fs::create_dir_all(disk.path().join("editions")).unwrap();
    assert!(
        kernel
            .write("/old/manual/note", &ctx, bytes, 0)
            .unwrap()
            .hit
    );
    assert_eq!(
        std::fs::read(disk.path().join("editions/note")).unwrap(),
        bytes
    );
    assert_eq!(
        kernel
            .read_local_zone_content("books", "/editions/note")
            .unwrap(),
        bytes
    );
    let sibling = build_kernel(&manager, &address());
    assert!(sibling.read_local_zone_content("books", "/entry").is_err());

    // Retargeting the declaration retires its disk for all remaining spellings,
    // including a fresh read addressed only by zone and canonical file key.
    manager.unmount("root", "/bookshelf").unwrap();
    manager
        .mount("root", "/bookshelf", "library", true)
        .unwrap();
    assert!(kernel.read_local_zone_content("books", "/entry").is_err());
    assert_eq!(std::fs::read(disk.path().join("entry")).unwrap(), bytes);
    manager.shutdown();
}
