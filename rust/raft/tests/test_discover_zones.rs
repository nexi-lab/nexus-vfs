//! Integration coverage for `ZoneApiService::DiscoverZones` —
//! S3 Phase D fresh-joiner federation-topology discovery + Phase F
//! SSOT tightening.
//!
//! Contract to pin (after Phase F):
//!
//! 1. A node with a root zone that carries DT_MOUNT entries returns
//!    the corresponding `(mount_path, target_zone_id)` pairs — the
//!    handler reads root's state machine at RPC time (no cache).
//!
//! 2. A node with no root zone loaded (pure joiner, dynamic-mode
//!    daemon) returns an empty list.
//!
//! 3. DT_MOUNTs added at runtime (`share --mount-at`, `join`, etc.)
//!    become visible on the next DiscoverZones call — pinned by
//!    installing an initial mount, calling the RPC, adding a second
//!    mount, calling again, and asserting the second call sees the
//!    new entry.  This is the property that motivated Phase F: a
//!    cache/harvest design would need explicit invalidation plumbing
//!    for this case.

#![cfg(all(feature = "grpc", has_protos))]

mod common;

use std::collections::BTreeMap;

use nexus_raft::zone_manager::MountDecl;
use std::time::Duration;

use nexus_raft::transport::call_discover_zones_rpc;
use nexus_raft::ZoneManager;
use tempfile::TempDir;

const NODE_ID_FILE: &str = ".node_id";

fn mint_random_id() -> u64 {
    let id = rand::random::<u64>();
    if id == 0 {
        1
    } else {
        id
    }
}

fn write_node_id(dir: &std::path::Path, id: u64) {
    std::fs::create_dir_all(dir).expect("create dir");
    std::fs::write(dir.join(NODE_ID_FILE), id.to_be_bytes()).expect("write .node_id");
}

async fn make_node(node_id: u64, dir: &std::path::Path) -> (std::sync::Arc<ZoneManager>, String) {
    let bind_str = common::node_bind_addr();
    let zm = ZoneManager::with_node_id(
        "test-host",
        node_id,
        dir.to_str().expect("utf-8"),
        vec![],
        &bind_str,
        None,
        Some(format!("http://{bind_str}")),
        None,
    )
    .expect("ZoneManager");
    (zm, bind_str)
}

async fn drive_apply_topology_to_convergence(zm: &std::sync::Arc<ZoneManager>, root_zone_id: &str) {
    for _ in 0..50 {
        if zm
            .apply_topology_async(root_zone_id)
            .await
            .expect("apply_topology_async")
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("apply_topology did not converge within timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discover_zones_returns_dt_mount_entries_from_root_state_machine() {
    let dir = TempDir::new().expect("dir");
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (zm, bind) = make_node(id, dir.path()).await;

    // Bootstrap root as 1-voter SOLO.
    let root_handle = zm.create_zone("root").expect("create root");
    for _ in 0..100 {
        if root_handle.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(root_handle.is_leader());

    let mut mounts = BTreeMap::new();
    mounts.insert("/shared".to_string(), MountDecl::whole_zone("sharedzone"));
    mounts.insert("/corp/eng".to_string(), MountDecl::whole_zone("corp-eng"));
    zm.bootstrap_static_async(
        vec!["sharedzone".to_string(), "corp-eng".to_string()],
        mounts.clone(),
    )
    .await
    .expect("bootstrap_static_async");
    drive_apply_topology_to_convergence(&zm, "root").await;

    tokio::time::sleep(Duration::from_millis(50)).await;
    let endpoint = format!("http://{bind}");
    let discovered = call_discover_zones_rpc(&endpoint, None, 5)
        .await
        .expect("DiscoverZones RPC");

    let by_path: BTreeMap<String, String> = discovered
        .into_iter()
        .map(|d| (d.mount_path, d.zone_id))
        .collect();
    let declared_zones: BTreeMap<String, String> = mounts
        .iter()
        .map(|(path, decl)| (path.clone(), decl.zone.clone()))
        .collect();
    assert_eq!(
        by_path, declared_zones,
        "DiscoverZones reads DT_MOUNT verbatim"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discover_zones_returns_empty_on_pure_joiner() {
    // Pure joiner: no root zone loaded.  DiscoverZones returns
    // successfully with an empty list — the operator-correct
    // "I have nothing to advertise" answer.
    let dir = TempDir::new().expect("dir");
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (_zm, bind) = make_node(id, dir.path()).await;

    tokio::time::sleep(Duration::from_millis(100)).await;
    let endpoint = format!("http://{bind}");
    let discovered = call_discover_zones_rpc(&endpoint, None, 5)
        .await
        .expect("RPC");
    assert!(
        discovered.is_empty(),
        "pure joiner must not advertise; got {discovered:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discover_zones_reports_a_locked_hosted_root_and_recovers_on_retry() {
    use nexus_raft::transport::TransportError;

    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (reader, bind) = make_node(id, dir.path()).await;

    // Keep a real mount committed and its stores open while the discovery
    // endpoint indexes the same root for on-demand materialization.
    let (holder, _) = make_node(id, dir.path()).await;
    holder.create_zone("root").unwrap();
    let mounts = BTreeMap::from([(
        "/shared".into(),
        MountDecl {
            zone: "sharedzone".into(),
            subtree: "/team".into(),
        },
    )]);
    holder
        .bootstrap_static_async(vec!["sharedzone".to_owned()], mounts)
        .await
        .unwrap();
    drive_apply_topology_to_convergence(&holder, "root").await;
    reader.registry().index_persisted_zones().unwrap();
    assert!(reader.registry().hosts("root"));
    let endpoint = format!("http://{bind}");
    let error = call_discover_zones_rpc(&endpoint, None, 5)
        .await
        .unwrap_err();
    let TransportError::Status(status) = error else {
        panic!("expected a gRPC status, got {error}");
    };
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert!(!status.message().contains(dir.path().to_str().unwrap()));

    holder.shutdown_async().await;
    let zones = call_discover_zones_rpc(&endpoint, None, 5).await.unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].mount_path, "/shared");
    assert_eq!(zones[0].zone_id, "sharedzone");
    assert_eq!(zones[0].target_subtree, "/team");
    reader.shutdown_async().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discover_zones_picks_up_dt_mount_entries_added_at_runtime() {
    // Phase F contract: runtime-added mounts (via `mount()` or a
    // `share --mount-at`) are visible on the very next DiscoverZones
    // call — no cache-invalidation plumbing required.
    let dir = TempDir::new().expect("dir");
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (zm, bind) = make_node(id, dir.path()).await;

    let root_handle = zm.create_zone("root").expect("create root");
    for _ in 0..100 {
        if root_handle.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(root_handle.is_leader());

    // Install a first federation zone + mount via bootstrap_static.
    let mut initial = BTreeMap::new();
    initial.insert("/shared".to_string(), MountDecl::whole_zone("sharedzone"));
    zm.bootstrap_static_async(vec!["sharedzone".to_string()], initial.clone())
        .await
        .expect("bootstrap_static_async");
    drive_apply_topology_to_convergence(&zm, "root").await;

    tokio::time::sleep(Duration::from_millis(50)).await;
    let endpoint = format!("http://{bind}");
    let first_call = call_discover_zones_rpc(&endpoint, None, 5)
        .await
        .expect("RPC call 1");
    let first_map: BTreeMap<String, String> = first_call
        .into_iter()
        .map(|d| (d.mount_path, d.zone_id))
        .collect();
    let initial_zones: BTreeMap<String, String> = initial
        .iter()
        .map(|(path, decl)| (path.clone(), decl.zone.clone()))
        .collect();
    assert_eq!(first_map, initial_zones);

    // Add a SECOND federation zone + mount at runtime (simulates
    // `nexusd-cluster share --mount-at`).  Create the zone, then
    // mount it under root — the same code path `share_subtree_core`
    // triggers.
    let extra_handle = zm.create_zone("corp-eng").expect("create corp-eng");
    for _ in 0..100 {
        if extra_handle.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    zm.mount_async("root", "/corp/eng", "corp-eng", true)
        .await
        .expect("mount_async");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let second_call = call_discover_zones_rpc(&endpoint, None, 5)
        .await
        .expect("RPC call 2");
    let second_map: BTreeMap<String, String> = second_call
        .into_iter()
        .map(|d| (d.mount_path, d.zone_id))
        .collect();
    // DiscoverZones answers with `(mount_path, zone_id)` pairs, so the
    // expectation is zones — a mount's subtree is a separate field.
    let mut expected = initial_zones;
    expected.insert("/corp/eng".to_string(), "corp-eng".to_string());
    assert_eq!(
        second_map, expected,
        "runtime-added DT_MOUNT must be visible without any cache-invalidation call"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_static_mount_counts_the_runtime_alias_retained_across_restart() {
    const TARGET: &str = "library";
    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    {
        let (manager, _) = make_node(id, dir.path()).await;
        for zone in ["root", TARGET] {
            let handle = manager.create_zone(zone).unwrap();
            assert!(handle.wait_for_leader(Duration::from_secs(10)));
        }
        manager
            .mount_async("root", "/runtime", TARGET, true)
            .await
            .unwrap();
        assert_eq!(
            manager.get_links_count_linearizable(TARGET).unwrap(),
            Some(1)
        );
        manager.shutdown_async().await;
    }

    let (manager, bind) = make_node(id, dir.path()).await;
    for zone in ["root", TARGET] {
        assert!(manager
            .get_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    let declaration = BTreeMap::from([("/static".into(), MountDecl::whole_zone(TARGET))]);
    manager
        .bootstrap_static_async(vec![TARGET.into()], declaration)
        .await
        .unwrap();
    drive_apply_topology_to_convergence(&manager, "root").await;

    let endpoint = format!("http://{bind}");
    let visible = || async {
        let mut paths: Vec<_> = call_discover_zones_rpc(&endpoint, None, 5)
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.zone_id == TARGET)
            .map(|entry| entry.mount_path)
            .collect();
        paths.sort();
        paths
    };
    assert_eq!(visible().await, ["/runtime", "/static"]);
    let before = manager.get_links_count_linearizable(TARGET).unwrap();
    assert_eq!(
        manager.unmount("root", "/runtime").unwrap().as_deref(),
        Some(TARGET)
    );
    assert_eq!(visible().await, ["/static"]);
    let after = manager.get_links_count_linearizable(TARGET).unwrap();
    manager.shutdown_async().await;
    assert_eq!(
        (before, after),
        (Some(2), Some(1)),
        "the discovered target had two live aliases before unmount and one afterwards"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shadowed_parent_slot_keeps_the_new_boot_declaration_pending() {
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    {
        let (manager, _) = make_node(id, dir.path()).await;
        for zone in ["root", "library", "teams"] {
            assert!(manager
                .create_zone(zone)
                .unwrap()
                .wait_for_leader(Duration::from_secs(10)));
        }
        // The old boot publisher wrote the nested slot to this physical parent.
        manager
            .mount_subtree_async("root", "/desk", "library", "/public", true)
            .await
            .unwrap();
        manager
            .mount_subtree_async("root", "/desk/team", "teams", "/east", true)
            .await
            .unwrap();
        manager.shutdown_async().await;
    }

    let (manager, _) = make_node(id, dir.path()).await;
    for zone in ["root", "library", "teams"] {
        assert!(manager
            .get_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    let selection = |zone: &str, path: &str| {
        let handle = manager.get_zone(zone).unwrap();
        tokio::task::block_in_place(|| handle.get_metadata(path))
            .unwrap()
            .map(|bytes| {
                let row = FileMetadata::decode(bytes.as_slice()).unwrap();
                (row.target_zone_id, row.target_subtree)
            })
    };
    let target = Some(("teams".to_owned(), "/east".to_owned()));
    assert_eq!(selection("root", "/desk/team"), target);
    assert_eq!(selection("library", "/public/team"), None);
    let declaration =
        BTreeMap::from([("/desk/team".into(), MountDecl::subtree_of("teams", "/east"))]);
    manager
        .bootstrap_static_async(vec![], declaration)
        .await
        .unwrap();
    let converged = manager.apply_topology_async("root").await.unwrap();
    let observed = (
        converged,
        manager.pending_mounts().contains_key("/desk/team"),
        selection("root", "/desk/team"),
        selection("library", "/public/team"),
        manager.get_links_count_linearizable("teams").unwrap(),
    );
    manager.shutdown_async().await;
    assert_eq!(
        observed,
        (false, true, target, None, Some(1)),
        "retain the physical slot and its reference until adoption resolves the two parents"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subtree_declaration_preserves_an_independent_physical_alias_and_its_reference() {
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let original = {
        let (manager, _) = make_node(id, dir.path()).await;
        for zone in ["root", "library", "teams"] {
            assert!(manager
                .create_zone(zone)
                .unwrap()
                .wait_for_leader(Duration::from_secs(10)));
        }
        for (parent, path, selection) in [
            ("root", "/desk", MountDecl::subtree_of("library", "/public")),
            ("library", "/team", MountDecl::subtree_of("teams", "/east")),
        ] {
            manager
                .bootstrap_static_async(vec![], BTreeMap::from([(path.into(), selection)]))
                .await
                .unwrap();
            drive_apply_topology_to_convergence(&manager, parent).await;
        }
        let library = manager.get_zone("library").unwrap();
        let row = tokio::task::block_in_place(|| library.get_metadata("/team"))
            .unwrap()
            .expect("independent alias");
        assert_eq!(
            manager.get_links_count_linearizable("teams").unwrap(),
            Some(1)
        );
        manager.shutdown_async().await;
        row
    };
    let (manager, _) = make_node(id, dir.path()).await;
    for zone in ["root", "library", "teams"] {
        assert!(manager
            .get_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    let declarations = BTreeMap::from([
        ("/desk".into(), MountDecl::subtree_of("library", "/public")),
        ("/desk/team".into(), MountDecl::subtree_of("teams", "/east")),
    ]);
    manager
        .bootstrap_static_async(vec![], declarations)
        .await
        .unwrap();
    let converged = manager.apply_topology_async("root").await.unwrap();
    let library = manager.get_zone("library").unwrap();
    let read = |key| tokio::task::block_in_place(|| library.get_metadata(key)).unwrap();
    assert_eq!(read("/team"), Some(original));
    let published = read("/public/team").map(|bytes| {
        let row = FileMetadata::decode(bytes.as_slice()).unwrap();
        (row.entry_type, row.target_zone_id, row.target_subtree)
    });
    let links = manager.get_links_count_linearizable("teams").unwrap();
    let pending = manager.pending_mounts().contains_key("/desk/team");
    manager.shutdown_async().await;
    assert_eq!(pending, !converged);
    assert_eq!(
        published,
        converged.then(|| (
            i32::from(kernel::meta_store::DT_MOUNT),
            "teams".to_owned(),
            "/east".to_owned()
        ))
    );
    assert_eq!(
        links,
        Some(if converged { 2 } else { 1 }),
        "each surviving physical alias needs its own target reference"
    );
}
