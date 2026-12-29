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

fn mounted_at(zone: &nexus_raft::ZoneHandle, path: &str) -> Option<(String, String)> {
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;

    tokio::task::block_in_place(|| zone.get_metadata(path))
        .unwrap()
        .map(|bytes| {
            let row = FileMetadata::decode(bytes.as_slice()).unwrap();
            (row.target_zone_id, row.target_subtree)
        })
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nested_boot_mount_uses_the_published_ancestor_after_restart_and_retry() {
    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    {
        let (manager, _) = make_node(id, dir.path()).await;
        for zone in ["root", "library"] {
            assert!(manager
                .create_zone(zone)
                .unwrap()
                .wait_for_leader(Duration::from_secs(10)));
        }
        manager
            .mount_subtree_async("root", "/desk", "library", "/public", true)
            .await
            .unwrap();
        manager.shutdown_async().await;
    }
    let (manager, _) = make_node(id, dir.path()).await;
    let root = manager.get_zone("root").unwrap();
    let library = manager.get_zone("library").unwrap();
    for handle in [&root, &library] {
        assert!(handle.wait_for_leader(Duration::from_secs(10)));
    }
    let declarations = BTreeMap::from([
        ("/desk/team".into(), MountDecl::subtree_of("teams", "/east")),
        ("/desk/team/docs".into(), MountDecl::whole_zone("docs")),
    ]);
    manager
        .bootstrap_static_async(vec!["teams".into()], declarations)
        .await
        .unwrap();
    let teams = manager.get_zone("teams").unwrap();
    assert!(teams.wait_for_leader(Duration::from_secs(10)));
    assert!(!manager.apply_topology_async("root").await.unwrap());
    assert_eq!(
        manager.pending_mounts().keys().collect::<Vec<_>>(),
        ["/desk/team/docs"]
    );
    assert!(manager
        .create_zone("docs")
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    drive_apply_topology_to_convergence(&manager, "root").await;

    assert_eq!(
        mounted_at(&library, "/public/team"),
        Some(("teams".into(), "/east".into()))
    );
    assert_eq!(
        mounted_at(&teams, "/east/docs"),
        Some(("docs".into(), "/".into()))
    );
    assert_eq!(mounted_at(&root, "/desk/team"), None);
    assert_eq!(mounted_at(&root, "/desk/team/docs"), None);
    assert_eq!(mounted_at(&teams, "/docs"), None);
    manager.shutdown_async().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unavailable_outer_mount_keeps_its_reachable_grandchild_pending() {
    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (manager, _) = make_node(id, dir.path()).await;
    for zone in ["root", "middle", "leaf"] {
        assert!(manager
            .create_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    let mounts = BTreeMap::from([
        ("/outer".into(), MountDecl::whole_zone("outer")),
        ("/outer/team".into(), MountDecl::whole_zone("middle")),
        ("/outer/team/docs".into(), MountDecl::whole_zone("leaf")),
        ("/outermost".into(), MountDecl::whole_zone("leaf")),
    ]);
    manager
        .bootstrap_static_async(Vec::new(), mounts)
        .await
        .unwrap();
    assert!(!manager.apply_topology_async("root").await.unwrap());
    let pending = manager.pending_mounts();
    assert_eq!(
        pending.keys().collect::<Vec<_>>(),
        ["/outer", "/outer/team", "/outer/team/docs"]
    );
    let middle = manager.get_zone("middle").unwrap();
    let docs = || tokio::task::block_in_place(|| middle.get_metadata("/docs")).unwrap();
    assert!(docs().is_none());
    assert!(manager
        .create_zone("outer")
        .unwrap()
        .wait_for_leader(Duration::from_secs(10)));
    drive_apply_topology_to_convergence(&manager, "root").await;
    assert!(docs().is_some());
    manager.shutdown_async().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discover_zones_returns_dt_mount_entries_from_root_state_machine() {
    let dir = TempDir::new().expect("dir");
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (zm, bind) = make_node(id, dir.path()).await;

    // Bootstrap root as 1-voter SOLO.
    let root_handle = zm.create_zone("root").expect("create root");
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

/// A home zone is followed by every member from the control zone's
/// membership, so its mount is recorded in the root and offered to no joiner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_home_zone_is_mounted_and_not_published() {
    let dir = TempDir::new().expect("dir");
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (zm, bind) = make_node(id, dir.path()).await;
    assert!(zm.create_zone("root").expect("create root").is_leader());

    let declared = BTreeMap::from([("/shared".to_string(), MountDecl::whole_zone("sharedzone"))]);
    zm.bootstrap_static_async(vec!["sharedzone".to_string()], declared)
        .await
        .expect("bootstrap_static_async");
    drive_apply_topology_to_convergence(&zm, "root").await;

    let home = contracts::home_zone_id(id);
    let path = contracts::home_path(id);
    let founded = zm
        .found_federation_zone(&home)
        .expect("found the home zone");
    assert!(founded.wait_for_leader(Duration::from_secs(10)));
    zm.install_joined_mount(
        "root",
        &path,
        &MountDecl::whole_zone(&home),
        Some(Duration::from_secs(10)),
    )
    .await
    .expect("mount the home zone");

    let registry = zm.registry();
    assert_eq!(
        registry.root_mount_at(&path).await.expect("read the root"),
        Some(MountDecl::whole_zone(&home))
    );
    assert_eq!(
        registry
            .root_mount_at("/shared")
            .await
            .expect("read the root"),
        Some(MountDecl::whole_zone("sharedzone"))
    );
    // The directory above the mount holds no row, and a path nothing was
    // written at holds none either.
    for unmounted in [contracts::HOME_BASE, "/absent"] {
        assert_eq!(
            registry
                .root_mount_at(unmounted)
                .await
                .expect("read the root"),
            None,
            "{unmounted}"
        );
    }

    let offered: Vec<(String, String)> =
        call_discover_zones_rpc(&format!("http://{bind}"), None, 5)
            .await
            .expect("RPC")
            .into_iter()
            .map(|zone| (zone.mount_path, zone.zone_id))
            .collect();
    assert_eq!(offered, [("/shared".to_string(), "sharedzone".to_string())]);
    zm.shutdown_async().await;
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
    assert!(extra_handle.is_leader());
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
async fn a_shadowed_parent_slot_keeps_the_new_boot_declaration_pending() {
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
    let root = manager.get_zone("root").unwrap();
    let library = manager.get_zone("library").unwrap();
    let target = Some(("teams".to_owned(), "/east".to_owned()));
    assert_eq!(mounted_at(&root, "/desk/team"), target);
    assert_eq!(mounted_at(&library, "/public/team"), None);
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
        mounted_at(&root, "/desk/team"),
        mounted_at(&library, "/public/team"),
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
async fn a_covered_ancestor_holds_only_declarations_with_conflicting_physical_slots() {
    let dir = TempDir::new().unwrap();
    let id = mint_random_id();
    write_node_id(dir.path(), id);
    let (manager, _) = make_node(id, dir.path()).await;
    for zone in ["root", "library", "teams", "docs"] {
        assert!(manager
            .create_zone(zone)
            .unwrap()
            .wait_for_leader(Duration::from_secs(10)));
    }
    for (parent, key, target, subtree) in [
        ("root", "/desk", "library", "/public"),
        ("library", "/public/team", "teams", "/east"),
        ("library", "/public/team/hidden", "docs", "/"),
        ("library", "/public/back", "root", "/desk/back"),
        ("root", "/desk/back/preserved", "docs", "/archive"),
    ] {
        manager
            .mount_subtree_async(parent, key, target, subtree, true)
            .await
            .unwrap();
    }
    let declarations = BTreeMap::from([
        (
            "/desk/team/hidden/report".into(),
            MountDecl::whole_zone("docs"),
        ),
        (
            "/desk/team/hidden-sibling".into(),
            MountDecl::whole_zone("docs"),
        ),
        (
            "/desk/back/preserved".into(),
            MountDecl::subtree_of("docs", "/archive"),
        ),
    ]);
    manager
        .bootstrap_static_async(vec![], declarations)
        .await
        .unwrap();
    let converged = manager.apply_topology_async("root").await.unwrap();
    let team = manager.get_zone("teams").unwrap();
    assert_eq!(
        manager.pending_mounts().keys().collect::<Vec<_>>(),
        ["/desk/team/hidden/report"]
    );
    assert!(!converged);
    assert_eq!(mounted_at(&team, "/east/hidden/report"), None);
    assert_eq!(
        mounted_at(&team, "/east/hidden-sibling"),
        Some(("docs".into(), "/".into()))
    );
    assert_eq!(
        mounted_at(&manager.get_zone("root").unwrap(), "/desk/back/preserved"),
        Some(("docs".into(), "/archive".into()))
    );
    manager.shutdown_async().await;
}
