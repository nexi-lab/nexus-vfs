//! A store leaves the format the previous release reads only when its node
//! allows it, and a zone only when every member's node does.

#![cfg(all(feature = "grpc", has_protos))]

#[path = "common/zone_cluster.rs"]
mod cluster;
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use cluster::{
    await_leader, consensus, eventually, found, join_as_learner, stop, Node, Witness, BUDGET, ZONE,
};
use nexus_raft::transport::proto::StorageReader;
use nexus_raft::transport::{ClientConfig, RaftApiClient};
use nexus_raft::{Consistency, ZoneManager};

/// The readers `node`'s own store of `zone` requires, as its daemon reports
/// them. A store the previous release can read requires none.
async fn readers_of(node: &Node, zone: &str) -> Vec<i32> {
    RaftApiClient::connect(&node.endpoint(), ClientConfig::default())
        .await
        .expect("connect")
        .with_zone_id(zone.into())
        .get_cluster_info()
        .await
        .expect("GetClusterInfo")
        .storage_readers
        .expect("this build reports its durable readers")
        .prepared
}

async fn durable_readers(node: &Node) -> Vec<i32> {
    readers_of(node, ZONE).await
}

/// A zone shared by a founder that may upgrade its stores and a learner that
/// has to keep the format the previous release reads. The zone has a volume
/// identity, as a zone declared at boot has.
async fn mixed_zone(founder: &Node, member: &Node) -> [Arc<ZoneManager>; 2] {
    let leader = founder.start(vec![]).await;
    leader.found_federation_zone(ZONE).expect("found zone");
    await_leader(&leader, founder.id).await;
    let peer = member.start_released(vec![founder.endpoint()]).await;
    join_as_learner(&peer, member, founder, &member.bind).await;
    eventually("the learner to see the leader", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;
    [leader, peer]
}

/// Mount `target` at `path` in `parent`, as a boot declaration or a share does.
async fn mount(
    manager: &Arc<ZoneManager>,
    parent: &'static str,
    path: &'static str,
    target: &'static str,
) -> nexus_raft::raft::Result<()> {
    let manager = manager.clone();
    tokio::task::spawn_blocking(move || manager.mount(parent, path, target, true))
        .await
        .unwrap()
}

/// How many mounts `zone` counts on itself.
async fn links(manager: &Arc<ZoneManager>, zone: &'static str) -> Option<i64> {
    let manager = manager.clone();
    tokio::task::spawn_blocking(move || manager.get_links_count_linearizable(zone))
        .await
        .unwrap()
        .unwrap()
}

/// The zone the mount row at `path` in `parent` names, if a row is there.
async fn mounted_at(
    manager: &Arc<ZoneManager>,
    parent: &str,
    path: &'static str,
) -> Option<String> {
    use nexus_raft::transport::proto::nexus::core::FileMetadata;
    use prost::Message;
    let zone = manager.get_zone(parent).unwrap();
    let row = tokio::task::spawn_blocking(move || zone.get_metadata(path))
        .await
        .unwrap()
        .unwrap()?;
    let row = FileMetadata::decode(row.as_slice()).unwrap();
    assert_eq!(row.entry_type, 2, "a mount row: {row:?}");
    Some(row.target_zone_id)
}

/// Create `path` through `manager`, as a caller that requires it to be absent.
async fn create(manager: &Arc<ZoneManager>, path: impl Into<String>) -> (bool, u32) {
    let zone = manager.get_zone(ZONE).unwrap();
    let path = path.into();
    tokio::task::spawn_blocking(move || {
        zone.cas_set_metadata(&path, br#"{"version":1}"#.to_vec(), 0, Consistency::Sc)
            .unwrap_or_else(|error| panic!("create {path}: {error}"))
    })
    .await
    .unwrap()
}

/// Create fresh rows through the leader until its zone has taken up the
/// create-only command. The leader asks its members before each create, and
/// one that has just restarted may not answer the first.
async fn creates_until_upgraded(leader: &Arc<ZoneManager>, founder: &Node, stem: &str) {
    let presence = StorageReader::MetadataPresence as i32;
    let deadline = Instant::now() + BUDGET;
    for attempt in 0.. {
        assert_eq!(create(leader, format!("{stem}-{attempt}")).await, (true, 1));
        if durable_readers(founder).await.contains(&presence) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the zone never took up the create-only command"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_keeps_the_released_format_until_every_member_allows_the_upgrade() {
    let founder = Node::new();
    let member = Node::new();
    let leader = found(&founder, vec![]).await;
    let peer = member.start_released(vec![founder.endpoint()]).await;
    join_as_learner(&peer, &member, &founder, &member.bind).await;
    eventually("the learner to see the leader", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;

    // The leader may upgrade and the member may not. A create is carried out
    // the way the previous release does it, and no store changes format.
    assert_eq!(create(&leader, "/first").await, (true, 1));
    assert!(!create(&leader, "/first").await.0);
    for node in [&founder, &member] {
        assert_eq!(durable_readers(node).await, Vec::<i32>::new());
    }

    // The member's operator allows the upgrade. The group takes up the
    // create-only command, and every store requires its reader from then on.
    stop(peer).await;
    let peer = member.start(vec![founder.endpoint()]).await;
    assert!(peer.get_zone(ZONE).is_some());
    eventually("the learner to see the leader again", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;
    creates_until_upgraded(&leader, &founder, "/second").await;
    let presence = StorageReader::MetadataPresence as i32;
    eventually("the member's store to require the reader", || async {
        durable_readers(&member).await.contains(&presence)
    })
    .await;
    stop(peer).await;
    stop(leader).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_delivery_requires_every_member_and_replays_after_learner_restart() {
    use nexus_raft::prelude::{Command, CommandResult};
    let founder = Node::new();
    let member = Node::new();
    let [leader, peer] = mixed_zone(&founder, &member).await;
    let prefix = kernel::core::stream::wal::wal_stream_prefix("/log");
    let request = Command::AppendStreamOnce {
        stream_prefix: prefix.clone(),
        request: [9; 32],
        data: b"once".to_vec(),
    };
    let refused = consensus(&leader)
        .propose(request.clone())
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("StreamDelivery"), "{refused}");
    assert_eq!(
        consensus(&leader)
            .read_linearizable(|sm| sm.stream_tail(&prefix))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    for node in [&founder, &member] {
        assert!(durable_readers(node).await.is_empty());
    }
    stop(peer).await;
    let peer = member.start(vec![founder.endpoint()]).await;
    eventually("upgradable learner to rejoin", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;
    // Register both watches before proposing. The learner's linearizable
    // read is an apply barrier, so neither assertion relies on a timer.
    // A root-zone stream shares a name with the real sharedzone stream.
    let kernel = Arc::new(kernel::kernel::Kernel::new());
    kernel.vfs_router_arc().add_mount("/", "root", None, false);
    kernel.create_stream("/log", 65_536).unwrap();
    nexus_raft::stream_wakeup::install_stream_wakeup_observer(
        &consensus(&peer),
        Arc::downgrade(&kernel),
        ZONE,
    );
    let propose_and_observe = || {
        let mut result = None;
        let observed = tokio::task::block_in_place(|| {
            kernel.watch_with_recheck("/*", 0, || {
                let root = kernel.watch_with_recheck("/log", 0, || {
                    tokio::runtime::Handle::current().block_on(async {
                        result = Some(consensus(&leader).propose(request.clone()).await.unwrap());
                        assert_eq!(
                            consensus(&peer)
                                .read_linearizable(|sm| sm.stream_tail(&prefix))
                                .await
                                .unwrap()
                                .unwrap(),
                            1
                        );
                    });
                    None::<()>
                });
                assert!(matches!(root, std::ops::ControlFlow::Continue(None)));
                None::<()>
            })
        });
        (result.unwrap(), observed.continue_value().unwrap())
    };
    let (result, event) = propose_and_observe();
    assert!(matches!(result, CommandResult::Value(value) if value == 0u64.to_be_bytes()));
    let event = event.expect("fresh append wakes a replica watch");
    assert_eq!(event.path(), "/log");
    assert_eq!(event.zone_id(), Some(ZONE));
    let (replay, event) = propose_and_observe();
    assert!(matches!(replay, CommandResult::StreamReplay(0)));
    assert!(event.is_none(), "a duplicate must not wake a replica watch");
    // This pair uses plaintext. Forwarding a storage command without a
    // verified member identity must fail, even if the peer really joined.
    let consumer = [0x91; 32];
    let resource = "/agents/receiver";
    let lease = Command::AcquireExclusiveLease {
        path: resource.into(),
        lock_id: "holder".into(),
        ttl_secs: 300,
        holder_info: kernel::kernel::stream_delivery::StreamLease::tag(&consumer),
        now_secs: 0,
    };
    let denied = consensus(&peer).propose(lease.clone()).await.unwrap_err();
    assert!(
        denied
            .to_string()
            .contains("durable stream delivery must be forwarded by a zone member"),
        "{denied}"
    );
    let renew = Command::RenewExclusiveLease {
        path: resource.into(),
        lock_id: "holder".into(),
        ttl_secs: 300,
        holder_info: kernel::kernel::stream_delivery::StreamLease::tag(&consumer),
        now_secs: 0,
    };
    let denied = consensus(&peer).propose(renew).await.unwrap_err();
    assert!(
        denied
            .to_string()
            .contains("durable stream delivery must be forwarded by a zone member"),
        "{denied}"
    );
    // A fresh grant proves the failed request did not take a seat.
    let Command::AcquireExclusiveLease {
        path,
        ttl_secs,
        holder_info,
        now_secs,
        ..
    } = lease
    else {
        unreachable!()
    };
    let authorized = Command::AcquireExclusiveLease {
        path,
        lock_id: "live".into(),
        ttl_secs,
        holder_info,
        now_secs,
    };
    assert!(
        matches!(consensus(&leader).propose(authorized).await.unwrap(), CommandResult::LockResult(r) if r.acquired)
    );
    let commit = Command::CommitStreamFrame {
        stream_prefix: prefix.clone(),
        consumer,
        lock_key: resource.into(),
        lock_id: "live".into(),
        expected: 0,
        now_secs: u64::MAX,
    };
    assert!(matches!(
        consensus(&leader).propose(commit.clone()).await.unwrap(),
        CommandResult::Success
    ));
    let codec = StorageReader::StreamDelivery as i32;
    eventually("the learner to record the codec", || async {
        durable_readers(&member).await.contains(&codec)
    })
    .await;
    assert!(durable_readers(&founder).await.contains(&codec));
    assert_eq!(
        consensus(&peer)
            .read_linearizable(|sm| sm.stream_tail(&prefix))
            .await
            .unwrap()
            .unwrap(),
        1
    );
    stop(peer).await;
    let peer = member.start(vec![founder.endpoint()]).await;
    eventually("the learner to recover the selected reader", || async {
        consensus(&peer).leader_id() == Some(founder.id)
    })
    .await;
    assert!(matches!(
        consensus(&leader).propose(request).await.unwrap(),
        CommandResult::StreamReplay(0)
    ));
    let stored = consensus(&peer)
        .read_linearizable(|sm| {
            (
                sm.stream_tail(&prefix).unwrap(),
                sm.get_stream_entry(&format!("{prefix}0")).unwrap(),
            )
        })
        .await
        .unwrap();
    assert_eq!(stored, (1, Some(b"once".to_vec())));
    // Observe before retry so the retry cannot repair missing progress.
    let position = consensus(&peer)
        .read_linearizable(|sm| {
            sm.stream_cursor(
                &prefix,
                &consumer,
                resource,
                "live",
                kernel::lock_manager::lock_now_secs(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(position, 1);
    assert!(matches!(
        consensus(&leader).propose(commit).await.unwrap(),
        CommandResult::Success
    ));
    stop(peer).await;
    stop(leader).await;
}

/// A witness is a member like any other: while it may not upgrade, the zone
/// keeps the released format, and its own store stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_keeps_the_released_format_while_its_witness_may_not_upgrade() {
    let founder = Node::new();
    let witness = Witness::new();
    let leader = found(&founder, vec![]).await;
    let running = witness.boot_released(&[&founder], &[ZONE]).await;
    eventually("the witness to follow the leader", || async {
        running.follows(founder.id)
    })
    .await;

    assert_eq!(create(&leader, "/first").await, (true, 1));
    assert_eq!(durable_readers(&founder).await, Vec::<i32>::new());
    assert!(!running.zone(ZONE).unwrap().storage_upgradable());

    running.stop().await;
    let running = witness.boot(&[&founder], &[ZONE]).await;
    eventually("the witness to follow the leader again", || async {
        running.follows(founder.id)
    })
    .await;
    creates_until_upgraded(&leader, &founder, "/second").await;
    running.stop().await;
    stop(leader).await;
}

/// A node that may upgrade asks for an owned mount, as this release always
/// has. The mount's parent cannot own a namespace while one of its members
/// may not upgrade, so the request is refused: nothing is published and no
/// store changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mount_through_an_allowed_node_waits_for_a_member_that_may_not_upgrade() {
    let founder = Node::new();
    let member = Node::new();
    let [leader, peer] = mixed_zone(&founder, &member).await;
    leader
        .found_federation_zone("library")
        .expect("found target");

    for _ in 0..2 {
        let refused = mount(&leader, ZONE, "/shelf", "library")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains(&format!("member {} keeps its store", member.id)),
            "{refused}"
        );
        assert_eq!(mounted_at(&leader, ZONE, "/shelf").await, None);
    }
    assert_eq!(links(&leader, "library").await, Some(0));
    for node in [&founder, &member] {
        assert_eq!(readers_of(node, ZONE).await, Vec::<i32>::new());
    }
    assert_eq!(readers_of(&founder, "library").await, Vec::<i32>::new());
    stop(peer).await;
    stop(leader).await;
}

/// Selecting a reader changes every member's disk. The members are all asked
/// first, so a refusal leaves each store as it was, and names the member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_reader_is_selected_while_a_member_may_not_upgrade() {
    let founder = Node::new();
    let member = Node::new();
    let [leader, peer] = mixed_zone(&founder, &member).await;

    let refused = consensus(&leader)
        .prepare_mount_reference_members()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains(&format!("member {} keeps its store", member.id)),
        "{refused}"
    );
    for node in [&founder, &member] {
        assert_eq!(readers_of(node, ZONE).await, Vec::<i32>::new());
    }
    stop(peer).await;
    stop(leader).await;
}

/// A parent that owns its namespace mounts only enrolled targets. A target
/// whose member may not upgrade cannot enroll, so the mount is not published,
/// the target's stores stay as they were, and the refusal names the member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owned_namespace_refuses_a_target_whose_member_may_not_upgrade() {
    let founder = Node::new();
    let member = Node::new();
    let [leader, peer] = mixed_zone(&founder, &member).await;
    // Both of these groups live on the founder alone, which may upgrade.
    let catalog = leader.create_zone("catalog").expect("create parent");
    assert!(catalog.wait_for_leader(Duration::from_secs(10)));
    leader
        .found_federation_zone("library")
        .expect("found target");
    mount(&leader, "catalog", "/books", "library")
        .await
        .unwrap();
    assert!(
        readers_of(&founder, "catalog")
            .await
            .contains(&(StorageReader::ManagedMountParentV1 as i32)),
        "the parent owns its namespace"
    );

    for _ in 0..2 {
        let refused = mount(&leader, "catalog", "/shared", ZONE)
            .await
            .unwrap_err();
        assert!(
            refused.to_string().contains("--allow-storage-upgrade"),
            "{refused}"
        );
        assert_eq!(mounted_at(&leader, "catalog", "/shared").await, None);
    }
    assert_eq!(links(&leader, ZONE).await, Some(0));
    for node in [&founder, &member] {
        assert_eq!(readers_of(node, ZONE).await, Vec::<i32>::new());
    }
    stop(peer).await;
    stop(leader).await;
}

/// Open the fixed root in `home`, run `work` on it, and release the home.
fn with_fixed_root<T>(
    home: &std::path::Path,
    allowed: bool,
    work: impl FnOnce(&ZoneManager, &nexus_raft::ZoneHandle) -> T,
) -> T {
    let manager = ZoneManager::isolated(home.to_str().unwrap()).unwrap();
    if allowed {
        manager.allow_storage_upgrade();
    }
    let root = manager.create_zone("root").unwrap();
    assert!(root.wait_for_leader(Duration::from_secs(10)));
    let outcome = work(&manager, &root);
    drop(root);
    manager.shutdown();
    outcome
}

/// A fixed root has no group to select a reader for. It raises its own floor
/// before the first namespace command, so the previous release refuses the
/// store instead of meeting an entry it cannot decode.
#[test]
fn a_fixed_root_owns_a_namespace_only_when_allowed_and_fences_its_store_first() {
    let home = tempfile::tempdir().unwrap();
    let own = |manager: &ZoneManager, root: &nexus_raft::ZoneHandle| {
        manager
            .runtime_handle()
            .block_on(root.ensure_mount_parent())
    };
    let left_released_format =
        |_: &ZoneManager, root: &nexus_raft::ZoneHandle| root.consensus_node().storage_upgradable();

    let refused = with_fixed_root(home.path(), false, own).unwrap_err();
    assert!(
        refused.to_string().contains("storage upgrade not allowed"),
        "{refused}"
    );
    // The refusal left the store as the previous release reads it.
    assert!(!with_fixed_root(home.path(), false, left_released_format));

    let owned = with_fixed_root(home.path(), true, own).unwrap();
    // The store itself now says so, and needs no permission from here on.
    assert!(with_fixed_root(home.path(), false, left_released_format));
    let again = with_fixed_root(home.path(), false, own).unwrap();
    assert_eq!(again.id, owned.id);
}
