//! Kernel mount withdrawal with a separate parent voter, ingress learner and target.
use super::*;
use kernel::kernel::{Kernel, OperationContext, UnlinkRequest};
use nexus_raft::{
    distributed_coordinator::RaftDistributedCoordinator,
    raft::{
        mount_parent::{Intent, Selection, Status},
        mount_references::{Decision, Operation},
    },
    zone_meta_store::ZoneMetaStore,
    ZoneHandle,
};
use prost::Message;

const ALIAS: &str = "/shared-library";

#[test]
fn kernel_unlink_through_a_parent_learner_releases_only_the_original_alias() {
    kernel_unlink_from_learner(false);
}

#[test]
fn kernel_unlink_when_only_the_parent_learner_hosts_the_target() {
    kernel_unlink_from_learner(true);
}

fn kernel_unlink_from_learner(split: bool) {
    let directory = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [voter, learner] = [41, 42].map(|id| Member::new(directory.path(), id, &ca, &key));
    let owner = voter.open_manager();
    let ingress = learner.open_manager();
    let root = owner.create_zone("root").unwrap();
    let target_host = if split { &ingress } else { &owner };
    let archive = target_host.create_zone(ZONE).unwrap();
    assert!(root.wait_for_leader(TIMEOUT));
    assert!(archive.wait_for_leader(TIMEOUT));
    let rt = owner.runtime_handle();
    let receipt = rt
        .block_on(
            archive
                .consensus_node()
                .commit_mount_reference(Operation::Found { target: [31; 16] }),
        )
        .unwrap();
    assert_eq!(receipt.decision, Decision::Accepted);
    for path in [ALIAS, "/survivor"] {
        if split {
            // Seed the physical grant through the two elected groups. The parent
            // voter never opens a local target store in this arrangement.
            let parent = rt.block_on(root.ensure_mount_parent()).unwrap();
            let accepted = rt
                .block_on(root.accept_parent_mount(
                    parent.id,
                    format!("seed-{}", &path[1..]),
                    Intent::Mount {
                        path: path.into(),
                        selection: target_selection(),
                    },
                ))
                .unwrap();
            assert_eq!(accepted.status, Status::Pending);
            assert_eq!(
                rt.block_on(root.settle_next_mount([31; 16], &archive))
                    .unwrap()
                    .unwrap()
                    .status,
                Status::Mounted
            );
        } else {
            owner.mount("root", path, ZONE, true).unwrap();
        }
    }
    if split {
        assert!(owner.get_zone(ZONE).is_none());
    }
    for zone in ["root"].into_iter().chain((!split).then_some(ZONE)) {
        ingress.join_zone(zone, true).unwrap();
        rt.block_on(learner.join(&voter.endpoint(), zone, true, TIMEOUT));
    }
    let parent = ingress.get_zone("root").unwrap();
    let expected = root.get_metadata(ALIAS).unwrap().unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while parent.get_metadata(ALIAS).unwrap().as_deref() != Some(expected.as_slice()) {
        assert!(
            std::time::Instant::now() < deadline,
            "the learner must apply the original alias before unlink"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let node = parent.consensus_node();
    assert_eq!(node.leader_id(), Some(voter.id));
    assert!(rt
        .block_on(node.membership())
        .unwrap()
        .learners
        .contains(&learner.id));
    drop(node);
    let survivor = root.get_metadata("/survivor").unwrap().unwrap();
    let kernel = learner_kernel(&ingress, &learner, &parent);
    assert_eq!(
        kernel.try_stat(ALIAS, "root").unwrap().unwrap().entry_type,
        kernel::meta_store::DT_MOUNT
    );
    assert_eq!(
        target_host.get_links_count_linearizable(ZONE).unwrap(),
        Some(2)
    );
    let result = kernel
        .sys_unlink(
            &[UnlinkRequest {
                path: ALIAS.to_owned(),
                recursive: false,
            }],
            &OperationContext::new("librarian", "root", true, None, true),
        )
        .pop()
        .unwrap();
    let count = target_host.get_links_count_linearizable(ZONE).unwrap();
    let retained = root.get_metadata(ALIAS).unwrap().as_deref() == Some(expected.as_slice());
    let visible = kernel
        .try_stat(ALIAS, "root")
        .unwrap()
        .map(|s| s.entry_type);
    assert_eq!(root.get_metadata("/survivor").unwrap(), Some(survivor));
    let unlink = result.unwrap_or_else(|error| {
        panic!("learner unlink: {error}; original retained={retained}, links={count:?}")
    });
    assert!(unlink.hit);
    assert_eq!(unlink.entry_type, kernel::meta_store::DT_MOUNT);
    assert!(!retained);
    assert_eq!(visible, Some(kernel::meta_store::DT_DIR));
    assert_eq!(
        parent.get_metadata(ALIAS).unwrap(),
        root.get_metadata(ALIAS).unwrap()
    );
    assert_eq!(count, Some(1));
    let kernel_lifetime = Arc::downgrade(&kernel);
    drop((kernel, parent, archive));
    assert!(
        kernel_lifetime.upgrade().is_none(),
        "idle RPC service must release the retired kernel"
    );
    ingress.shutdown();
    drop(ingress);
    if split {
        // The only target member is down. One release can be accepted by the
        // parent, but its target cannot have committed a receipt yet.
        assert!(owner.unmount("root", "/survivor").is_err());
        let row = root.get_metadata("/survivor").unwrap().unwrap();
        assert_eq!(
            FileMetadata::decode(row.as_slice()).unwrap().entry_type,
            i32::from(kernel::meta_store::DT_DIR)
        );
    }
    owner.shutdown();
    if split {
        drop((root, owner));
        verify_cold_release(&voter, &learner);
    }
}

fn target_selection() -> Selection {
    Selection {
        target: [31; 16],
        zone: ZONE.into(),
        subtree: "/".into(),
        publication: None,
    }
}

fn learner_kernel(
    ingress: &Arc<ZoneManager>,
    learner: &Member,
    parent: &ZoneHandle,
) -> Arc<Kernel> {
    let kernel = Arc::new(Kernel::new());
    let runtime = ingress.runtime_handle();
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", None, false);
    router.install_metastore(
        &Kernel::canonical_mount_key("/", "root"),
        Arc::new(ZoneMetaStore::new(
            parent.consensus_node(),
            runtime.clone(),
            "/".into(),
        )),
    );
    let peers = Arc::new(transport::federation::FederationClient::new(
        runtime.clone(),
        Some(learner.tls.clone()),
    ));
    Arc::new(RaftDistributedCoordinator::new()).install_with_kernel(
        ingress.clone(),
        runtime,
        &learner.endpoint(),
        &kernel,
        peers,
    );
    kernel
}

fn verify_cold_release(voter: &Member, learner: &Member) {
    let restored_parent = voter.open_manager();
    let root = restored_parent.get_zone("root").unwrap();
    assert!(root.wait_for_leader(TIMEOUT));
    assert!(!restored_parent.hosts_zone(ZONE));
    let restored_target = learner.open_manager();
    let target = restored_target.get_zone(ZONE).unwrap();
    assert!(target.wait_for_leader(TIMEOUT));
    let deadline = std::time::Instant::now() + TIMEOUT;
    while restored_target.get_links_count_linearizable(ZONE).unwrap() != Some(0) {
        assert!(
            std::time::Instant::now() < deadline,
            "cold split parent must recover without another unlink"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // The target may report zero just before the parent applies the receipt.
    // Its released directory can then be reserved and published once again.
    let original = restored_parent
        .runtime_handle()
        .block_on(root.ensure_mount_parent())
        .unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let accepted = restored_parent
            .runtime_handle()
            .block_on(root.accept_parent_mount(
                original.id,
                format!("rebind-after-recovery-{attempt}"),
                Intent::Mount {
                    path: "/survivor".into(),
                    selection: target_selection(),
                },
            ))
            .unwrap();
        if accepted.status == Status::Pending {
            break;
        }
        assert_eq!(accepted.status, Status::Occupied);
        assert!(
            std::time::Instant::now() < deadline,
            "original parent never settled"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        restored_parent
            .runtime_handle()
            .block_on(root.settle_next_mount([31; 16], &target))
            .unwrap()
            .unwrap()
            .status,
        Status::Mounted
    );
    restored_parent.shutdown();
    restored_target.shutdown();
}
