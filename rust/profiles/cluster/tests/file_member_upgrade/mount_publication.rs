//! A parent keeps serving its own namespace when a separate target loses quorum.
use super::*;
use nexus_raft::raft::mount_references::{Decision, Operation};

const PARENT: &str = "mount-parent";
const ALIAS: &str = "/shared-library";
const OPERATION_ID: &str = "publish-shared-library";

fn published(row: &Option<FileMetadata>) -> bool {
    row.as_ref()
        .is_some_and(|row| row.entry_type == i32::from(kernel::meta_store::DT_MOUNT))
}

async fn read_alias(client: &mut RaftApiClient) -> Option<FileMetadata> {
    read_parent_alias(client, PARENT).await
}

async fn read_parent_alias(client: &mut RaftApiClient, parent: &str) -> Option<FileMetadata> {
    tokio::time::timeout(TIMEOUT, async {
        while !client.get_cluster_info().await.unwrap().is_leader {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("independent parent elects its sole voter");
    let reply = client.get_metadata(ALIAS, parent, true).await.unwrap();
    assert!(reply.success, "{reply:?}");
    match reply.result.unwrap().result.unwrap() {
        raft_query_response::Result::GetMetadataResult(result) => result.metadata,
        other => panic!("unexpected parent lookup {other:?}"),
    }
}

#[test]
fn public_mount_requires_its_target_grant_before_the_parent_exposes_the_alias() {
    exercise_publication(common::bin(), true);
}

#[test]
fn public_mount_on_an_ordinary_target_requires_confirmation_before_publication() {
    let binary = std::env::var("NEXUS_MOUNT_TEST_BINARY");
    exercise_publication(binary.as_deref().unwrap_or(common::bin()), false);
}

fn exercise_publication(binary: &str, managed_target: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, peer] = [41, 42].map(|id| Member::new(dir.path(), id, &ca, &key));
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(founder.tls.clone())),
        ..Default::default()
    };
    if managed_target {
        let manager = founder.open_manager();
        let target = manager.create_zone(ZONE).unwrap();
        assert!(target.wait_for_leader(TIMEOUT));
        let node = target.consensus_node();
        let found = target
            .runtime_handle()
            .block_on(node.commit_mount_reference(Operation::Found { target: [31; 16] }))
            .unwrap();
        assert_eq!(found.decision, Decision::Accepted);
        drop((target, node));
        manager.shutdown();

        let joining = peer.open_manager();
        joining.join_zone(ZONE, true).unwrap();
        joining.shutdown();
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, mut operator) =
            super::managed_mount_target::reopen_public_api(&founder, binary).await;
        if !managed_target {
            operator.zone_create(ZONE, "create-mount-target", "").await.unwrap();
        }
        operator
            .zone_create(PARENT, "create-mount-parent", "")
            .await
            .unwrap();
        let peer_daemon = if managed_target {
            peer.start(binary, BOOT_ZONE, TIMEOUT).await
        } else {
            peer.discover(binary, &founder, TIMEOUT).await
        };
        let mut target = client(&founder.endpoint(), &config).await;
        write_marker(&mut target, "before-join").await;
        if managed_target {
            peer.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
        } else {
            let mut peer_operator = super::managed_mount_target::public_api(&peer).await;
            let joined = peer_operator.zone_join(ZONE, true, "join-ordinary-target", "").await.unwrap();
            assert_eq!(joined.outcome, "JOINED");
        }
        let mut second = client(&peer.endpoint(), &config).await;
        write_marker(&mut target, "caught-up").await;
        await_local_marker(&mut second, "caught-up").await;
        peer.join(&founder.endpoint(), ZONE, false, TIMEOUT).await;
        write_marker(&mut target, "two-voters").await;
        await_local_marker(&mut second, "two-voters").await;
        for client in [&mut target, &mut second] {
            let configuration = client.get_cluster_info().await.unwrap().config.unwrap();
            let mut voters: Vec<_> = configuration.voters.into_iter().map(|node| node.id).collect();
            voters.sort_unstable();
            assert_eq!(voters, [founder.id, peer.id]);
        }
        let mut observer = RaftApiClient::connect(&founder.endpoint(), config.clone())
            .await
            .unwrap()
            .with_zone_id(PARENT.into());
        assert!(read_alias(&mut observer).await.is_none());
        drop((second, peer_daemon));
        let reply = tokio::time::timeout(
            TIMEOUT,
            operator.zone_mount(PARENT, ALIAS, ZONE, OPERATION_ID, ""),
        )
        .await;
        let visible = read_alias(&mut observer).await;
        drop((observer, target, operator, daemon));
        let (_daemon, mut operator) = super::managed_mount_target::reopen_public_api(&founder, binary).await;
        let mut observer = RaftApiClient::connect(&founder.endpoint(), config.clone()).await.unwrap()
            .with_zone_id(PARENT.into());
        let after_restart = read_alias(&mut observer).await;
        let concurrent = tokio::time::timeout(TIMEOUT,
            operator.zone_mount(PARENT, ALIAS, ZONE, "second-mount-same-selection", "")
        ).await;
        let premature = matches!(reply, Ok(Ok(_))) || matches!(concurrent, Ok(Ok(_)))
            || published(&visible) || published(&after_restart);
        let _peer = if managed_target {
            peer.start(binary, BOOT_ZONE, TIMEOUT).await
        } else {
            peer.discover(binary, &founder, TIMEOUT).await
        };
        let (_, _, mut live_target) = elected(&[&founder, &peer], &config).await;
        let marker = live_target.get_metadata(KEY, ZONE, true).await.unwrap();
        assert!(matches!(marker.result.unwrap().result.unwrap(),
            raft_query_response::Result::GetMetadataResult(row)
                if row.metadata.as_ref().is_some_and(|metadata| metadata.content_id == "two-voters")));
        // Once a caller has a successful receipt, check its protection before
        // allowing a further mount attempt to change the target's references.
        if matches!(concurrent, Ok(Ok(ref receipt)) if receipt.outcome == "MOUNTED") {
            let retirement = tokio::time::timeout(TIMEOUT,
                operator.zone_deprovision(ZONE, "protect-acknowledged-mount", ""),
            ).await;
            let still_mounted = published(&read_alias(&mut observer).await);
            let disk_present = founder.data.join(ZONE).is_dir();
            panic!("target without quorum acknowledged a mount: first={reply:?}, second={concurrent:?}, visible={}, reopened={}; after quorum recovery retirement={retirement:?}, parent_still_mounted={still_mounted}, founder_target_disk_present={disk_present}", published(&visible), published(&after_restart));
        }
        assert!(!premature, "target lacks quorum: first={reply:?}, second={concurrent:?}, parent={visible:?}, reopened={after_restart:?}");
        let confirmed = tokio::time::timeout(TIMEOUT, async {
            loop {
                match operator
                    .zone_mount(PARENT, ALIAS, ZONE, OPERATION_ID, "")
                    .await
                {
                    Ok(receipt) => break receipt,
                    Err(status) if status.code() == tonic::Code::Unavailable ||
                        (status.code() == tonic::Code::FailedPrecondition &&
                         status.metadata().get("nexus-zone-precondition").is_some_and(|value| value == "in-flight")) => {}
                    Err(other) => panic!("could not resume original mount: {other}"),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the original mount completes after the quorum returns");
        assert_eq!(confirmed.outcome, "MOUNTED");
        assert_eq!(confirmed.mount.as_ref().unwrap().i_links_count, 1);
        let row = read_alias(&mut observer).await.unwrap();
        assert_eq!(row.entry_type, i32::from(kernel::meta_store::DT_MOUNT));
        assert_eq!(row.target_zone_id, ZONE);
        let refused = operator
            .zone_deprovision(ZONE, "protect-mounted-target", "")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        let released = operator.zone_unmount(PARENT, ALIAS, "release-first-generation", "").await.unwrap();
        assert_eq!(released.outcome, "UNMOUNTED");
        assert_eq!(released.mount.as_ref().unwrap().i_links_count, 0);
        assert!(!published(&read_alias(&mut observer).await));
        let next = operator.zone_mount(PARENT, ALIAS, ZONE, "publish-next-generation", "").await.unwrap();
        assert_eq!(next.mount.as_ref().unwrap().i_links_count, 1);
        let replay = operator.zone_unmount(PARENT, ALIAS, "release-first-generation", "").await.unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.mount, released.mount);
        let replay = operator.zone_mount(PARENT, ALIAS, ZONE, OPERATION_ID, "").await.unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.mount, confirmed.mount);
        assert!(published(&read_alias(&mut observer).await));

    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an earlier daemon without mount receipt storage support in NEXUS_FILE_PRIOR_BINARY"]
async fn a_prior_reader_cannot_reopen_a_parent_with_committed_public_receipts() {
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let directory = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(directory.path(), 41, &ca, &key);
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(founder.tls.clone())),
        ..Default::default()
    };
    let original = {
        let (_daemon, mut operator) =
            super::managed_mount_target::reopen_public_api(&founder, common::bin()).await;
        for zone in [PARENT, ZONE] {
            operator
                .zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap();
        }
        operator
            .zone_mount(PARENT, ALIAS, ZONE, OPERATION_ID, "")
            .await
            .unwrap()
    };
    {
        let (_daemon, _operator) =
            super::managed_mount_target::reopen_public_api(&founder, &previous).await;
        let reader = RaftApiClient::connect(&founder.endpoint(), config.clone())
            .await
            .unwrap();
        let mut control = reader.with_zone_id(BOOT_ZONE.into());
        assert!(control.get_cluster_info().await.unwrap().config.is_some());
        let mut reader = control.with_zone_id(PARENT.into());
        let error = reader.get_metadata(ALIAS, PARENT, true).await.unwrap_err();
        assert!(
            matches!(error, TransportError::Status(ref status)
            if status.code() == tonic::Code::Unavailable),
            "{error:?}"
        );
    }
    let (_daemon, mut operator) =
        super::managed_mount_target::reopen_public_api(&founder, common::bin()).await;
    let mut reader = RaftApiClient::connect(&founder.endpoint(), config.clone())
        .await
        .unwrap()
        .with_zone_id(PARENT.into());
    let row = read_alias(&mut reader).await.unwrap();
    assert_eq!(row.target_zone_id, ZONE);
    let replay = operator
        .zone_mount(PARENT, ALIAS, ZONE, OPERATION_ID, "")
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount, original.mount);
    let (_, _, _target) = elected(&[&founder], &config).await;
    let removed = operator
        .zone_unmount(PARENT, ALIAS, "release-after-rollback", "")
        .await
        .unwrap();
    assert_eq!(removed.mount.unwrap().i_links_count, 0);
}

#[test]
fn operator_mount_on_a_target_learner_reaches_the_elected_voter() {
    mount_from_learner(LearnerZone::Target);
}

#[test]
fn operator_mount_on_a_parent_learner_reaches_the_elected_voter() {
    mount_from_learner(LearnerZone::NewParent);
}

#[test]
fn operator_mount_on_an_enrolled_parent_learner_reaches_the_elected_voter() {
    mount_from_learner(LearnerZone::EnrolledParent);
}

#[test]
fn operator_mount_with_both_leaders_on_the_other_node() {
    mount_from_learner(LearnerZone::Both);
}

enum LearnerZone {
    Target,
    NewParent,
    EnrolledParent,
    Both,
}

fn mount_from_learner(role: LearnerZone) {
    let directory = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [ingress, voter] = [41, 42].map(|id| Member::new(directory.path(), id, &ca, &key));
    let parent_is_remote = !matches!(role, LearnerZone::Target);
    let (parent_zone, target_zone, parent_member) = if parent_is_remote {
        (ZONE, PARENT, &voter)
    } else {
        (PARENT, ZONE, &ingress)
    };
    if parent_is_remote {
        // The parent and ingress operators share one control journal. Only its
        // founder holds the CA signing key in this disposable deployment.
        let host = nexus_raft::node_storage::host_directory(&ingress.data).unwrap();
        std::fs::remove_file(host.join("tls").join("ca-key.pem")).unwrap();
    }
    let joining = ingress.open_manager();
    joining.join_zone(ZONE, true).unwrap();
    joining.shutdown();
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(ingress.tls.clone())),
        ..Default::default()
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (_voter, mut owner) =
            super::managed_mount_target::reopen_public_api(&voter, common::bin()).await;
        owner
            .zone_create(ZONE, "create-voter-zone", "")
            .await
            .unwrap();
        if matches!(role, LearnerZone::EnrolledParent) {
            let witness_target = "first-mount-target";
            owner
                .zone_create(witness_target, "create-first-target", "")
                .await
                .unwrap();
            let first = owner
                .zone_mount(parent_zone, "/first", witness_target, "found-parent", "")
                .await
                .unwrap();
            assert_eq!(first.mount.unwrap().i_links_count, 1);
            let released = owner
                .zone_unmount(parent_zone, "/first", "release-first", "")
                .await
                .unwrap();
            assert_eq!(released.mount.unwrap().i_links_count, 0);
        }
        let (_ingress, mut operator) = if parent_is_remote {
            let mut daemon = ingress.discover(common::bin(), &voter, TIMEOUT).await;
            daemon
                .wait_for_log("ZoneRuntimeService live", TIMEOUT)
                .await
                .unwrap();
            let mut api = super::managed_mount_target::public_api(&ingress).await;
            let created = api
                .get_zone_operation("create-voter-zone", "")
                .await
                .unwrap();
            assert_eq!(created.status, "COMPLETED");
            (daemon, api)
        } else {
            super::managed_mount_target::reopen_public_api(&ingress, common::bin()).await
        };
        if matches!(role, LearnerZone::Both) {
            owner
                .zone_create(target_zone, "create-shared-target", "")
                .await
                .unwrap();
            let joined = operator
                .zone_join(target_zone, true, "join-shared-target", "")
                .await
                .unwrap();
            assert_eq!(joined.outcome, "JOINED");
            let mut local = client(&ingress.endpoint(), &config)
                .await
                .with_zone_id(target_zone.into());
            tokio::time::timeout(TIMEOUT, async {
                loop {
                    let target = local.get_cluster_info().await.unwrap();
                    if target.leader_id == voter.id
                        && target.config.is_some_and(|config| {
                            config.learners.iter().any(|member| member.id == ingress.id)
                        })
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("ingress applies its target learner membership");
        } else {
            operator
                .zone_create(PARENT, "create-ingress-zone", "")
                .await
                .unwrap();
        }
        if matches!(role, LearnerZone::NewParent | LearnerZone::EnrolledParent) {
            let created = owner
                .get_zone_operation("create-ingress-zone", "")
                .await
                .unwrap();
            assert_eq!(created.status, "COMPLETED");
        }
        ingress.join(&voter.endpoint(), ZONE, true, TIMEOUT).await;
        let mut writer = client(&voter.endpoint(), &config).await;
        let mut learner = client(&ingress.endpoint(), &config).await;
        write_marker(&mut writer, "leader-and-learner").await;
        await_local_marker(&mut learner, "leader-and-learner").await;
        let view = learner.get_cluster_info().await.unwrap();
        assert!(!view.is_leader);
        assert_eq!(view.leader_id, voter.id);
        let membership = view.config.unwrap();
        assert_eq!(
            membership.voters.iter().map(|m| m.id).collect::<Vec<_>>(),
            [voter.id]
        );
        assert_eq!(
            membership.learners.iter().map(|m| m.id).collect::<Vec<_>>(),
            [ingress.id]
        );
        let mut reader = RaftApiClient::connect(&parent_member.endpoint(), config)
            .await
            .unwrap()
            .with_zone_id(parent_zone.into());
        assert!(read_parent_alias(&mut reader, parent_zone).await.is_none());
        let grant = if parent_is_remote {
            // Discard the caller's response. An independent operator on the parent
            // voter must recover the exact result using only the original ID.
            let mut first_caller = operator.clone();
            let attempt = tokio::spawn(async move {
                let _ = first_caller
                    .zone_mount(parent_zone, ALIAS, target_zone, OPERATION_ID, "")
                    .await;
            });
            let stored = tokio::time::timeout(TIMEOUT, async {
                loop {
                    match owner.get_zone_operation(OPERATION_ID, "").await {
                        Ok(record) if record.status == "COMPLETED" => {
                            break record.receipt.unwrap()
                        }
                        Ok(record) => assert_eq!(record.status, "PENDING"),
                        Err(status) if status.code() == tonic::Code::NotFound => {}
                        Err(status) => panic!("could not read the original mount: {status}"),
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the shared journal records the original mount");
            attempt.await.unwrap();
            let retried = owner
                .zone_mount(parent_zone, ALIAS, target_zone, OPERATION_ID, "")
                .await
                .unwrap();
            assert!(retried.replayed);
            assert_eq!(retried.mount, stored.mount);
            retried
        } else {
            operator
                .zone_mount(parent_zone, ALIAS, target_zone, OPERATION_ID, "")
                .await
                .unwrap()
        };
        assert_eq!(grant.mount.as_ref().unwrap().i_links_count, 1);
        assert_eq!(
            read_parent_alias(&mut reader, parent_zone)
                .await
                .unwrap()
                .target_zone_id,
            target_zone
        );
        let receipt = operator
            .zone_unmount(parent_zone, ALIAS, "release-from-learner", "")
            .await
            .unwrap();
        assert_eq!(receipt.mount.as_ref().unwrap().i_links_count, 0);
        if parent_is_remote {
            let previous = owner
                .zone_mount(parent_zone, ALIAS, target_zone, OPERATION_ID, "")
                .await
                .unwrap();
            assert!(previous.replayed);
            assert_eq!(previous.mount, grant.mount);
            let released = owner
                .zone_unmount(parent_zone, ALIAS, "release-from-learner", "")
                .await
                .unwrap();
            assert!(released.replayed);
            assert_eq!(released.mount, receipt.mount);
        }
        assert!(!published(
            &read_parent_alias(&mut reader, parent_zone).await
        ));
    });
}

#[test]
fn kernel_unlink_through_a_parent_learner_releases_only_the_original_alias() {
    use kernel::kernel::{Kernel, OperationContext, UnlinkRequest};
    use nexus_raft::distributed_coordinator::RaftDistributedCoordinator;
    use nexus_raft::zone_meta_store::ZoneMetaStore;
    use std::sync::Arc;

    let directory = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [voter, learner] = [41, 42].map(|id| Member::new(directory.path(), id, &ca, &key));
    let owner = voter.open_manager();
    let ingress = learner.open_manager();
    let root = owner.create_zone("root").unwrap();
    let archive = owner.create_zone(ZONE).unwrap();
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
        owner.mount("root", path, ZONE, true).unwrap();
    }
    for zone in [ZONE, "root"] {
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
    let survivor = root.get_metadata("/survivor").unwrap().unwrap();
    let kernel = Arc::new(Kernel::new());
    let runtime = ingress.runtime_handle();
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", None, false);
    router.install_metastore(
        &Kernel::canonical_mount_key("/", "root"),
        Arc::new(ZoneMetaStore::new(node, runtime.clone(), "/".into())),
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
    assert_eq!(owner.get_links_count_linearizable(ZONE).unwrap(), Some(2));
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
    let count = owner.get_links_count_linearizable(ZONE).unwrap();
    let retained = root.get_metadata(ALIAS).unwrap().as_deref() == Some(expected.as_slice());
    let visible = kernel
        .try_stat(ALIAS, "root")
        .unwrap()
        .map(|s| s.entry_type);
    assert_eq!(root.get_metadata("/survivor").unwrap(), Some(survivor));
    ingress.shutdown();
    owner.shutdown();
    let unlink = result.unwrap_or_else(|error| {
        panic!("learner unlink: {error}; original retained={retained}, links={count:?}")
    });
    assert!(unlink.hit);
    assert_eq!(unlink.entry_type, kernel::meta_store::DT_MOUNT);
    assert!(!retained);
    assert_ne!(visible, Some(kernel::meta_store::DT_MOUNT));
    assert_eq!(count, Some(1));
}
