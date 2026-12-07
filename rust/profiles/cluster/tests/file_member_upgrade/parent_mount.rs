//! Observe the parent's actual namespace while its separate target lacks quorum.
use super::*;
use nexus_raft::raft::{
    mount_parent::{Intent, Selection, Status},
    mount_references::{Decision, Operation},
};
const PARENT: &str = "mount-parent";
const PATH: &str = "/shared-library";
const PHYSICAL_TARGET: [u8; 16] = [4; 16];

async fn observed(config: &ClientConfig, member: &Member) -> Option<FileMetadata> {
    let mut reader = RaftApiClient::connect(&member.endpoint(), config.clone())
        .await
        .unwrap()
        .with_zone_id(PARENT.into());
    let response = reader.get_metadata(PATH, PARENT, true).await.unwrap();
    assert!(response.success, "{response:?}");
    match response.result.unwrap().result.unwrap() {
        raft_query_response::Result::GetMetadataResult(value) => value.metadata,
        other => panic!("unexpected namespace response: {other:?}"),
    }
}
fn request() -> Intent {
    Intent::Mount {
        path: PATH.into(),
        selection: Selection {
            target: PHYSICAL_TARGET,
            zone: ZONE.into(),
            subtree: "/docs".into(),
            publication: None,
        },
    }
}

#[test]
fn parent_mount_survives_target_quorum_loss_and_publishes_the_original_grant_after_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, peer] = [41, 42].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(founder.tls.clone())),
        ..Default::default()
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let origin = founder.open_manager();
    let parent = origin.create_zone(PARENT).unwrap();
    assert!(parent.wait_for_leader(TIMEOUT));
    let target = origin.create_zone(ZONE).unwrap();
    assert!(target.wait_for_leader(TIMEOUT));
    let (peer_daemon, parent_id) = rt.block_on(async {
        let daemon = peer.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut writer = client(&founder.endpoint(), &config).await;
        write_marker(&mut writer, "before-join").await;
        peer.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
        write_marker(&mut writer, "learner").await;
        let mut reader = client(&peer.endpoint(), &config).await;
        await_local_marker(&mut reader, "learner").await;
        peer.join(&founder.endpoint(), ZONE, false, TIMEOUT).await;
        write_marker(&mut writer, "two-voters").await;
        await_local_marker(&mut reader, "two-voters").await;
        let result = target
            .consensus_node()
            .commit_mount_reference(Operation::Found {
                target: PHYSICAL_TARGET,
            })
            .await
            .unwrap();
        assert_eq!(result.decision, Decision::Accepted);
        let owner = parent
            .consensus_node()
            .ensure_mount_parent(PARENT)
            .await
            .unwrap();
        (daemon, owner.id)
    });
    drop(peer_daemon);
    let generation = rt.block_on(async {
        let source = parent.consensus_node();
        let pending = source
            .accept_parent_mount(parent_id, "original".into(), request())
            .await
            .unwrap();
        assert_eq!(pending.status, Status::Pending);
        let result = tokio::time::timeout(
            TIMEOUT,
            source.settle_next_mount(PHYSICAL_TARGET, &target.consensus_node()),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "{result:?}");
        assert!(observed(&config, &founder).await.is_none());
        pending.generation.unwrap()
    });
    drop((target, parent));
    origin.shutdown();
    drop(origin);
    let origin = founder.open_manager();
    let parent = origin.get_zone(PARENT).unwrap();
    assert!(parent.wait_for_leader(TIMEOUT));
    let source = parent.consensus_node();
    rt.block_on(async {
        assert!(observed(&config, &founder).await.is_none());
        let same = source
            .accept_parent_mount(parent_id, "second-request".into(), request())
            .await
            .unwrap();
        assert_eq!(
            (same.status, same.generation),
            (Status::Pending, Some(generation))
        );
    });
    let other = peer.open_manager();
    other.get_zone(ZONE).unwrap();
    origin.get_zone(ZONE).unwrap();
    rt.block_on(async {
        let (leader, _, _) = elected(&[&founder, &peer], &config).await;
        let manager = if leader.id == founder.id {
            &origin
        } else {
            &other
        };
        let target = manager.get_zone(ZONE).unwrap().consensus_node();
        let published = source
            .settle_next_mount(PHYSICAL_TARGET, &target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (published.status, published.generation),
            (Status::Mounted, Some(generation))
        );
        let row = observed(&config, &founder).await.unwrap();
        assert_eq!(
            (
                row.entry_type,
                row.target_zone_id.as_str(),
                row.target_subtree.as_str()
            ),
            (i32::from(kernel::meta_store::DT_MOUNT), ZONE, "/docs")
        );
        let close = Operation::Retire {
            target: PHYSICAL_TARGET,
            operation: [5; 16],
        };
        assert_eq!(
            target.commit_mount_reference(close).await.unwrap().decision,
            Decision::InUse
        );
        assert!(source
            .settle_next_mount(PHYSICAL_TARGET, &target)
            .await
            .unwrap()
            .is_none());
        let released = source
            .accept_parent_mount(
                parent_id,
                "unmount".into(),
                Intent::Unmount { path: PATH.into() },
            )
            .await
            .unwrap();
        assert_eq!(released.status, Status::Pending);
        assert_eq!(
            observed(&config, &founder).await.unwrap().entry_type,
            i32::from(kernel::meta_store::DT_DIR)
        );
        assert_eq!(
            target.commit_mount_reference(close).await.unwrap().decision,
            Decision::InUse
        );
        assert_eq!(
            source
                .settle_next_mount(PHYSICAL_TARGET, &target)
                .await
                .unwrap()
                .unwrap()
                .status,
            Status::Unmounted
        );
        assert_eq!(
            target.commit_mount_reference(close).await.unwrap().decision,
            Decision::Accepted
        );
        let original = source
            .accept_parent_mount(parent_id, "original".into(), request())
            .await
            .unwrap();
        assert_eq!(
            (original.status, original.generation),
            (Status::Mounted, Some(generation))
        );
        assert_eq!(
            observed(&config, &founder).await.unwrap().entry_type,
            i32::from(kernel::meta_store::DT_DIR)
        );
    });
    drop((source, parent));
    origin.shutdown();
    other.shutdown();
}
