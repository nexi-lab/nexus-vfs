//! A parent keeps serving its own namespace when a separate target loses quorum.
use super::*;
use nexus_raft::raft::mount_references::{Decision, Operation};

const PARENT: &str = "mount-parent";
const ALIAS: &str = "/shared-library";
const OPERATION_ID: &str = "publish-shared-library";

async fn read_alias(client: &mut RaftApiClient) -> Option<FileMetadata> {
    tokio::time::timeout(TIMEOUT, async {
        while !client.get_cluster_info().await.unwrap().is_leader {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("independent parent elects its sole voter");
    let reply = client.get_metadata(ALIAS, PARENT, true).await.unwrap();
    assert!(reply.success, "{reply:?}");
    match reply.result.unwrap().result.unwrap() {
        raft_query_response::Result::GetMetadataResult(result) => result.metadata,
        other => panic!("unexpected parent lookup {other:?}"),
    }
}

#[test]
fn public_mount_requires_its_target_grant_before_the_parent_exposes_the_alias() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [founder, peer] = [41, 42].map(|id| Member::new(dir.path(), id, &ca, &key));
    let manager = founder.open_manager();
    let config = ClientConfig {
        tls: manager.registry().shared_tls(),
        ..Default::default()
    };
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
    drop(manager);

    let joining = peer.open_manager();
    joining.join_zone(ZONE, true).unwrap();
    joining.shutdown();
    drop(joining);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, mut operator) =
            super::managed_mount_target::reopen_public_api(&founder).await;
        operator
            .zone_create(PARENT, "create-mount-parent", "")
            .await
            .unwrap();
        let peer_daemon = peer.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut target = client(&founder.endpoint(), &config).await;
        write_marker(&mut target, "before-join").await;
        peer.join(&founder.endpoint(), ZONE, true, TIMEOUT).await;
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
        let (_daemon, mut operator) = super::managed_mount_target::reopen_public_api(&founder).await;
        let mut observer = RaftApiClient::connect(&founder.endpoint(), config.clone()).await.unwrap()
            .with_zone_id(PARENT.into());
        let after_restart = read_alias(&mut observer).await;
        let concurrent = tokio::time::timeout(TIMEOUT,
            operator.zone_mount(PARENT, ALIAS, ZONE, "second-mount-same-selection", "")
        ).await;
        let published = |row: &Option<FileMetadata>| row.as_ref()
            .is_some_and(|row| row.entry_type == i32::from(kernel::meta_store::DT_MOUNT));
        assert!(
            !matches!(reply, Ok(Ok(_))) && !matches!(concurrent, Ok(Ok(_)))
                && !published(&visible) && !published(&after_restart),
            "target lacks quorum: first={reply:?}, second={concurrent:?}, parent={visible:?}, reopened={after_restart:?}"
        );
        let _peer = peer.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        await_local_marker(&mut client(&peer.endpoint(), &config).await, "two-voters").await;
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
        let row = read_alias(&mut observer).await.unwrap();
        assert_eq!(row.entry_type, i32::from(kernel::meta_store::DT_MOUNT));
        assert_eq!(row.target_zone_id, ZONE);
        let refused = operator
            .zone_deprovision(ZONE, "protect-mounted-target", "")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    });
}
