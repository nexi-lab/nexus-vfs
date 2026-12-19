use super::{common, generate_zone_ca, Duration, Member};
use nexus_raft::raft::ZonePersistence;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn an_offline_historical_parent_keeps_its_file_across_a_new_grant_and_release() {
    const BUDGET: Duration = Duration::from_secs(60);
    const PATH: &str = "/catalog/books/ledger";
    const BODY: &[u8] = b"version acknowledged by the released writer";
    let released = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let mut member = Member::new(temp.path(), 41, &ca, &key);
    let bin = common::bin();
    {
        // The released writer opens this home next. A founder that may upgrade
        // owns its startup mounts, which takes `root` out of the released
        // format. The zones get their volume IDs either way.
        member.env.push((common::STORAGE_UPGRADE, "false".into()));
        let _node = member.start(bin, "discovery", BUDGET).await;
        let mut api = member.operator(BUDGET).await;
        for zone in ["catalog", "library"] {
            api.zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap();
        }
    }
    member.env.pop();
    let historical = {
        let node = member.start(&released, "discovery", BUDGET).await;
        let mut api = member.operator(BUDGET).await;
        for zone in ["library", "catalog"] {
            crate::elected_zone(&member.data, member.port(), zone).await;
        }
        api.zone_mount("root", "/catalog", "catalog", "expose-catalog", "")
            .await
            .unwrap();
        let receipt = api
            .zone_mount("catalog", "/books", "library", "old-books", "")
            .await
            .unwrap();
        let mut files = member.files(BUDGET).await;
        files.write_file(PATH, BODY, "").await.unwrap();
        assert_eq!(files.read_file(PATH, "").await.unwrap(), BODY);
        drop((files, api));
        node.stop().await;
        receipt
    };

    // Take the entire stopped parent replica out of the installation.
    let catalog = ZonePersistence::open(&member.data, "catalog").unwrap();
    let offline = temp.path().join("offline-catalog");
    std::fs::rename(catalog.zone_path(), &offline).unwrap();
    {
        let _node = member.start(bin, "discovery", BUDGET).await;
        let mut api = member.operator(BUDGET).await;
        assert_eq!(
            api.zone_status("catalog", "").await.unwrap().presence,
            kernel::kernel::vfs_proto::zone_status_response::Presence::LocalNotFound as i32
        );
        api.zone_create("shelf", "create-shelf", "").await.unwrap();
        crate::elected_zone(&member.data, member.port(), "library").await;
        let granted = api
            .zone_mount("shelf", "/new-books", "library", "new-grant", "")
            .await
            .unwrap();
        let count = historical.mount.as_ref().unwrap().i_links_count;
        assert_eq!(granted.mount.unwrap().i_links_count, count + 1);
        let released = api
            .zone_unmount("shelf", "/new-books", "release-new", "")
            .await
            .unwrap();
        assert_eq!(released.mount.unwrap().i_links_count, count);
        let refused = api
            .zone_deprovision("library", "retire-library", "")
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition, "{refused}");
        assert!(!catalog.zone_path().exists());
    }
    std::fs::rename(&offline, catalog.zone_path()).unwrap();
    let _node = member.start(bin, "discovery", BUDGET).await;
    let mut api = member.operator(BUDGET).await;
    let receipt = api
        .get_zone_operation("old-books", "")
        .await
        .unwrap()
        .receipt
        .unwrap();
    assert_eq!(receipt, historical);
    let mut files = member.files(BUDGET).await;
    assert_eq!(files.stat(PATH, "").await.unwrap().zone_id, "library");
    assert_eq!(files.read_file(PATH, "").await.unwrap(), BODY);
}
