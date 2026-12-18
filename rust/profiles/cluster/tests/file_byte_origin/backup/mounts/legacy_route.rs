use super::{
    common, image, json, json_output,
    separate::{file_version, run, stage},
};
use crate::{backup::BUDGET, raft_member::Member};
use kernel::kernel::vfs_proto::{BatchWriteItemRequest, BatchWriteRequest};
use nexus_raft::transport::generate_zone_ca;

const LOCAL_PATH: &str = "/local-library/ledger";
const PUBLIC_PATH: &str = "/agents/books/ledger";
const ORIGINAL: &[u8] = b"first physical library";
const OTHER: &[u8] = b"second physical library";
const MISMATCH: &str =
    "target 'library' cannot confirm the published mount 'sharedzone:/agents/books'";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_FILE_PRIOR_BINARY"]
async fn paired_original_mount_excludes_the_second_members_independent_volume() {
    let released = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b] = [41, 42].map(|id| Member::new(home.path(), id, &ca, &key));
    std::fs::remove_file(b.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&b.identity, "sharedzone");
    let founder = a.start(&released, "sharedzone", BUDGET).await;
    let peer = b.discover(&released, &a, BUDGET).await;
    for member in [&a, &b] {
        let mut operator = member.operator(BUDGET).await;
        let create = format!("create-library-{}", member.id);
        let mount = format!("local-library-{}", member.id);
        assert_eq!(
            operator
                .zone_create("library", &create, "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
        assert_eq!(
            operator
                .zone_mount("root", "/local-library", "library", &mount, "")
                .await
                .unwrap()
                .outcome,
            "MOUNTED"
        );
    }
    let receipt = a
        .operator(BUDGET)
        .await
        .zone_mount(
            "sharedzone",
            "/agents/books",
            "library",
            "publish-original",
            "",
        )
        .await
        .unwrap();
    assert_eq!(receipt.outcome, "MOUNTED");
    let sibling = "/agents/other-books";
    let second_alias = a
        .operator(BUDGET)
        .await
        .zone_mount("sharedzone", sibling, "library", "publish-sibling", "")
        .await
        .unwrap();
    assert_eq!(second_alias.outcome, "MOUNTED");
    drop((peer, founder));
    let (founder, peer) = tokio::join!(
        a.start(&released, "sharedzone", BUDGET),
        b.discover(&released, &a, BUDGET)
    );
    let mut source = a.files(BUDGET).await;
    let mut second = b.files(BUDGET).await;
    source.write_file(LOCAL_PATH, ORIGINAL, "").await.unwrap();
    second.write_file(LOCAL_PATH, OTHER, "").await.unwrap();
    assert_eq!(source.read_file(LOCAL_PATH, "").await.unwrap(), ORIGINAL);
    assert_eq!(second.read_file(LOCAL_PATH, "").await.unwrap(), OTHER);
    assert_eq!(source.read_file(PUBLIC_PATH, "").await.unwrap(), ORIGINAL);
    let published = file_version(&mut source, PUBLIC_PATH).await;
    drop((source, second, peer));
    founder.stop().await;

    let manifest = home.path().join("books.json");
    let parent_cut = image(&a.data, "sharedzone");
    let target_cut = image(&a.data, "library");
    let original_manifest = |path| {
        json!({
            "parent": parent_cut,
            "target": target_cut,
            "paths": [path],
        })
    };
    std::fs::write(&manifest, original_manifest("/agents/books").to_string()).unwrap();
    let custody = stage(&a, "sharedzone", &manifest, home.path());
    let target_custody = stage(&a, "library", &manifest, home.path());
    std::fs::rename(target_custody.join("library"), custody.join("library")).unwrap();
    let address = a.endpoint();
    let mut peer = b.spawn(
        common::bin(),
        ("NEXUS_PEERS", address.strip_prefix("https://").unwrap()),
    );
    peer.wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    let adopted = json_output(run(
        &a,
        "recover-mounts",
        &manifest,
        &custody,
        uuid::Uuid::now_v7(),
    ));
    assert!(adopted["grants"]["/agents/books"].as_u64().unwrap() > 0);
    let founder = a.start(common::bin(), "sharedzone", BUDGET).await;
    let mut source = a.files(BUDGET).await;
    let mut second = b.files(BUDGET).await;
    assert_eq!(source.read_file(PUBLIC_PATH, "").await.unwrap(), ORIGINAL);
    assert_eq!(second.read_file(LOCAL_PATH, "").await.unwrap(), OTHER);
    assert_eq!(
        b.operator(BUDGET)
            .await
            .get_zone_operation("publish-original", "")
            .await
            .unwrap()
            .receipt
            .as_ref(),
        Some(&receipt)
    );
    assert_eq!(file_version(&mut source, PUBLIC_PATH).await, published);
    match second.stat(PUBLIC_PATH, "").await {
        Ok(stat) => {
            assert!(stat.found && !stat.is_error, "{stat:?}");
            assert_eq!(
                (stat.content_id, stat.gen, stat.version, stat.size),
                published
            );
            assert_eq!(second.read_file(PUBLIC_PATH, "").await.unwrap(), ORIGINAL);
        }
        Err(status) => {
            assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");
            assert!(status.message().contains(MISMATCH), "{status}");
            let err = second.read_file(PUBLIC_PATH, "").await.unwrap_err();
            assert!(err.contains(MISMATCH), "{err}");
        }
    }
    check_paired_writes(&mut source, &mut second).await;
    let last_version = file_version(&mut source, PUBLIC_PATH).await;
    let last_body = source.read_file(PUBLIC_PATH, "").await.unwrap();
    drop((source, second));
    founder.stop().await;
    let inventory = json_output(crate::backup::inspect(&a.data, "sharedzone", &["--mounts"]));
    let rows = inventory["published_mounts"].as_array().unwrap();
    let claim = |path| &rows.iter().find(|r| r["path"] == path).unwrap()["grant"];
    assert_eq!(claim("/agents/books")["target_id"], adopted["target_id"]);
    assert_eq!(
        claim("/agents/books")["generation"],
        adopted["grants"]["/agents/books"]
    );
    assert!(claim(sibling).is_null());
    let later = home.path().join("later.json");
    std::fs::write(
        &later,
        serde_json::to_vec(&json!({
            "parent": image(&a.data, "sharedzone"),
            "target": image(&a.data, "library"),
            "paths": [sibling],
        }))
        .unwrap(),
    )
    .unwrap();
    let refused = crate::backup::inspect(
        &a.data,
        "sharedzone",
        &["--verify-mount-backup", later.to_str().unwrap()],
    );
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("use the original parent backup"), "{error}");

    std::fs::write(&manifest, original_manifest(sibling).to_string()).unwrap();
    let next = json_output(run(&a, "recover-mounts", &manifest, &custody, None));
    assert_eq!(next["target_id"], adopted["target_id"]);
    assert!(
        next["grants"][sibling].as_u64().unwrap()
            > adopted["grants"]["/agents/books"].as_u64().unwrap()
    );
    let _founder = a.start(common::bin(), "sharedzone", BUDGET).await;
    let mut source = a.files(BUDGET).await;
    for path in [PUBLIC_PATH, "/agents/other-books/ledger"] {
        assert_eq!(file_version(&mut source, path).await, last_version);
        assert_eq!(source.read_file(path, "").await.unwrap(), last_body);
    }
    assert_eq!(
        b.files(BUDGET)
            .await
            .read_file(LOCAL_PATH, "")
            .await
            .unwrap(),
        OTHER
    );
    super::transfer_leadership("sharedzone", &a, &b).await;
    let removed = source.delete("/agents/books", false, "").await.unwrap();
    assert_eq!(
        removed,
        (Some(true), u32::from(kernel::meta_store::DT_MOUNT))
    );
    let ledger = source.stat(PUBLIC_PATH, "").await.unwrap();
    assert!(!ledger.is_error && !ledger.found, "{ledger:?}");
    assert_eq!(
        source
            .read_file("/agents/other-books/ledger", "")
            .await
            .unwrap(),
        last_body
    );
    assert_eq!(
        b.files(BUDGET)
            .await
            .read_file(LOCAL_PATH, "")
            .await
            .unwrap(),
        OTHER
    );
}

async fn check_paired_writes(source: &mut common::Vfs, second: &mut common::Vfs) {
    let revision = b"revised original";
    let outcome = second.write_file(PUBLIC_PATH, revision, "").await;
    assert_eq!(
        second.read_file(LOCAL_PATH, "").await.unwrap(),
        OTHER,
        "{outcome:?}"
    );
    match outcome {
        Ok(()) => assert_eq!(source.read_file(PUBLIC_PATH, "").await.unwrap(), revision),
        Err(error) => {
            assert!(error.contains(MISMATCH), "{error}");
            assert_eq!(source.read_file(PUBLIC_PATH, "").await.unwrap(), ORIGINAL);
        }
    }
    let independent = "/local-library/new-file";
    let batch = second
        .rpc()
        .batch_write(BatchWriteRequest {
            auth_token: String::new(),
            items: [PUBLIC_PATH, independent]
                .map(|path| BatchWriteItemRequest {
                    path: path.into(),
                    content: revision.to_vec(),
                })
                .into(),
        })
        .await
        .unwrap()
        .into_inner();
    let [shared, local] = batch.results.as_slice() else {
        panic!("unexpected batch response: {batch:?}")
    };
    if shared.is_error {
        let error = String::from_utf8_lossy(&shared.error_payload);
        assert!(error.contains(MISMATCH), "{error}");
    } else {
        assert_eq!(source.read_file(PUBLIC_PATH, "").await.unwrap(), revision);
    }
    assert!(
        !local.is_error && local.size == revision.len() as i64,
        "{local:?}"
    );
    assert_eq!(second.read_file(independent, "").await.unwrap(), revision);
    assert_eq!(second.read_file(LOCAL_PATH, "").await.unwrap(), OTHER);
}
