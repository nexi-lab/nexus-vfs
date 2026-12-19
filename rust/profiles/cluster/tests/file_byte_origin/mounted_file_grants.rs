//! Ordinary callers at either endpoint use the visible path in the owning zone.
use super::{common, generate_zone_ca, provision_agent_auth, Member};
use crate::BUDGET;
use kernel::kernel::vfs_proto::{
    BatchReadItemRequest, BatchReadRequest, BatchStatRequest, ReadRequest,
};
use reqwest::{Client, Method};

const PATH: &str = "/agents/books/editions/ledger";
const BODY: &[u8] = b"owned by the published library";

pub(super) struct FileGrants {
    endpoint: String,
    client: Client,
    admin: String,
}

impl FileGrants {
    pub(super) fn new(issuer: &Member, http: &str) -> Self {
        let (ok, admin, err) = common::cli(
            &[
                ("NEXUS_DATA_DIR", issuer.data.to_str().unwrap()),
                ("NEXUS_IDENTITY_DIR", issuer.identity.to_str().unwrap()),
            ],
            &[
                "auth",
                "mint",
                "--subject-type",
                "user",
                "--subject-id",
                "operator",
                "--admin",
            ],
        );
        assert!(ok, "mint administrator: {err}");
        Self {
            endpoint: format!("http://{http}/v2/rebac/tuples"),
            client: Client::builder()
                .no_proxy()
                .timeout(BUDGET)
                .build()
                .unwrap(),
            admin: admin.trim().to_owned(),
        }
    }
    pub(super) async fn update(&self, method: Method, zone: &str, subject: &str, path: &str) {
        self.client.request(method, &self.endpoint).bearer_auth(&self.admin)
            .json(&serde_json::json!({"zone": zone, "object_type":"file","object_id":path,"relation":"viewer","subject_type":"agent","subject_id":subject}))
            .send().await.unwrap().error_for_status().unwrap();
    }
}

async fn observe(files: &mut common::Vfs, allowed: bool) {
    let stat = files.stat(PATH, "").await.unwrap();
    let read = files
        .rpc()
        .read(ReadRequest {
            path: PATH.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let stats = files
        .rpc()
        .batch_stat(BatchStatRequest {
            paths: vec![PATH.into(), PATH.into()],
            ..Default::default()
        })
        .await;
    let reads = files
        .rpc()
        .batch_read(BatchReadRequest {
            items: (0..2)
                .map(|_| BatchReadItemRequest {
                    path: PATH.into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .results;
    assert_eq!(reads.len(), 2);
    if allowed {
        assert!(
            stat.found && !stat.is_error,
            "{stat:?}, read error {}",
            String::from_utf8_lossy(&read.error_payload)
        );
        assert_eq!(stat.zone_id, "editions");
        assert!(!read.is_error);
        assert_eq!(read.content, BODY);
        let stats = stats.unwrap().into_inner().results;
        assert_eq!(stats.len(), 2);
        assert!(stats.iter().all(|s| s.found && s.zone_id == "editions"));
        assert!(reads.iter().all(|r| !r.is_error && r.content == BODY));
    } else {
        assert!(stat.is_error && !stat.found && read.is_error && read.content.is_empty());
        assert_eq!(stats.unwrap_err().code(), tonic::Code::PermissionDenied);
        assert!(reads.iter().all(|r| r.is_error && r.content.is_empty()));
        for payload in [&stat.error_payload, &read.error_payload]
            .into_iter()
            .chain(reads.iter().map(|r| &r.error_payload))
        {
            let envelope: serde_json::Value = serde_json::from_slice(payload).unwrap();
            assert_eq!(
                envelope["code"],
                contracts::RpcErrorCode::PermissionError as i32,
                "{envelope}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_endpoints_enforce_the_published_volumes_grants() {
    check_grants(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures same-host direct and published ReBAC file latency"]
async fn measure_published_file_latency() {
    check_grants(true).await;
}

async fn check_grants(measure_latency: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [mut publisher, mut reader] = [51, 52].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    provision_agent_auth([&publisher, &reader]);
    drop(publisher.start(bin, "sharedzone", BUDGET).await);
    let alice = publisher.mint_agent("reader-alice");
    let bob = publisher.mint_agent("reader-bob");
    let http = format!("127.0.0.1:{}", common::free_port());
    let grants = FileGrants::new(&publisher, &http);
    publisher.env = vec![
        ("NEXUS_REBAC_ENABLED", "true".into()),
        ("NEXUS_HTTP_ADDR", http.clone()),
    ];
    let publisher_daemon = publisher.start(bin, "sharedzone", BUDGET).await;
    let mut operator = publisher.operator(BUDGET).await;
    operator
        .zone_create("library", "new-library", "")
        .await
        .unwrap();
    crate::elected_zone(&publisher.data, publisher.port(), "library").await;
    operator
        .zone_mount(
            "sharedzone",
            "/agents/books",
            "library",
            "publish-books",
            "",
        )
        .await
        .unwrap();
    operator
        .zone_create("editions", "new-editions", "")
        .await
        .unwrap();
    crate::elected_zone(&publisher.data, publisher.port(), "editions").await;
    operator
        .zone_mount("library", "/editions", "editions", "publish-editions", "")
        .await
        .unwrap();
    for (zone, subject) in [
        ("editions", "reader-alice"),
        ("sharedzone", "reader-bob"),
        ("library", "reader-bob"),
    ] {
        grants.update(Method::POST, zone, subject, PATH).await;
    }
    let mut local = publisher.connect_agent(&alice, BUDGET).await;
    local.write_file(PATH, BODY, &grants.admin).await.unwrap();
    observe(&mut local, true).await;
    let mut local_bob = publisher.connect_agent(&bob, BUDGET).await;
    observe(&mut local_bob, false).await;

    std::fs::remove_file(reader.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&reader.identity, "sharedzone");
    reader.env = vec![("NEXUS_REBAC_ENABLED", "true".into())];
    let reader_daemon = reader.discover(bin, &publisher, BUDGET).await;
    let mut remote = reader.connect_agent(&alice, BUDGET).await;
    let mut remote_bob = reader.connect_agent(&bob, BUDGET).await;
    observe(&mut remote_bob, false).await;
    observe(&mut remote, true).await;

    if measure_latency {
        measure(&mut local, &mut remote).await;
        return;
    }

    // This file's terminal owner is the mounted volume itself.
    let flat = "/agents/books/ledger";
    local.write_file(flat, BODY, &grants.admin).await.unwrap();
    grants
        .update(Method::POST, "library", "reader-alice", flat)
        .await;
    let stat = remote.stat(flat, "").await.unwrap();
    assert!(
        stat.found && !stat.is_error && stat.zone_id == "library",
        "{stat:?}"
    );
    grants
        .update(Method::DELETE, "library", "reader-alice", flat)
        .await;
    let refused = remote.stat(flat, "").await.unwrap();
    assert!(!refused.found && refused.is_error, "{refused:?}");
    let error: serde_json::Value = serde_json::from_slice(&refused.error_payload).unwrap();
    assert_eq!(
        error["code"],
        contracts::RpcErrorCode::PermissionError as i32
    );

    grants
        .update(Method::DELETE, "editions", "reader-alice", PATH)
        .await;
    observe(&mut local, false).await;
    observe(&mut remote, false).await;

    // With the ingress policy disabled, the publisher still guards both agents.
    drop(reader_daemon);
    reader.env.clear();
    let reader_daemon = reader.discover(bin, &publisher, BUDGET).await;
    grants
        .update(Method::POST, "editions", "reader-alice", PATH)
        .await;
    let mut remote = reader.connect_agent(&alice, BUDGET).await;
    let mut remote_bob = reader.connect_agent(&bob, BUDGET).await;
    observe(&mut remote, true).await;
    observe(&mut remote_bob, false).await;

    // With only the ingress policy enabled, the direct endpoint now admits Bob.
    drop(reader_daemon);
    reader.env.push(("NEXUS_REBAC_ENABLED", "true".into()));
    let _reader = reader.discover(bin, &publisher, BUDGET).await;
    drop(publisher_daemon);
    publisher.env.clear();
    let _publisher = publisher.start(bin, "sharedzone", BUDGET).await;
    crate::elected_zone(&publisher.data, publisher.port(), "editions").await;
    let mut local_bob = publisher.connect_agent(&bob, BUDGET).await;
    observe(&mut local_bob, true).await;
    let mut remote = reader.connect_agent(&alice, BUDGET).await;
    let mut remote_bob = reader.connect_agent(&bob, BUDGET).await;
    observe(&mut remote, true).await;
    observe(&mut remote_bob, false).await;
}

async fn measure(local: &mut common::Vfs, remote: &mut common::Vfs) {
    use std::time::Instant;

    let mut samples = [[Vec::new(), Vec::new()], [Vec::new(), Vec::new()]];
    // Alternate endpoint order. The caller already exercised and validated both channels.
    for round in 0..40 {
        for index in [round % 2, (round + 1) % 2] {
            let files = if index == 0 {
                &mut *local
            } else {
                &mut *remote
            };
            let start = Instant::now();
            let stat = files.stat(PATH, "").await.unwrap();
            samples[index][0].push(start.elapsed().as_micros());
            assert!(stat.found && !stat.is_error && stat.zone_id == "editions");
            let start = Instant::now();
            let bytes = files.read_file(PATH, "").await.unwrap();
            samples[index][1].push(start.elapsed().as_micros());
            assert_eq!(bytes, BODY);
        }
    }
    for (endpoint, operations) in ["direct", "published"].into_iter().zip(samples) {
        for (operation, mut times) in ["Stat", "Read"].into_iter().zip(operations) {
            times.sort_unstable();
            let n = times.len();
            eprintln!(
                "{endpoint} {operation} n={n} p50={}us p95={}us",
                times[n.div_ceil(2) - 1],
                times[(n * 95).div_ceil(100) - 1]
            );
        }
    }
}
