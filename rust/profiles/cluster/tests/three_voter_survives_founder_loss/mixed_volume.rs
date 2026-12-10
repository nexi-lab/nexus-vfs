use super::{common, initialize, raft_member::Member, verify, write, BUDGET, ZONE};
use crate::await_endpoints;
use kernel::kernel::vfs_proto::ReadRequest;
use nexus_raft::transport::{generate_zone_ca, ClientConfig};

const FILE: &str = "/work/ordinary-file";
const NATIVE: &str = "disks";
const DISK_PATHS: [&str; 2] = ["/work/files/ordinary-file", "/disk/native/ordinary-file"];

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn a_late_disk_exporter_can_leave_and_rejoin_the_shared_directory() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    let data = home.join("founder");
    let (id, rows) = initialize(&binary, home, &data, &[ZONE, "--native", NATIVE]);
    let [shared, native] = rows.as_slice() else {
        panic!("expected two volumes")
    };
    assert_eq!(shared["zone"], ZONE);
    assert_eq!(native["zone"], NATIVE);
    assert_ne!(
        uuid::Uuid::parse_str(shared["publication"].as_str().unwrap()).unwrap(),
        uuid::Uuid::parse_str(native["native_target"].as_str().unwrap()).unwrap()
    );
    let (ca, key) = generate_zone_ca("root").unwrap();
    let a = Member::with_data(home, data, id, &ca, &key);
    let [b, c] = ["b", "c"].map(|name| {
        let dir = home.join(name);
        let id = nexus_raft::raft::prepare_empty_node(&dir, None).unwrap();
        Member::with_data(home, dir, id, &ca, &key)
    });
    let zones = [ZONE, NATIVE];
    for peer in [&b, &c] {
        for zone in zones {
            common::declare_voter(&peer.identity, zone);
        }
    }
    let (plugins, trust) = common::plugins::signed_connector(home);
    let disk = home.join("disk");
    std::fs::create_dir(&disk).unwrap();
    let native_file = disk.join("ordinary-file");
    std::fs::write(&native_file, b"on native disk").unwrap();
    let driver = format!(
        "local-connector:disks:/work/files:{}",
        serde_json::json!({"local_root":disk})
    );
    let founder_options = [
        "--cluster-init",
        "sharedzone,disks",
        "--cluster-init-mount",
        "/work=sharedzone,/disk=disks",
        "--cluster-init-subtree",
        "/work/files=disks:/native",
    ];
    let founder_boot = || a.boot(&binary, &founder_options, &[], BUDGET);
    drop(founder_boot().await);
    let agent = a.mint_agent("mixed-reader");
    let _founder = founder_boot().await;
    let left = b.discover(&binary, &a, BUDGET).await;
    let _right = c.discover(&binary, &a, BUDGET).await;
    let seed = a.endpoint();
    let options = [
        "--peers",
        seed.trim_start_matches("https://"),
        "--mount-driver",
        &driver,
        "--plugin-dir",
        plugins.to_str().unwrap(),
    ];
    let config = [("NEXUS_LOCAL_TRUSTED_KEYS_DIR", trust.to_str().unwrap())];
    let source = || b.boot(&binary, &options, &config, BUDGET);
    let all = [&a, &b, &c].map(Member::endpoint);
    let tls = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(b.tls.clone())),
        ..Default::default()
    };
    let membership = |online: Vec<String>| {
        let all = &all;
        let tls = &tls;
        async move {
            for zone in zones {
                await_endpoints(
                    zone,
                    all.iter().cloned().collect(),
                    online.clone(),
                    tls.clone(),
                )
                .await;
            }
        }
    };
    membership(all.to_vec()).await;
    drop(left);
    membership(vec![a.endpoint(), c.endpoint()]).await;
    let mut exporter = source().await;
    exporter
        .wait_for_log("native mount registration confirmed", BUDGET)
        .await
        .unwrap();
    membership(all.to_vec()).await;
    let mut origin = b.connect_agent(&agent, BUDGET).await;
    let bytes = b"acknowledged replicated body";
    let ack = write(&mut origin, FILE, bytes).await;
    for member in [&a, &b, &c] {
        let mut client = member.connect_agent(&agent, BUDGET).await;
        verify(&mut client, FILE, &ack, bytes).await;
        for path in DISK_PATHS {
            assert_eq!(
                client
                    .read_file(path, "")
                    .await
                    .unwrap_or_else(|error| panic!("member {} reading {path}: {error}", member.id)),
                b"on native disk"
            );
        }
    }
    drop((origin, exporter));
    membership(vec![a.endpoint(), c.endpoint()]).await;
    for member in [&a, &c] {
        let mut client = member.connect_agent(&agent, BUDGET).await;
        verify(&mut client, FILE, &ack, bytes).await;
        for path in DISK_PATHS {
            let response = client
                .rpc()
                .read(ReadRequest {
                    path: path.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(
                response.is_error && response.content.is_empty(),
                "{response:?}"
            );
            let error: serde_json::Value = serde_json::from_slice(&response.error_payload).unwrap();
            assert_ne!(
                error["code"].as_i64().unwrap(),
                i64::from(contracts::RpcErrorCode::FileNotFound as i32),
                "{path}: {error}"
            );
        }
    }
    let revised = b"revision written by the surviving majority";
    let mut survivor = a.connect_agent(&agent, BUDGET).await;
    let updated = write(&mut survivor, FILE, revised).await;
    assert!(updated.gen > ack.gen);
    verify(
        &mut c.connect_agent(&agent, BUDGET).await,
        FILE,
        &updated,
        revised,
    )
    .await;
    std::fs::write(&native_file, b"disk edited while offline").unwrap();
    let mut returning = source().await;
    returning
        .wait_for_log("native mount registration confirmed", BUDGET)
        .await
        .unwrap();
    membership(all.to_vec()).await;
    for member in [&a, &b, &c] {
        let mut client = member.connect_agent(&agent, BUDGET).await;
        verify(&mut client, FILE, &updated, revised).await;
        for path in DISK_PATHS {
            assert_eq!(
                client.read_file(path, "").await.unwrap(),
                b"disk edited while offline",
                "{path}"
            );
        }
    }
}
