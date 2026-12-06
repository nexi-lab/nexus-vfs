//! Ordinary authenticated file I/O after losing the writing daemon, then
//! restarting its surviving majority from disk. The fixture selects an empty
//! publication on the founder through Raft before admitting the other members.
//! Set `NEXUS_BENCH_CLUSTER_BINARY` to exercise a separately built daemon.
use super::{await_endpoints, common, BUDGET, ZONE};
use kernel::kernel::vfs_proto::{ReadRequest, WriteRequest, WriteResponse};
use nexus_raft::{
    raft::{
        file_publication_trials::{ImportManifest, Operation},
        Command, CommandResult,
    },
    transport::{generate_zone_ca, ClientConfig},
    TlsFiles, ZoneManager,
};

#[path = "../common/raft_member.rs"]
mod raft_member;
use raft_member::Member;

const FILE: &str = "/agents/ordinary-file";

async fn select_files(founder: &Member) {
    let data = founder.data.clone();
    let id = founder.id;
    tokio::task::spawn_blocking(move || {
        let tls = data.join("tls");
        let manager = ZoneManager::with_node_id(
            "founder",
            id,
            data.to_str().unwrap(),
            vec![],
            "127.0.0.1:0",
            Some(TlsFiles {
                cert_path: tls.join("node.pem"),
                key_path: tls.join("node-key.pem"),
                ca_path: tls.join("ca.pem"),
                ca_key_path: None,
                join_token_hash: None,
            }),
            None,
            None,
        )
        .unwrap();
        let zone = manager.get_zone(ZONE).unwrap();
        assert!(zone.wait_for_leader(BUDGET));
        let node = zone.consensus_node();
        manager.runtime_handle().block_on(async {
            assert!(matches!(
                node.enable_file_format().await.unwrap(),
                CommandResult::Success
            ));
            let select = Operation::activate_publication(ImportManifest::default().digest());
            assert!(matches!(
                node.propose(Command::FileVersion(select)).await.unwrap(),
                CommandResult::Success
            ));
        });
        manager.shutdown();
    })
    .await
    .unwrap();
}

async fn write(client: &mut common::Vfs, bytes: &[u8]) -> WriteResponse {
    let ack = client
        .rpc()
        .write(WriteRequest {
            path: FILE.into(),
            content: bytes.to_vec(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !ack.is_error,
        "{}",
        String::from_utf8_lossy(&ack.error_payload)
    );
    assert_eq!(ack.size, bytes.len() as i64);
    assert!(!ack.content_id.is_empty());
    ack
}

async fn verify(client: &mut common::Vfs, ack: &WriteResponse, bytes: &[u8]) {
    let read = client
        .rpc()
        .read(ReadRequest {
            path: FILE.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !read.is_error,
        "{}",
        String::from_utf8_lossy(&read.error_payload)
    );
    assert_eq!(read.size, ack.size);
    assert_eq!(read.gen, ack.gen);
    assert_eq!(read.content_id, ack.content_id);
    assert_eq!(read.content.len(), bytes.len());
    assert!(
        read.content == bytes,
        "regular file returned different bytes"
    );
    let stat = client.stat(FILE, "").await.unwrap();
    assert!(
        stat.found && !stat.is_error,
        "{}",
        String::from_utf8_lossy(&stat.error_payload)
    );
    assert_eq!(stat.zone_id, ZONE);
    assert_eq!(stat.gen, ack.gen);
    assert_eq!(stat.content_id, ack.content_id);
    assert_eq!(stat.size, ack.size);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn acknowledged_regular_file_survives_writer_loss_and_cold_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let binary =
        std::env::var("NEXUS_BENCH_CLUSTER_BINARY").unwrap_or_else(|_| common::bin().into());
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [1, 2, 3].map(|id| Member::new(tmp.path(), id, &ca, &key));
    for member in [&b, &c] {
        common::declare_voter(&member.identity, ZONE);
    }
    drop(a.start(&binary, ZONE, BUDGET).await);
    select_files(&a).await;
    let agent = a.mint_agent("file-reader");
    let writer = a.start(&binary, ZONE, BUDGET).await;
    let left = b.discover(&binary, &a, BUDGET).await;
    let right = c.discover(&binary, &a, BUDGET).await;
    let all = [&a, &b, &c].map(Member::endpoint);
    let expected = all.iter().cloned().collect();
    let config = ClientConfig {
        tls: lib::transport_primitives::SharedTlsConfig::new(Some(b.tls.clone())),
        ..Default::default()
    };
    let original = await_endpoints(expected, all.to_vec(), config.clone()).await;
    assert_eq!(original.leader, a.id);
    let pair = vec![b.endpoint(), c.endpoint()];
    let check_majority =
        || await_endpoints(all.iter().cloned().collect(), pair.clone(), config.clone());

    let mut origin = a.connect_agent(&agent, BUDGET).await;
    let first = write(&mut origin, b"superseded").await;
    let bytes = (0..131_073).map(|v| (v % 251) as u8).collect::<Vec<_>>();
    let ack = write(&mut origin, &bytes).await;
    assert!(ack.gen > first.gen);
    drop(writer);
    drop(origin);
    let warm = check_majority().await;
    assert_eq!(warm.members, original.members);
    assert!(warm.term > original.term);

    let mut reader = b.connect_agent(&agent, BUDGET).await;
    let mut peer = c.connect_agent(&agent, BUDGET).await;
    tokio::join!(
        verify(&mut reader, &ack, &bytes),
        verify(&mut peer, &ack, &bytes)
    );
    drop((left, right, reader, peer));
    let (_left, _right) = tokio::join!(
        b.discover(&binary, &a, BUDGET),
        c.discover(&binary, &a, BUDGET)
    );
    let cold = check_majority().await;
    assert_eq!(cold.members, original.members);
    assert!(cold.term > warm.term);
    let mut reader = b.connect_agent(&agent, BUDGET).await;
    let mut peer = c.connect_agent(&agent, BUDGET).await;
    tokio::join!(
        verify(&mut reader, &ack, &bytes),
        verify(&mut peer, &ack, &bytes)
    );
    let next = b"next version from a surviving writer";
    let next_ack = write(&mut peer, next).await;
    assert!(next_ack.gen > ack.gen);
    verify(&mut reader, &next_ack, next).await;
}
