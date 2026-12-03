use super::workspace::set_mime;
use super::*;
use crate::raft::{file_versions::journal::Entry, RaftStorage, ZonePersistence};
use crate::zone_meta_store::files::ReplicatedFiles;
use kernel::meta_store::FileMetadata;
use raft::Storage;

const ZONE: &str = "shared-files";
const ALIAS: &str = "/docs";
const SUBTREE: &str = "/records";
const FILE: &str = "/docs/ledger";
const MOVED: &str = "/docs/moved-ledger";
const NESTED: &str = "/docs/moved-ledger/notes/first";

fn local_history(manager: &ZoneManager, owner: [u8; 16]) -> Vec<Entry> {
    let node = manager.get_zone(ZONE).unwrap().consensus_node();
    manager
        .runtime_handle()
        .block_on(node.with_state_machine(|sm| {
            sm.selected_file_view()
                .unwrap()
                .unwrap()
                .journal_entries(&owner)
                .unwrap()
        }))
}

#[test]
fn learner_recovers_active_file_history_from_a_compacted_leader() {
    // A fresh OS process owns each phase, including the disk and listener lifetimes.
    let root = tempfile::tempdir().unwrap();
    let disks = [
        tempfile::tempdir_in(root.path()).unwrap(),
        tempfile::tempdir_in(root.path()).unwrap(),
    ];
    member_credentials(ZONE, &disks);
    let listeners = [
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let addresses = listeners
        .each_ref()
        .map(|l| l.local_addr().unwrap().to_string());
    drop(listeners);
    let owner = uuid::Uuid::now_v7();
    for (phase, receipt) in [
        ("publish", "published.bin"),
        ("join", "joined.bin"),
        ("cold", "verified.txt"),
    ] {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                concat!(
                    "distributed_coordinator::tests::file_publication::learner_snapshot::",
                    "late_learner_process"
                ),
                "--nocapture",
            ])
            .env("NEXUS_SC_SNAPSHOT_THRESHOLD", "4")
            .env("NEXUS_TEST_FILE_ROOT", root.path())
            .env("NEXUS_TEST_FILE_FOUNDER", disks[0].path())
            .env("NEXUS_TEST_FILE_LEARNER", disks[1].path())
            .env("NEXUS_TEST_FILE_ADDRESSES", addresses.join(","))
            .env("NEXUS_TEST_FILE_OWNER", owner.to_string())
            .env("NEXUS_TEST_FILE_PHASE", phase)
            .status()
            .unwrap();
        assert!(
            child.success() && root.path().join(receipt).is_file(),
            "incomplete {phase} phase"
        );
    }
}

#[test]
#[ignore = "three separate process lifetimes in the learner snapshot test"]
fn late_learner_process() {
    use std::path::PathBuf;
    let root = PathBuf::from(std::env::var_os("NEXUS_TEST_FILE_ROOT").unwrap());
    let disks = ["NEXUS_TEST_FILE_FOUNDER", "NEXUS_TEST_FILE_LEARNER"]
        .map(|k| PathBuf::from(std::env::var_os(k).unwrap()));
    let addrs = std::env::var("NEXUS_TEST_FILE_ADDRESSES").unwrap();
    let addresses: Vec<_> = addrs.split(',').collect();
    let boot = |i: usize| {
        start(
            41 + i as u64,
            &disks[i],
            addresses[i],
            Some(member_tls_paths(&disks[i])),
        )
    };
    let phase = std::env::var("NEXUS_TEST_FILE_PHASE").unwrap();
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let owner = *uuid::Uuid::parse_str(&std::env::var("NEXUS_TEST_FILE_OWNER").unwrap())
        .unwrap()
        .as_bytes();
    let original = vec![0xa7; 320_123];
    let active: Vec<_> = (0..549_137).map(|i| (i % 241) as u8).collect();
    let baseline = root.join("published.bin");
    if phase == "publish" {
        let founder = boot(0);
        let zone = founder.create_zone(ZONE).unwrap();
        assert!(zone.wait_for_leader(DEADLINE));
        select_empty_zone(&founder, ZONE);
        founder
            .mount_subtree("root", ALIAS, ZONE, SUBTREE, false)
            .unwrap();
        let fs = mount_kernel(&founder, addresses[0], None);
        let node = zone.consensus_node();
        let rt = founder.runtime_handle();
        let old_id = fs
            .write(FILE, &ctx, &original, 0)
            .unwrap()
            .content_id
            .unwrap();
        assert!(matches!(
            rt.block_on(node.propose(Command::FileVersion(Operation::OpenParticipant(owner))))
                .unwrap(),
            CommandResult::Success
        ));
        let publisher = ReplicatedFiles(Arc::new(ZoneMetaStore::new_with_subtree(
            node.clone(),
            rt.clone(),
            ALIAS.into(),
            SUBTREE.into(),
        )));
        let tracked = publisher
            .replace_file(
                FileMetadata {
                    path: FILE.into(),
                    ..Default::default()
                },
                &active,
                0,
                Some(owner),
            )
            .unwrap();
        assert_eq!(
            tracked.previous.unwrap().content_id.as_deref(),
            Some(old_id.as_str())
        );
        let new_id = tracked.selected.content_id.unwrap();
        assert!(fs.sys_rename(FILE, MOVED, &ctx).unwrap().success);
        assert!(set_mime(&fs, &ctx, MOVED, "application/first"));
        let published = node.applied_index();
        let entries = local_history(&founder, owner);
        assert_eq!(entries.len(), 4);
        for _ in 0..12 {
            assert!(matches!(
                rt.block_on(node.propose(Command::Noop)).unwrap(),
                CommandResult::Success
            ));
        }
        founder.shutdown();
        std::fs::write(
            baseline,
            bincode::serialize(&(old_id, new_id, entries, published)).unwrap(),
        )
        .unwrap();
        return;
    }
    let (old_id, new_id, prefix, published): (String, String, Vec<Entry>, u64) =
        bincode::deserialize(&std::fs::read(baseline).unwrap()).unwrap();
    let raft_dir = |i: usize| ZonePersistence::open(&disks[i], ZONE).unwrap().raft_path();
    if phase == "join" {
        let earliest = RaftStorage::open(raft_dir(0))
            .unwrap()
            .first_index_impl()
            .unwrap();
        assert!(
            earliest > published,
            "the tracked publication must be beyond log replay"
        );
        assert!(!disks[1].join(ZONE).exists());
        let founder = boot(0);
        assert!(founder.get_zone(ZONE).unwrap().wait_for_leader(DEADLINE));
        let tail = {
            let learner = boot(1);
            let seed = NodeAddress::parse(&format!("41@{}", addresses[0]), true).unwrap();
            bootstrap_or_join_zone(
                &learner,
                ZONE,
                42,
                addresses[1],
                &[seed],
                false,
                Some(3),
                true,
            )
            .unwrap();
            let leader = founder.get_zone(ZONE).unwrap().consensus_node();
            let follower = learner.get_zone(ZONE).unwrap().consensus_node();
            let wait_for_apply = |index| {
                learner
                    .runtime_handle()
                    .block_on(follower.await_applied(index, tokio::time::Instant::now() + DEADLINE))
                    .expect("learner applies the leader's committed index");
            };
            wait_for_apply(leader.commit_index());
            assert_eq!(leader.voters(), vec![41]);
            assert!(founder
                .runtime_handle()
                .block_on(leader.membership())
                .unwrap()
                .is_learner(42));
            assert_eq!(local_history(&learner, owner), prefix);
            let view = learner.runtime_handle().block_on(
                follower.with_state_machine(|sm| sm.selected_file_view().unwrap().unwrap()),
            );
            assert_eq!(view.file_body(&old_id, 0, None).unwrap(), original);
            assert_eq!(view.file_body(&new_id, 0, None).unwrap(), active);
            drop(view);
            learner
                .mount_subtree("root", ALIAS, ZONE, SUBTREE, false)
                .unwrap();
            let client = mount_kernel(&learner, addresses[1], None);
            assert!(client.try_stat(FILE, "root").unwrap().is_none());
            assert_eq!(
                client.read(MOVED, &ctx, 0, 0).unwrap().data.unwrap(),
                active
            );
            let publisher = mount_kernel(&founder, addresses[0], None);
            let append = publisher
                .write(MOVED, &ctx, b"post-snapshot revision", 0)
                .unwrap();
            assert_eq!(append.old_content_id.as_deref(), Some(new_id.as_str()));
            wait_for_apply(leader.applied_index());
            assert!(client.sys_rename(MOVED, FILE, &ctx).unwrap().success);
            assert!(set_mime(&client, &ctx, FILE, "application/returned"));
            client
                .write(NESTED, &ctx, b"nested after restore", 0)
                .unwrap();
            let tail = local_history(&founder, owner);
            assert_eq!(tail.len(), 9);
            assert_eq!(tail[..prefix.len()], prefix);
            assert_eq!(
                tail.iter()
                    .map(|e| e.event)
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                9
            );
            wait_for_apply(leader.applied_index());
            assert_eq!(local_history(&learner, owner), tail);
            for fs in [&publisher, &client] {
                assert_eq!(
                    fs.read(NESTED, &ctx, 0, 0).unwrap().data.unwrap(),
                    b"nested after restore"
                );
                assert_eq!(
                    fs.read(FILE, &ctx, 0, 0).unwrap().data.unwrap(),
                    b"post-snapshot revision"
                );
            }
            learner.shutdown();
            tail
        };
        founder.shutdown();
        std::fs::write(
            root.join("joined.bin"),
            bincode::serialize(&(earliest, tail)).unwrap(),
        )
        .unwrap();
        return;
    }
    assert_eq!(phase, "cold");
    let (earliest, tail): (u64, Vec<Entry>) =
        bincode::deserialize(&std::fs::read(root.join("joined.bin")).unwrap()).unwrap();
    let installed = RaftStorage::open(raft_dir(1))
        .unwrap()
        .snapshot(0, 42)
        .unwrap();
    assert!(installed.get_metadata().index >= published);
    assert_eq!(installed.get_metadata().get_conf_state().voters, vec![41]);
    assert_eq!(installed.get_metadata().get_conf_state().learners, vec![42]);
    let cold = boot(1);
    assert_eq!(local_history(&cold, owner), tail);
    let replica = cold.get_zone(ZONE).unwrap().consensus_node();
    let view = cold
        .runtime_handle()
        .block_on(replica.with_state_machine(|sm| sm.selected_file_view().unwrap().unwrap()));
    assert!(view.metadata("/records/moved-ledger").unwrap().is_none());
    let raw = view.metadata("/records/ledger").unwrap().unwrap();
    let selected: crate::transport::proto::nexus::core::FileMetadata =
        prost::Message::decode(raw.as_slice()).unwrap();
    assert_eq!(
        view.file_body(&selected.content_id, 0, None).unwrap(),
        b"post-snapshot revision"
    );
    assert_eq!(selected.mime_type, "application/returned");
    let raw = view
        .metadata("/records/moved-ledger/notes/first")
        .unwrap()
        .unwrap();
    let nested: crate::transport::proto::nexus::core::FileMetadata =
        prost::Message::decode(raw.as_slice()).unwrap();
    assert_eq!(
        view.file_body(&nested.content_id, 0, None).unwrap(),
        b"nested after restore"
    );
    assert_eq!(tail.last().unwrap().after.as_deref(), Some(raw.as_slice()));
    assert_eq!(view.file_body(&new_id, 0, None).unwrap(), active);
    assert_eq!(view.file_body(&old_id, 0, None).unwrap(), original);
    drop(view);
    cold.shutdown();
    let report = format!("published index {published}, first retained on founder {earliest}, stored snapshot on learner {}, cold journal events {}",installed.get_metadata().index,tail.len());
    eprintln!("{report}");
    std::fs::write(root.join("verified.txt"), report).unwrap();
}
