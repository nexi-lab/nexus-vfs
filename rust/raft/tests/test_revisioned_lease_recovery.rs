#![cfg(all(feature = "grpc", has_protos))]

use contracts::lock_state::AppliedLease;
use contracts::lock_state::CommittedLockState;
use kernel::kernel::Kernel;
use nexus_raft::federation::DistributedLocks;
use nexus_raft::raft::{
    Command, FullStateMachine, MembershipPolicy, RaftConfig, RaftStorage, StateMachine,
    ZoneConsensus, ZoneConsensusDriver,
};
use nexus_raft::storage::RedbStore;
use raft::eraftpb::Snapshot;
use std::{collections::HashMap, num::NonZeroU64};
use std::{path::Path, sync::Arc, time::Duration};

type LeaseImage = (
    HashMap<String, Vec<u8>>,
    HashMap<String, Vec<u8>>,
    HashMap<String, Vec<u8>>,
    CommittedLockState,
    u64,
);

fn committed_image() -> Snapshot {
    let mut grants = CommittedLockState::default();
    grants.acquire_committed(
        "/seat",
        "holder",
        1,
        "worker",
        100,
        AppliedLease {
            revision: NonZeroU64::new(1).unwrap(),
            duration_secs: 30,
        },
    );
    assert!(grants.extend_committed(
        "/seat",
        "holder",
        101,
        AppliedLease {
            revision: NonZeroU64::new(2).unwrap(),
            duration_secs: 10
        }
    ));
    let values: LeaseImage = (HashMap::new(), HashMap::new(), HashMap::new(), grants, 2);
    let mut bytes = Vec::from(u64::MAX.to_le_bytes());
    bytes.extend_from_slice(b"NXLEASE1");
    bincode::serialize_into(&mut bytes, &values).unwrap();
    let mut image = Snapshot::default();
    image.mut_metadata().index = 2;
    image.mut_metadata().term = 1;
    image.mut_metadata().mut_conf_state().voters = vec![1];
    image.data = bytes.into();
    image
}

fn open(
    dir: &Path,
    policy: MembershipPolicy,
) -> nexus_raft::raft::Result<(
    ZoneConsensus<FullStateMachine>,
    ZoneConsensusDriver<FullStateMachine>,
)> {
    let store = RedbStore::open(dir.join("state"))?;
    let disk = RaftStorage::open(dir.join("raft"))?;
    let state = FullStateMachine::new(&store)?;
    let config = RaftConfig {
        id: 1,
        membership_policy: policy,
        tick_interval: Duration::from_millis(10),
        ..Default::default()
    };
    ZoneConsensus::new(config, disk, state, None)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kernel_renewal_uses_the_original_revisioned_table_across_cold_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let image = committed_image();
    let disk = RaftStorage::open(path.join("raft")).unwrap();
    disk.apply_snapshot(&image).unwrap();
    drop(disk);
    assert!(open(path, MembershipPolicy::FixedLocal)
        .err()
        .unwrap()
        .to_string()
        .contains("admitted advisory lease reader"));
    let disk = RaftStorage::open(path.join("raft")).unwrap();
    disk.prepare_advisory_lease_reader().unwrap();
    drop(disk);
    assert!(open(path, MembershipPolicy::Managed)
        .err()
        .unwrap()
        .to_string()
        .contains("admitted advisory lease reader"));

    let (node, mut driver) = open(path, MembershipPolicy::FixedLocal).unwrap();
    let shared = node.advisory_view();
    let before = shared.get_lock("/seat").unwrap().holders.remove(0);
    assert_eq!((before.acquired_at, before.expires_at), (100, 111));
    let (shutdown, mut stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(5));
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = interval.tick() => { driver.process_messages(); driver.advance().await.unwrap(); }
            }
        }
    });
    node.campaign().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !node.is_leader() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let backend = DistributedLocks::new(node.clone(), tokio::runtime::Handle::current());
    tokio::task::spawn_blocking(move || {
        let kernel = Kernel::new();
        assert!(kernel.lock_manager_arc().install_locks(Arc::new(backend)));
        assert!(kernel
            .sys_lock("/seat", "", 1, 10, "contender")
            .unwrap()
            .is_none());
        assert_eq!(
            kernel
                .sys_lock("/seat", "holder", 1, 60, "worker")
                .unwrap()
                .as_deref(),
            Some("holder")
        );
        assert_eq!(
            kernel
                .lock_manager_arc()
                .get_lock_info("/seat")
                .unwrap()
                .holders[0]
                .acquired_at_secs,
            100
        );
    })
    .await
    .unwrap();
    // Persist a later metadata watermark. The lease suffix must still replay.
    node.propose(Command::SetMetadata {
        key: "/after-renewal".into(),
        value: vec![7],
    })
    .await
    .unwrap();
    let facts = node.with_state_machine(|s| s.snapshot().unwrap()).await;
    assert!(facts.starts_with(&image.data[..16]));
    let (_, _, _, table, _): LeaseImage = bincode::deserialize(&facts[16..]).unwrap();
    let promise = table.locks["/seat"].holders[0].lease.unwrap();
    assert!(promise.revision.get() > 2);
    assert_eq!(promise.duration_secs, 60);
    shutdown.send(()).unwrap();
    task.await.unwrap();
    drop((node, shared));
    let (reopened, _driver) = open(path, MembershipPolicy::FixedLocal).unwrap();
    let after = reopened.with_state_machine(|s| s.snapshot().unwrap()).await;
    let (_, _, _, recovered, _): LeaseImage = bincode::deserialize(&after[16..]).unwrap();
    assert_eq!(recovered.locks, table.locks);
    let mark = reopened
        .with_state_machine(|s| s.get_metadata("/after-renewal").unwrap())
        .await;
    assert_eq!(mark, Some(vec![7]));
}
