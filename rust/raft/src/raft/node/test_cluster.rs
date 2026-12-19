use super::{RaftConfig, RaftMsg, ZoneConsensus, ZoneConsensusDriver};
use crate::raft::state_machine::FullStateMachine;
use crate::raft::storage::{LogWrite, RaftStorage, StorageUpgrade};
use crate::raft::Command;
use crate::storage::RedbStore;
use raft::eraftpb::{ConfState, Entry, Message};
use redb::backends::FileBackend;
use redb::StorageBackend;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tempfile::TempDir;

/// File of the state-machine store inside a node's directory.
const STATE_FILE: &str = "sm";

pub(super) type Driver = ZoneConsensusDriver<FullStateMachine>;

pub(super) fn poll<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    // A manual observation should report the channel's state even after
    // other actors have spent this task's cooperative polling budget.
    Pin::new(&mut tokio::task::unconstrained(future)).poll(&mut Context::from_waker(Waker::noop()))
}

pub(super) fn node(id: u64, voters: &[u64]) -> (ZoneConsensus<FullStateMachine>, Driver, TempDir) {
    let dir = TempDir::new().unwrap();
    let (handle, driver) = open_node(id, voters, dir.path());
    (handle, driver, dir)
}

pub(super) fn open_node(
    id: u64,
    voters: &[u64],
    directory: &std::path::Path,
) -> (ZoneConsensus<FullStateMachine>, Driver) {
    open_governed(id, voters, directory, StorageUpgrade::allowed())
}

/// A node whose store may leave the released format when `upgrade` allows it.
pub(super) fn open_governed(
    id: u64,
    voters: &[u64],
    directory: &std::path::Path,
    upgrade: StorageUpgrade,
) -> (ZoneConsensus<FullStateMachine>, Driver) {
    let storage = RaftStorage::open(directory).unwrap().governed_by(upgrade);
    let store = RedbStore::open(directory.join(STATE_FILE)).unwrap();
    start(id, voters, storage, &store)
}

fn start(
    id: u64,
    voters: &[u64],
    storage: RaftStorage,
    store: &RedbStore,
) -> (ZoneConsensus<FullStateMachine>, Driver) {
    if !voters.is_empty() {
        storage
            .write(LogWrite::conf_state(&ConfState {
                voters: voters.to_vec(),
                ..Default::default()
            }))
            .unwrap();
    }
    let state_machine = FullStateMachine::new(store).unwrap();
    let config = RaftConfig {
        id,
        skip_bootstrap: !voters.is_empty(),
        // Elections are explicitly driven through the public handle.
        tick_interval: Duration::from_secs(3600),
        ..Default::default()
    };
    ZoneConsensus::new(config, storage, state_machine, None).unwrap()
}

/// A node as [`open_node`] opens it, over files that count their flushes.
pub(super) fn counted_node(
    id: u64,
    voters: &[u64],
    directory: &Path,
) -> (ZoneConsensus<FullStateMachine>, Driver, Disk) {
    let (disk, storage, store) = Disk::open(directory);
    let (handle, driver) = start(id, voters, storage, &store);
    (handle, driver, disk)
}

/// The two files of one node as redb reaches them: the flushes each
/// completed, a flush made to fail, and an image of both files after every
/// flush, which is what a power cut at that moment leaves.
#[derive(Clone, Default)]
pub(super) struct Disk(Arc<DiskState>);

#[derive(Default)]
struct DiskState {
    files: Mutex<Vec<(PathBuf, Weak<FileBackend>)>>,
    flushed: [AtomicUsize; 2],
    asked: AtomicUsize,
    failing: AtomicUsize,
    images: Mutex<Option<(PathBuf, usize)>>,
}

impl Disk {
    /// Open the log store and the state-machine store of `directory`.
    pub(super) fn open(directory: &Path) -> (Self, RaftStorage, RedbStore) {
        let disk = Self::default();
        let paths = [
            RaftStorage::database_path(directory),
            directory.join(STATE_FILE),
        ];
        let [log, state] = [0, 1].map(|store| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&paths[store])
                .unwrap();
            let file = Arc::new(FileBackend::new(file).unwrap());
            let name = PathBuf::from(paths[store].file_name().unwrap());
            disk.0
                .files
                .lock()
                .unwrap()
                .push((name, Arc::downgrade(&file)));
            let counted = Counted {
                file,
                store,
                disk: disk.clone(),
            };
            RedbStore::from_locked_backend(&paths[store], counted).unwrap()
        });
        (disk, RaftStorage::new(log).unwrap(), state)
    }

    /// Flushes completed so far by the log store and by the state-machine
    /// store.
    pub(super) fn flushes(&self) -> (usize, usize) {
        (
            self.0.flushed[0].load(Ordering::SeqCst),
            self.0.flushed[1].load(Ordering::SeqCst),
        )
    }

    /// Fail the flush that is the `nth` from now, counted from one across
    /// both stores.
    pub(super) fn fail_flush(&self, nth: usize) {
        let asked = self.0.asked.load(Ordering::SeqCst);
        self.0.failing.store(asked + nth, Ordering::SeqCst);
    }

    /// From now on, copy both files into `directory/<n>` after the `n`th
    /// completed flush, counted from one. Each copy opens as a node directory.
    pub(super) fn record_images(&self, directory: &Path) {
        *self.0.images.lock().unwrap() = Some((directory.to_owned(), 0));
    }

    /// Images recorded so far.
    pub(super) fn images(&self) -> usize {
        self.0
            .images
            .lock()
            .unwrap()
            .as_ref()
            .map_or(0, |(_, taken)| *taken)
    }

    fn image(&self) {
        let mut images = self.0.images.lock().unwrap();
        let Some((directory, taken)) = images.as_mut() else {
            return;
        };
        // A store being closed flushes once more; a node has an image only
        // while both of its files are open.
        let files: Option<Vec<_>> = self
            .0
            .files
            .lock()
            .unwrap()
            .iter()
            .map(|(name, file)| file.upgrade().map(|file| (name.clone(), file)))
            .collect();
        let Some(files) = files else {
            return;
        };
        *taken += 1;
        let target = directory.join(taken.to_string());
        std::fs::create_dir_all(&target).unwrap();
        for (name, file) in files {
            let mut bytes = vec![0; usize::try_from(file.len().unwrap()).unwrap()];
            file.read(0, &mut bytes).unwrap();
            std::fs::write(target.join(name), bytes).unwrap();
        }
    }
}

struct Counted {
    file: Arc<FileBackend>,
    store: usize,
    disk: Disk,
}

impl std::fmt::Debug for Counted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Counted")
            .field("store", &self.store)
            .finish()
    }
}

impl StorageBackend for Counted {
    fn len(&self) -> std::io::Result<u64> {
        self.file.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
        self.file.read(offset, out)
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.file.set_len(len)
    }

    fn sync_data(&self) -> std::io::Result<()> {
        let state = &self.disk.0;
        let asked = state.asked.fetch_add(1, Ordering::SeqCst) + 1;
        if state.failing.load(Ordering::SeqCst) == asked {
            return Err(std::io::Error::other("injected flush failure"));
        }
        self.file.sync_data()?;
        state.flushed[self.store].fetch_add(1, Ordering::SeqCst);
        self.disk.image();
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.file.write(offset, data)
    }

    fn close(&self) -> std::io::Result<()> {
        self.file.close()
    }
}

pub(super) fn campaign(handle: &ZoneConsensus<FullStateMachine>, driver: &mut Driver) {
    let mut request = Box::pin(handle.campaign());
    assert!(poll(&mut request).is_pending());
    driver.process_messages();
    let outcome = poll(&mut request);
    assert!(matches!(outcome, Poll::Ready(Ok(()))), "{outcome:?}");
}

pub(super) struct Cluster {
    pub(super) handles: Vec<ZoneConsensus<FullStateMachine>>,
    pub(super) drivers: Vec<Driver>,
    pub(super) _dirs: Vec<TempDir>,
}

impl Cluster {
    pub(super) fn new() -> Self {
        Self::with_voters(&[1, 2, 3])
    }

    pub(super) fn with_voters(voters: &[u64]) -> Self {
        let mut cluster = Self {
            handles: Vec::new(),
            drivers: Vec::new(),
            _dirs: Vec::new(),
        };
        for id in 1..=3 {
            let (handle, driver, dir) = node(id, voters);
            cluster.handles.push(handle);
            cluster.drivers.push(driver);
            cluster._dirs.push(dir);
        }
        cluster
    }

    pub(super) async fn round(&mut self, mut deliver: impl FnMut(&Message) -> bool) {
        let mut outgoing = Vec::new();
        for driver in &mut self.drivers {
            driver.process_messages();
            outgoing.extend(driver.advance().await.unwrap());
        }
        for msg in outgoing {
            if deliver(&msg) {
                self.handles[msg.to as usize - 1]
                    .msg_tx
                    .try_send(RaftMsg::Step { msg })
                    .unwrap();
            }
        }
    }

    pub(super) async fn elect(&mut self, candidate: usize) {
        campaign(&self.handles[candidate], &mut self.drivers[candidate]);
        for _ in 0..12 {
            self.round(|_| true).await;
        }
        assert!(self.handles[candidate].is_leader());
        assert!(self
            .drivers
            .iter()
            .all(|driver| driver.raw_node.raft.commit_to_current_term()));
    }
}

/// What one round cost a member and did for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Cost {
    /// Flushes of the log store.
    pub(super) log: usize,
    /// Flushes of the state-machine store.
    pub(super) state: usize,
    /// Entries the round added to the log.
    pub(super) appended: u64,
    /// Entries the round applied.
    pub(super) applied: usize,
}

pub(super) const IDLE: Cost = Cost {
    log: 0,
    state: 0,
    appended: 0,
    applied: 0,
};

/// A node over files that count their flushes.
pub(super) struct Member {
    pub(super) handle: ZoneConsensus<FullStateMachine>,
    pub(super) driver: Driver,
    pub(super) disk: Disk,
    /// Every entry the member's log was given, by index.
    pub(super) history: BTreeMap<u64, Entry>,
    pub(super) directory: TempDir,
}

impl Member {
    pub(super) fn new(id: u64, voters: &[u64]) -> Self {
        let directory = TempDir::new().unwrap();
        let (handle, driver, disk) = counted_node(id, voters, directory.path());
        Self {
            handle,
            driver,
            disk,
            history: BTreeMap::new(),
            directory,
        }
    }

    /// A member that is its own quorum, elected and with nothing left to do.
    pub(super) async fn sole_leader() -> Self {
        let mut member = Self::new(1, &[1]);
        campaign(&member.handle, &mut member.driver);
        for _ in 0..8 {
            member.round().await;
        }
        assert!(member.handle.is_leader());
        assert_eq!(member.round().await.0, IDLE);
        member
    }

    /// One round: what it cost at the files, which is what the round
    /// reports of itself, and the messages it sends.
    pub(super) async fn round(&mut self) -> (Cost, Vec<Message>) {
        self.take_messages();
        let flushed = self.disk.flushes();
        let last = self.handle.last_index();
        let messages = self.driver.advance().await.unwrap();
        let now = self.disk.flushes();
        let report = self.driver.round();
        let cost = Cost {
            log: now.0 - flushed.0,
            state: now.1 - flushed.1,
            appended: self.handle.last_index() - last,
            applied: report.applied,
        };
        assert_eq!(
            (report.log_commits, report.state_commits),
            (cost.log as u64, cost.state as u64),
            "the round reports the commits of each store"
        );
        (cost, messages)
    }

    /// Hand the driver what was sent to it and note the entries that gives
    /// its log.
    pub(super) fn take_messages(&mut self) {
        self.driver.process_messages();
        for entry in self.driver.raw_node.raft.raft_log.unstable_entries() {
            self.history.insert(entry.index, entry.clone());
        }
    }
}

/// Three members that exchange what they send.
pub(super) struct Zone {
    pub(super) members: Vec<Member>,
}

impl Zone {
    /// Three voters, the first of them elected, with nothing left to do.
    pub(super) async fn elected() -> Self {
        let mut zone = Self {
            members: (1..=3).map(|id| Member::new(id, &[1, 2, 3])).collect(),
        };
        let leader = &mut zone.members[0];
        campaign(&leader.handle, &mut leader.driver);
        for _ in 0..12 {
            zone.round(|_| true).await;
        }
        assert!(zone.members[0].handle.is_leader());
        assert_eq!(zone.round(|_| true).await, [IDLE; 3]);
        zone
    }

    /// One round of every member, then the delivery of what they sent.
    pub(super) async fn round(&mut self, mut deliver: impl FnMut(&Message) -> bool) -> Vec<Cost> {
        let mut costs = Vec::new();
        let mut outgoing = Vec::new();
        for member in &mut self.members {
            let (cost, messages) = member.round().await;
            costs.push(cost);
            outgoing.extend(messages);
        }
        for msg in outgoing {
            if deliver(&msg) {
                self.members[msg.to as usize - 1]
                    .handle
                    .msg_tx
                    .try_send(RaftMsg::Step { msg })
                    .unwrap();
            }
        }
        costs
    }
}

pub(super) fn write(key: &str) -> Command {
    Command::SetMetadata {
        key: key.into(),
        value: key.as_bytes().to_vec(),
    }
}
