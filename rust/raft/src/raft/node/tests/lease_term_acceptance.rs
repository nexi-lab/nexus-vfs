//! Single-resource executable design driven by real Raft messages and storage.
//! The envelope is private to this test state machine. Production never accepts it.
use super::{
    test_cluster::poll, Command, CommandResult, RaftConfig, RaftMsg, RaftStorage, StateMachine,
    ZoneConsensus, ZoneConsensusDriver,
};
use crate::raft::Result;
use raft::{eraftpb::ConfState, Storage};
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::sync::oneshot;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Grant {
    holder: u64,
    revision: u64,
    duration: u64,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Action {
    Acquire(u64, u64),
    Renew(u64, u64),
    Expire(u64),
    Release(u64),
}
impl Action {
    fn command(self) -> Command {
        Command::SetMetadata {
            key: "/lease-fixture".into(),
            value: bincode::serialize(&self).unwrap(),
        }
    }
}
struct Machine {
    grant: Option<Grant>,
    index: u64,
    ticks: Arc<AtomicU64>,
    applied_at: Option<u64>,
}
impl StateMachine for Machine {
    fn last_applied_index(&self) -> u64 {
        self.index
    }
    fn apply(&mut self, index: u64, c: &Command) -> Result<CommandResult> {
        self.index = index;
        let (key, value) = match c {
            Command::Noop => return Ok(CommandResult::Success),
            Command::SetMetadata { key, value } => (key, value),
            _ => panic!("unexpected fixture command {c:?}"),
        };
        assert_eq!(key, "/lease-fixture");
        let a: Action = bincode::deserialize(value)?;
        match a {
            Action::Acquire(holder, duration) if self.grant.is_none() => {
                self.grant = Some(Grant {
                    holder,
                    revision: index,
                    duration,
                });
            }
            Action::Renew(holder, duration) if self.grant.is_some_and(|g| g.holder == holder) => {
                self.grant = Some(Grant {
                    holder,
                    revision: index,
                    duration,
                });
            }
            Action::Expire(revision) if self.grant.is_some_and(|g| g.revision == revision) => {
                self.grant = None;
            }
            Action::Release(holder) if self.grant.is_some_and(|g| g.holder == holder) => {
                self.grant = None;
            }
            _ => return Ok(CommandResult::Error("conflict".into())),
        }
        self.applied_at = self.grant.map(|_| self.ticks.load(Ordering::Relaxed));
        Ok(CommandResult::Success)
    }
    fn snapshot(&self) -> Result<Vec<u8>> {
        Ok(bincode::serialize(&(self.index, self.grant))?)
    }
    fn restore_snapshot(&mut self, bytes: &[u8]) -> Result<()> {
        (self.index, self.grant) = bincode::deserialize(bytes)?;
        self.applied_at = None;
        Ok(())
    }
}
type Driver = ZoneConsensusDriver<Machine>;
type Reply = oneshot::Receiver<Result<CommandResult>>;
struct Group {
    dirs: Vec<TempDir>,
    handles: Vec<ZoneConsensus<Machine>>,
    drivers: Vec<Driver>,
    ticks: Arc<AtomicU64>,
}
impl Group {
    fn new() -> Self {
        let mut s = Self {
            dirs: (0..3).map(|_| TempDir::new().unwrap()).collect(),
            handles: vec![],
            drivers: vec![],
            ticks: Arc::default(),
        };
        s.open(true);
        s
    }
    fn open(&mut self, fresh: bool) {
        self.handles.clear();
        self.drivers.clear();
        for (i, d) in self.dirs.iter().enumerate() {
            let store = RaftStorage::open(d.path()).unwrap();
            if fresh {
                store
                    .set_conf_state(&ConfState {
                        voters: vec![1, 2, 3],
                        ..Default::default()
                    })
                    .unwrap();
            }
            let config = RaftConfig {
                id: i as u64 + 1,
                skip_bootstrap: true,
                tick_interval: Duration::from_secs(3600),
                ..Default::default()
            };
            let machine = Machine {
                index: 0,
                grant: None,
                ticks: self.ticks.clone(),
                applied_at: None,
            };
            let (handle, mut driver) = ZoneConsensus::new(config, store, machine, None).unwrap();
            driver.set_snapshot_threshold(1);
            self.drivers.push(driver);
            self.handles.push(handle);
        }
    }
    async fn round(&mut self) {
        self.route(|_| true).await;
    }
    async fn route(&mut self, deliver: impl Fn(&raft::eraftpb::Message) -> bool) {
        let mut outgoing = vec![];
        for d in &mut self.drivers {
            d.process_messages();
            outgoing.extend(d.advance().await.unwrap());
        }
        for m in outgoing {
            if deliver(&m) {
                self.handles[m.to as usize - 1]
                    .msg_tx
                    .try_send(RaftMsg::Step { msg: m })
                    .unwrap();
            }
        }
    }
    async fn drain(&mut self) {
        for _ in 0..12 {
            self.round().await;
        }
    }
    async fn elect(&mut self, n: usize) {
        let h = self.handles[n].clone();
        let mut p = Box::pin(h.campaign());
        assert!(poll(&mut p).is_pending());
        self.drivers[n].process_messages();
        p.await.unwrap();
        self.drain().await;
        assert!(self.handles[n].is_leader());
    }
    fn at(&self, t: u64) {
        assert!(self.ticks.fetch_max(t, Ordering::Relaxed) <= t);
    }
    fn submit(&self, n: usize, a: Action) -> Reply {
        self.handles[n].submit_to_channel(&a.command()).unwrap()
    }
    async fn apply(&mut self, n: usize, a: Action) -> CommandResult {
        let p = self.submit(n, a);
        self.drain().await;
        p.await.unwrap().unwrap()
    }
    async fn state(&self, n: usize) -> (Option<Grant>, Option<u64>) {
        self.handles[n]
            .with_state_machine(|s| (s.grant, s.applied_at))
            .await
    }
}
#[derive(Clone)]
struct Ticket {
    incarnation: Arc<()>,
    term: u64,
    revision: u64,
    due: u64,
}
#[derive(Clone)]
struct Serving {
    incarnation: Arc<()>,
    term: u64,
    active_at: u64,
    barrier: u64,
}
impl Serving {
    fn observe(cached: &mut Option<Self>, d: &Driver, now: u64) -> Option<Self> {
        if let Some(current) = cached.as_ref() {
            if current.matches(d) {
                return Some(current.clone());
            }
        }
        *cached = Self::enter(d, now);
        cached.clone()
    }
    fn matches(&self, d: &Driver) -> bool {
        !d.failed
            && d.is_leader()
            && self.term == d.raw_node.raft.term
            && Arc::ptr_eq(&self.incarnation, &d.incarnation)
    }
    fn enter(d: &Driver, now: u64) -> Option<Self> {
        let raft = &d.raw_node.raft;
        let log = &raft.raft_log;
        if d.failed
            || !d.is_leader()
            || log.applied == 0
            || log.term(log.applied).ok() != Some(raft.term)
        {
            return None;
        }
        Some(Self {
            incarnation: Arc::clone(&d.incarnation),
            term: raft.term,
            active_at: now,
            barrier: log.applied,
        })
    }
    fn ticket(&self, g: Grant, applied_at: Option<u64>) -> Ticket {
        let start = if g.revision <= self.barrier {
            self.active_at
        } else {
            applied_at.expect("new grant applied in this term")
        };
        Ticket {
            incarnation: Arc::clone(&self.incarnation),
            term: self.term,
            revision: g.revision,
            due: start + g.duration,
        }
    }
    fn expire(d: &mut Driver, t: &Ticket, now: u64) -> Option<Reply> {
        let raft = &d.raw_node.raft;
        if d.failed
            || !d.is_leader()
            || !Arc::ptr_eq(&t.incarnation, &d.incarnation)
            || t.term != raft.term
            || now < t.due
        {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        d.propose_command(&Action::Expire(t.revision).command(), tx);
        Some(rx)
    }
}
#[tokio::test]
async fn lease_term_candidate_delayed_commit_election_and_cold_recovery() {
    let mut set = Group::new();
    set.elect(0).await;
    let mut observed = None;
    let old = Serving::observe(&mut observed, &set.drivers[0], 0).unwrap();
    let mut grant = set.submit(0, Action::Acquire(19, 30));
    set.round().await;
    set.at(40);
    assert!(grant.try_recv().is_err());
    assert!(set.state(0).await.0.is_none());
    set.drain().await;
    assert!(matches!(
        grant.await.unwrap().unwrap(),
        CommandResult::Success
    ));
    let (g, applied_at) = set.state(0).await;
    let first = g.unwrap();
    let first_ticket = old.ticket(first, applied_at);
    assert_eq!(first_ticket.due, 70);
    assert!(Serving::expire(&mut set.drivers[0], &first_ticket, 40).is_none());
    assert!(matches!(
        set.apply(0, Action::Acquire(22, 30)).await,
        CommandResult::Error(_)
    ));
    set.at(55);
    set.elect(1).await;
    let new = Serving::observe(&mut observed, &set.drivers[1], 55).unwrap();
    let next_ticket = new.ticket(first, set.state(1).await.1);
    assert_eq!(next_ticket.due, 85);
    set.at(71);
    let repeated = Serving::observe(&mut observed, &set.drivers[1], 71).unwrap();
    assert_eq!(repeated.ticket(first, None).due, 85);
    assert!(Serving::expire(&mut set.drivers[1], &first_ticket, 71).is_none());
    assert!(Serving::expire(&mut set.drivers[1], &next_ticket, 71).is_none());
    set.at(85);
    // A renewal has already been appended when the timer fires. The actor's
    // term check is still true; application must compare the grant revision.
    let renewed = set.submit(1, Action::Renew(19, 10));
    set.drivers[1].process_messages();
    let obsolete = Serving::expire(&mut set.drivers[1], &next_ticket, 85).unwrap();
    set.drain().await;
    assert!(matches!(
        renewed.await.unwrap().unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        obsolete.await.unwrap().unwrap(),
        CommandResult::Error(_)
    ));
    let renewed = set.state(1).await.0.unwrap();
    assert!(renewed.revision > first.revision);
    for i in 0..3 {
        assert_eq!(set.state(i).await.0, Some(renewed));
        let snap = set.drivers[i]
            .raw_node
            .store()
            .snapshot(0, (i + 1) as u64)
            .unwrap();
        assert!(snap.get_metadata().index >= renewed.revision);
        let (_index, facts): (u64, Option<Grant>) = bincode::deserialize(&snap.data).unwrap();
        assert_eq!(facts, Some(renewed));
    }
    set.ticks = Arc::new(AtomicU64::new(3));
    set.open(false);
    set.elect(2).await;
    let cold = Serving::observe(&mut observed, &set.drivers[2], 3).unwrap();
    let (recovered, stamp) = set.state(2).await;
    assert_eq!(recovered, Some(renewed));
    assert!(stamp.is_none());
    let cold_ticket = cold.ticket(recovered.unwrap(), stamp);
    assert_eq!(cold_ticket.due, 13);
    assert!(Serving::expire(&mut set.drivers[2], &cold_ticket, 12).is_none());
    set.at(13);
    let mut expired = Serving::expire(&mut set.drivers[2], &cold_ticket, 13).unwrap();
    set.round().await;
    assert!(expired.try_recv().is_err());
    assert_eq!(set.state(2).await.0, Some(renewed));
    set.drain().await;
    assert!(matches!(
        expired.await.unwrap().unwrap(),
        CommandResult::Success
    ));
    assert!(matches!(
        set.apply(2, Action::Acquire(22, 30)).await,
        CommandResult::Success
    ));
    assert!(matches!(
        set.apply(2, Action::Release(22)).await,
        CommandResult::Success
    ));
    for i in 0..3 {
        assert!(set.state(i).await.0.is_none());
    }
    eprintln!("CANDIDATE delayedApply=40 due=70 inheritedAt=55 due=85 renewedRevision={} coldTerm={} coldClockStarts=3 coldDue=13 obsoleteExpiryRefused=true takeoverAfterMajority=true",renewed.revision,cold.term);
}

#[tokio::test]
async fn prior_term_expiry_settles_at_the_real_current_term_barrier() {
    for retained in [false, true] {
        let mut set = Group::new();
        set.elect(0).await;
        let old = Serving::enter(&set.drivers[0], 0).unwrap();
        assert!(matches!(
            set.apply(0, Action::Acquire(19, 5)).await,
            CommandResult::Success
        ));
        let (grant, at) = set.state(0).await;
        let grant = grant.unwrap();
        let ticket = old.ticket(grant, at);
        set.at(5);
        let mut pending = Serving::expire(&mut set.drivers[0], &ticket, 5).unwrap();
        for _ in 0..3 {
            set.route(|m| retained && m.to == 2).await;
        }
        assert!(matches!(
            pending.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        for i in 0..3 {
            assert_eq!(set.state(i).await.0, Some(grant));
        }
        let successor = set.handles[1].clone();
        let mut campaign = Box::pin(successor.campaign());
        assert!(poll(&mut campaign).is_pending());
        set.drivers[1].process_messages();
        campaign.await.unwrap();
        let mut leader_before_barrier = false;
        for _ in 0..12 {
            set.round().await;
            let d = &set.drivers[1];
            if d.is_leader()
                && d.raw_node
                    .raft
                    .raft_log
                    .term(d.raw_node.raft.raft_log.applied)
                    .ok()
                    != Some(d.raw_node.raft.term)
            {
                leader_before_barrier = true;
                assert!(Serving::enter(d, 5).is_none());
            }
        }
        assert!(leader_before_barrier);
        let active = Serving::enter(&set.drivers[1], 5).unwrap();
        assert!(Serving::expire(&mut set.drivers[1], &ticket, 5).is_none());
        let result = pending.try_recv().unwrap();
        if retained {
            assert!(matches!(result, Ok(CommandResult::Success)));
        } else {
            assert!(matches!(
                result,
                Err(crate::raft::RaftError::ProposalSuperseded { .. })
            ));
        }
        for i in 0..3 {
            assert_eq!(
                set.state(i).await.0,
                if retained { None } else { Some(grant) }
            );
        }
        if !retained {
            let inherited = active.ticket(grant, None);
            assert!(Serving::expire(&mut set.drivers[1], &inherited, 9).is_none());
            set.at(10);
            let expires = Serving::expire(&mut set.drivers[1], &inherited, 10).unwrap();
            set.drain().await;
            assert!(matches!(
                expires.await.unwrap().unwrap(),
                CommandResult::Success
            ));
        }
        eprintln!(
            "BARRIER retained={retained} term={} observedPreBarrier=true activeGrant={}",
            active.term, !retained
        );
    }
}
