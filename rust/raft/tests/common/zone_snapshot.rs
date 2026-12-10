//! Take a committed image of a stopped zone and install it on a fresh replica.

use super::{FullStateMachine, RaftStorage, RedbStore, StateMachine, ZonePersistence};
use raft::{eraftpb::Snapshot, Storage};
use std::path::Path;

pub(crate) fn zone_image(path: &Path, zone: &str, compact: bool) -> Snapshot {
    let persistence = ZonePersistence::open(path, zone).unwrap();
    let store = RedbStore::open(persistence.sm_path()).unwrap();
    let state = FullStateMachine::new(&store).unwrap();
    let storage = RaftStorage::open(persistence.raft_path()).unwrap();
    let index = state.last_applied_index();
    assert_eq!(index, storage.last_index_impl().unwrap());
    let mut snapshot = Snapshot::default();
    snapshot.data = state.snapshot().unwrap().into();
    snapshot.mut_metadata().index = index;
    snapshot.mut_metadata().term = storage.term(index).unwrap();
    snapshot
        .mut_metadata()
        .set_conf_state(storage.conf_state().unwrap());
    if compact {
        storage.store_snapshot(&snapshot).unwrap();
        storage.compact(index + 1).unwrap();
        assert_eq!(storage.first_index_impl().unwrap(), index + 1);
    }
    snapshot
}

pub(crate) fn install_zone_image(target: &Path, zone: &str, snapshot: &Snapshot) {
    let mut persistence = ZonePersistence::create(target, zone).unwrap();
    let storage = RaftStorage::open(persistence.raft_path()).unwrap();
    storage.apply_snapshot(snapshot).unwrap();
    let store = RedbStore::open(persistence.sm_path()).unwrap();
    assert_eq!(
        FullStateMachine::new(&store).unwrap().last_applied_index(),
        0
    );
    persistence.commit();
}
