//! Persistent format fixtures shared by the current native producers.

use super::{FullStateMachine, RaftStorage, RedbStore, StateMachine, ZonePersistence};
use raft::eraftpb::Snapshot;
use std::path::Path;

#[path = "zone_snapshot.rs"]
mod zone_snapshot;
use zone_snapshot::{install_zone_image, zone_image};

pub(crate) fn saved_image(path: &Path, compact: bool) -> Snapshot {
    zone_image(path, "root", compact)
}

pub(crate) fn install_snapshot(source: &Path, target: &Path, snapshot: &Snapshot) {
    std::fs::create_dir_all(target).unwrap();
    // Local root identity is durable and independent of the network replica ID.
    std::fs::copy(source.join(".node_id"), target.join(".node_id")).unwrap();
    install_zone_image(target, "root", snapshot);
}
