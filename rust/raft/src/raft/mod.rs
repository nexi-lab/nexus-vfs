//! Raft consensus module for STRONG_HA zones.
//!
//! This module provides distributed consensus using tikv/raft-rs for
//! linearizable operations on metadata and locks.
//!
//! # Architecture
//!
//! ```text
//! ┌────────────────────────────────────────────────────────────────────────┐
//! │  Raft Consensus Group (Consensus Zone)                                  │
//! │                                                                         │
//! │  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐              │
//! │  │   Leader     │    │   Follower   │    │   Witness    │              │
//! │  │              │    │              │    │              │              │
//! │  │ StateMachine │    │ StateMachine │    │ (No SM)      │              │
//! │  │   ├─ meta    │    │   ├─ meta    │    │              │              │
//! │  │   └─ locks   │    │   └─ locks   │    │              │              │
//! │  │              │    │              │    │              │              │
//! │  │ RaftStorage  │    │ RaftStorage  │    │ RaftStorage  │              │
//! │  │   (sled)     │    │   (sled)     │    │   (sled)     │              │
//! │  └──────────────┘    └──────────────┘    └──────────────┘              │
//! │                                                                         │
//! └────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Lock Types
//!
//! Supports both mutex and semaphore:
//! - `max_holders = 1`: Exclusive lock (mutex)
//! - `max_holders > 1`: Shared lock (semaphore with owner tracking)
//!
//! Each holder has a unique `lock_id` (UUID) for identification.
//!
//! # Key Components
//!
//! - [`ZoneConsensus`]: Main entry point for Raft operations
//! - [`StateMachine`]: Trait for state machine implementations
//! - [`FullStateMachine`]: Full state machine with metadata and locks
//! - [`WitnessStateMachine`]: Minimal state machine for witness nodes
//! - [`RaftStorage`]: Persistent Raft log storage using sled

#[cfg(feature = "consensus")]
mod apply_observer;
mod error;
pub(crate) mod member_address;
pub mod replication_log;
mod state_machine;
mod storage_protocol;
pub use storage_protocol::MemberReader;
#[cfg(all(feature = "grpc", has_protos))]
pub mod zone_persistence;

#[cfg(all(feature = "grpc", has_protos))]
mod file_backup;
#[cfg(all(feature = "grpc", has_protos))]
mod file_founder;
mod membership_policy;
#[cfg(feature = "consensus")]
pub mod message_bound;
#[cfg(feature = "consensus")]
mod node;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use node::MountSourceRead;
#[cfg(feature = "consensus")]
pub(crate) mod proposal;
#[cfg(all(feature = "grpc", has_protos))]
mod staging;
#[cfg(feature = "consensus")]
mod storage;
#[cfg(all(feature = "grpc", has_protos))]
mod zone_registry;
#[cfg(all(feature = "grpc", has_protos))]
pub use file_founder::{prepare_empty_node, prepare_file_founder};

#[cfg(feature = "consensus")]
pub use apply_observer::ApplySubscription;
pub use error::{RaftError, Result};
#[cfg(all(feature = "grpc", has_protos))]
pub use file_versions::journal::{
    Entry as FileChange, FileChangeKind, FileHistory, JournalPosition, VersionSide,
};
pub use replication_log::ReplicationLog;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use state_machine::file_versions;
#[cfg(all(feature = "file-publication-test-support", has_protos))]
#[doc(hidden)]
pub mod file_publication_trials;
#[cfg(feature = "grpc")]
pub use state_machine::MountApplyEvent;
pub use state_machine::MountDecl;
#[cfg(feature = "grpc")]
pub(crate) use state_machine::MountUpdate;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use state_machine::{metadata_image, namespace_view::NamespaceView};
pub use state_machine::{
    AppliedEntry, ApplyObserver, Command, CommandResult, FullStateMachine, GuardedRecordMutation,
    HolderInfo, LockAcquireResult, LockEntry, LockInfo, LockState, ReplicaControlActivation,
    StateMachine, WitnessStateMachine, WitnessStateMachineInMemory,
};

pub use membership_policy::{MembershipPolicy, StorageReaders};
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use node::{bounded_replica_read, LONGEST_ELECTION_WAIT, REPLICA_READ_BUDGET};
#[cfg(feature = "consensus")]
pub use node::{
    LeaderCommit, Leadership, PeerReplication, RaftConfig, RaftMessageProtocol, RaftMsg,
    ReplicationState, ReplicationStatus, Round, StorageActivationView, StorageSubmission,
    TermLeader, ZoneConsensus, ZoneConsensusDriver, PROGRESS_WINDOW, REPLICATION_STALL,
    RETAINED_LOG_THRESHOLDS,
};
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use node::{MemberRegistration, Membership, MembershipSnapshot};
#[cfg(all(feature = "grpc", has_protos))]
pub use node::{PreparedReplicaControl, ReplicaPreparationError};
#[cfg(feature = "consensus")]
pub(crate) use proposal::PROPOSAL_TIMEOUT_SECS;
#[cfg(all(feature = "grpc", has_protos))]
pub use state_machine::inspection::file_backup::{
    verify_file_backup, FileBackupPublication, VerifiedBackupFile,
};
#[cfg(all(feature = "grpc", has_protos))]
pub use state_machine::inspection::{visit_file_records, FileRecord, FileRecordSource};
#[cfg(all(feature = "grpc", has_protos))]
pub use state_machine::mount_backup;
#[cfg(feature = "consensus")]
pub(crate) use state_machine::volume_identity::VolumeIdentity;
pub use state_machine::{mount_parent, mount_references};
#[cfg(feature = "consensus")]
pub use storage::{LogWrite, RaftStorage, StorageUpgrade};
#[cfg(all(feature = "grpc", has_protos))]
pub use zone_persistence::{DeletionRecord, ZonePersistence};
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use zone_registry::wait_until_caught_up;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use zone_registry::NewZone;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use zone_registry::RESUME_STALL_BUDGET;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use zone_registry::{deleted_zone_recreate_forced, SetupError};
#[cfg(all(feature = "grpc", has_protos))]
pub use zone_registry::{LeaderlessZone, ZoneLoadPolicy, ZoneMaterializedCb, ZoneRaftRegistry};
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use zone_registry::{LeftAt, ReplicaRemoval};

/// A proposal to be replicated through Raft.
#[derive(Debug)]
pub struct Proposal {
    /// The command to propose.
    pub command: Command,
}
