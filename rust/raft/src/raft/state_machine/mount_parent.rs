//! Parent namespace decisions. A reservation and its ordered target work commit together.
use super::mount_references::{Decision, Receipt};
use serde::{Deserialize, Serialize};

#[cfg(all(feature = "grpc", has_protos))]
mod inspection;
#[cfg(all(feature = "grpc", has_protos))]
pub use inspection::{
    inspect_original_mount_backup, inspect_published_mounts, read_original_mount_backup,
    OriginalMountBackup, OriginalMountTarget, PublishedMounts, VerifiedMountReplica,
};

pub(super) const NAMESPACE: &str = "zone-mount-parent-v1";
pub type Id = [u8; 16];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parent {
    pub id: Id,
    pub zone: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    pub target: Id,
    pub zone: String,
    pub subtree: String,
    pub publication: Option<Id>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Intent {
    Mount {
        path: String,
        selection: Selection,
    },
    Unmount {
        path: String,
    },
    UnmountAt {
        path: String,
        generation: Option<u64>,
    },
}

#[cfg(all(feature = "grpc", has_protos))]
impl Intent {
    pub(crate) fn path(&self) -> &str {
        match self {
            Self::Mount { path, .. } | Self::Unmount { path } | Self::UnmountAt { path, .. } => {
                path
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OriginalMount {
    pub(crate) parent: Parent,
    pub(crate) backup: [u8; 32],
    pub(crate) path: String,
    pub(crate) selection: Selection,
    pub(crate) image: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FounderDeclaration {
    pub(crate) parent: Id,
    pub(crate) path: String,
    pub(crate) previous: Option<u64>,
    pub(crate) selection: Selection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Operation {
    Found(Parent),
    Accept {
        parent: Id,
        operation_id: String,
        intent: Intent,
    },
    Settle(Receipt),
    EnableReceipts {
        parent: Id,
    },
    SettleObserved {
        receipt: Receipt,
        links: i64,
    },
    EnableDeclarations {
        parent: Id,
    },
    Declare {
        parent: Id,
        path: String,
        selection: Selection,
    },
    EnableWithdrawals {
        parent: Id,
    },
    Withdraw {
        parent: Id,
        path: String,
        generation: u64,
    },
    AdoptOriginal(OriginalMount),
    Unlink {
        parent: Id,
        path: String,
        generation: u64,
    },
    ReconcileDeclaration(FounderDeclaration),
}

#[cfg(feature = "consensus")]
impl Operation {
    pub(crate) fn reader(&self) -> crate::raft::MemberReader {
        use crate::raft::MemberReader;
        match self {
            Self::AdoptOriginal(_) => MemberReader::OriginalMountAdoption,
            Self::Unlink { .. } => MemberReader::MountUnlink,
            Self::ReconcileDeclaration(_) => MemberReader::MountReplacement,
            Self::EnableWithdrawals { .. } | Self::Withdraw { .. } => {
                MemberReader::MountWithdrawals
            }
            Self::EnableDeclarations { .. } | Self::Declare { .. } => {
                MemberReader::MountDeclarations
            }
            Self::EnableReceipts { .. }
            | Self::SettleObserved { .. }
            | Self::Accept {
                intent: Intent::UnmountAt { .. },
                ..
            } => MemberReader::MountReceipts,
            Self::Found(_) | Self::Accept { .. } | Self::Settle(_) => MemberReader::ParentMounts,
        }
    }

    pub(crate) fn requires_qualification(
        &self,
        state: &impl crate::raft::StateMachine,
    ) -> crate::raft::Result<bool> {
        if matches!(
            self,
            Self::AdoptOriginal(_) | Self::Unlink { .. } | Self::ReconcileDeclaration(_)
        ) {
            return Ok(!state.parent_reader_active(self.reader())?);
        }
        Ok(self.activates_reader())
    }

    pub(crate) fn activates_reader(&self) -> bool {
        matches!(
            self,
            Self::Found(_)
                | Self::AdoptOriginal(_)
                | Self::Unlink { .. }
                | Self::ReconcileDeclaration(_)
                | Self::EnableReceipts { .. }
                | Self::EnableDeclarations { .. }
                | Self::EnableWithdrawals { .. }
        )
    }
}

#[cfg(all(feature = "grpc", has_protos))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    RestoreDirectory,
    Unlink,
}

#[cfg(all(feature = "grpc", has_protos))]
pub(crate) struct SelectedMount {
    pub parent: Id,
    pub generation: u64,
    pub target: Selection,
    pub pending: Option<Disposition>,
    pub enabled: bool,
    pub(super) original_image: Option<[u8; 32]>,
}

#[cfg(all(feature = "grpc", has_protos))]
pub(crate) enum DeclaredSlot {
    Published(SelectedMount),
    DifferentSubtree { parent: Id, generation: u64 },
    Replacing { parent: Id, successor: u64 },
    Owned(Id, Option<Status>),
    Unenrolled(guard::MountInventory),
}

#[cfg(all(feature = "grpc", has_protos))]
pub(super) struct ReaderFeatures {
    pub receipts: bool,
    pub declarations: bool,
    pub withdrawals: bool,
    pub replacements: bool,
}

#[cfg(all(feature = "grpc", has_protos))]
#[derive(Serialize, Deserialize)]
pub(crate) struct RecordedMount {
    pub status: Status,
    pub selection: Option<Selection>,
    pub links: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Founded,
    Pending,
    Mounted,
    Unmounted,
    TargetRefused(Decision),
    Occupied,
    Missing,
    WrongParent,
    Invalid,
    RequestConflict,
    UnmatchedReceipt,
}

#[cfg(all(feature = "grpc", has_protos))]
impl Status {
    pub(crate) fn settled_transfer(self) -> bool {
        matches!(
            self,
            Self::Mounted | Self::Unmounted | Self::TargetRefused(_)
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub status: Status,
    pub generation: Option<u64>,
    row: Option<(String, Vec<u8>)>,
    #[cfg(feature = "grpc")]
    #[serde(skip)]
    removed: Option<String>,
}

impl Outcome {
    #[cfg(feature = "grpc")]
    pub(crate) fn applied_row(&self) -> Option<(&str, Option<&[u8]>)> {
        self.row
            .as_ref()
            .map(|(key, bytes)| (key.as_str(), Some(bytes.as_slice())))
            .or_else(|| self.removed.as_deref().map(|key| (key, None)))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    fn new(status: Status) -> Self {
        Self {
            status,
            generation: None,
            row: None,
            removed: None,
        }
    }
}

pub(super) fn original_backup_key() -> Vec<u8> {
    super::control_key(NAMESPACE, "original-backup")
}

pub(super) fn identity_key() -> Vec<u8> {
    super::control_key(NAMESPACE, "parent")
}

#[cfg(all(feature = "grpc", has_protos))]
fn slot_key(path: &str) -> Vec<u8> {
    super::control_key(NAMESPACE, &format!("slot{path}"))
}

#[cfg(all(feature = "grpc", has_protos))]
pub(crate) enum MountNamespace {
    Established(Parent),
    Unfounded(Option<Id>),
}

#[cfg(all(feature = "grpc", has_protos))]
impl MountNamespace {
    pub(crate) fn id(&self) -> Option<Id> {
        match self {
            Self::Established(parent) => Some(parent.id),
            Self::Unfounded(target) => *target,
        }
    }
}

impl super::FullStateMachine {
    /// A historical namespace can have a different ID from its enrolled target.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn mount_namespace(&self, zone: &str) -> crate::raft::Result<MountNamespace> {
        match self.mount_parent_identity()? {
            Some(parent) if parent.zone == zone => Ok(MountNamespace::Established(parent)),
            Some(_) => Err(crate::raft::RaftError::InvalidState(
                "wrong parent zone".into(),
            )),
            None => Ok(MountNamespace::Unfounded(
                self.volume_identity()?.map(|volume| volume.id()),
            )),
        }
    }

    pub(crate) fn mount_parent_identity(&self) -> crate::raft::Result<Option<Parent>> {
        self.control_state
            .get(&identity_key())?
            .map(|value| bincode::deserialize(&value).map_err(super::mount_rows::failed))
            .transpose()
    }
}

#[cfg(all(feature = "grpc", has_protos))]
mod ledger;

#[cfg(all(feature = "grpc", has_protos))]
mod guard;

#[cfg(all(test, feature = "grpc", has_protos))]
mod tests;
