//! Typed submission domains, independent of Raft membership and reader format.

use super::Command;

/// The storage authority that owns a command's admission and SC submission.
/// Reader-format compatibility is checked separately when admitting storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StorageProtocol {
    ConditionalMetadata,
    RecordLifetime,
    ReplicaControl,
    SignedCrl,
    Files,
    MountReferences,
    ParentMounts,
    MemberReaders,
    LogCodec(MemberReader),
}

/// Reader floors that must be prepared on every full member joining a managed group.
/// The discriminants are bits in the durable log-boundary record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MemberReader {
    Files = 2,
    MountReferences = 4,
    ParentMounts = 8,
    MountReceipts = 16,
    MountDeclarations = 32,
    MountWithdrawals = 64,
    PrivateMounts = 256,
    OriginalMountTarget = 512,
    OriginalMountAdoption = 1024,
    OriginalMountReconciliation = 2048,
    FoundingMountGrants = 4096,
    MountUnlink = 8192,
    MountReplacement = 16384,
    MetadataPresence = 32768,
    /// Appended to the serialized enum. The bit is valid only in v4 reader records.
    StreamDelivery = 128,
}

impl MemberReader {
    /// Readers that a member qualifies by offering a codec and installs only
    /// on accepting the corresponding log selection or snapshot.
    #[cfg(feature = "consensus")]
    pub(crate) const LOG_CODECS: [Self; 2] = [Self::MetadataPresence, Self::StreamDelivery];

    #[cfg(feature = "consensus")]
    pub(crate) fn is_log_codec(self) -> bool {
        Self::LOG_CODECS.contains(&self)
    }

    pub(crate) const ALL: [Self; 15] = [
        Self::Files,
        Self::MountReferences,
        Self::ParentMounts,
        Self::MountReceipts,
        Self::MountDeclarations,
        Self::MountWithdrawals,
        Self::PrivateMounts,
        Self::OriginalMountTarget,
        Self::OriginalMountAdoption,
        Self::OriginalMountReconciliation,
        Self::FoundingMountGrants,
        Self::MountUnlink,
        Self::MountReplacement,
        Self::MetadataPresence,
        Self::StreamDelivery,
    ];

    pub(crate) fn in_mask(mask: u16) -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .filter(move |reader| reader.included(mask))
    }

    pub(crate) fn included(self, mask: u16) -> bool {
        mask & self as u16 != 0
    }
}

impl Command {
    #[cfg(feature = "consensus")]
    pub(crate) fn selects_member_reader(&self) -> bool {
        match self {
            Self::RequireMemberReader(_) | Self::EnableFileFormat => true,
            Self::MountReference(op) => op.initializes_ledger(),
            Self::ParentMount(op) => op.activates_reader(),
            _ => false,
        }
    }

    #[cfg(feature = "consensus")]
    pub(crate) fn requires_activation_qualification(&self) -> bool {
        matches!(self, Self::ActivateReplicaControl { .. })
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn is_stream_delivery(&self) -> bool {
        self.storage_protocol() == Some(StorageProtocol::LogCodec(MemberReader::StreamDelivery))
    }

    pub(crate) fn storage_protocol(&self) -> Option<StorageProtocol> {
        match self {
            Self::WriteVersionedMetadata { .. }
            | Self::AdoptProtectedMetadata { .. }
            | Self::RenameMetadata { .. } => Some(StorageProtocol::ConditionalMetadata),
            Self::BindRecordGuard { .. }
            | Self::GuardedRecord { .. }
            | Self::RetireRecordGuard { .. }
            | Self::AdmitRecordIoOwner { .. } => Some(StorageProtocol::RecordLifetime),
            Self::ApplyReplicaBinding(_)
            | Self::ReserveNodeIdentity(_)
            | Self::ApplyReplicaIssuance(_)
            | Self::ActivateReplicaControl { .. } => Some(StorageProtocol::ReplicaControl),
            Self::CreateMetadata { .. } => {
                Some(StorageProtocol::LogCodec(MemberReader::MetadataPresence))
            }
            Self::AppendStreamOnce { .. }
            | Self::AppendStreamTicket { .. }
            | Self::CommitStreamFrame { .. }
            | Self::AcquireExclusiveLease { .. }
            | Self::RenewExclusiveLease { .. } => {
                Some(StorageProtocol::LogCodec(MemberReader::StreamDelivery))
            }
            Self::RequireMemberReader(_) => Some(StorageProtocol::MemberReaders),
            Self::ParentMount(_) => Some(StorageProtocol::ParentMounts),
            Self::MountReference(_) => Some(StorageProtocol::MountReferences),
            Self::ApplyCrlControl(_) => Some(StorageProtocol::SignedCrl),
            Self::EnableFileFormat | Self::FileVersion(_) => Some(StorageProtocol::Files),
            _ => None,
        }
    }
}
